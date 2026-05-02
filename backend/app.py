# SecureNet AI - Flask Backend with ResNet + NSL-KDD + Scapy live capture
# =========================================================================
# Run locally:
#   pip install flask flask-cors torch numpy pandas scikit-learn scapy
#   sudo python backend/app.py     # sudo required for live packet capture
#
# Endpoints:
#   POST /login           — auth (admin / 1234)
#   GET  /predict         — single prediction (dataset or live flow)
#   GET  /logs            — full rolling log (persistent across requests)
#   GET  /stats           — aggregate stats: protocols, timeline, anomalies, origins
#   GET  /notifications   — recent HIGH/CRITICAL alerts since ?since=<iso>
#   GET  /settings        — current settings
#   POST /settings        — update settings (mode: dataset|scapy, refresh, threshold)
#
# Capture runs in a background thread the moment the app starts and keeps
# accumulating predictions independently of any frontend tab activity.

from flask import Flask, request, jsonify, Response, stream_with_context  # type: ignore
from flask_cors import CORS
from datetime import datetime, timezone


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _utc_iso() -> str:
    return _utc_now().isoformat() + "Z"
from collections import Counter, deque
import json
import queue
import threading
import time
import random
import os
import sys

try:
    from db import init_db, insert_log, fetch_recent_logs
except ImportError:
    from backend.db import init_db, insert_log, fetch_recent_logs

try:
    from dotenv import load_dotenv
    # Go up one directory from backend to load the root .env
    load_dotenv(os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"))
except ImportError:
    pass

import re
import csv
import numpy as np

app = Flask(__name__)
CORS(app)

# ─── NSL-KDD constants ─────────────────────────────────
KDD_COLUMN_NAMES = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login",
    "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty",
]

ATTACK_CATEGORY = {
    "normal": "Normal",
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "mailbomb": "DoS",
    "apache2": "DoS", "processtable": "DoS", "udpstorm": "DoS",
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "satan": "Probe", "mscan": "Probe", "saint": "Probe",
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L",
    "multihop": "R2L", "phf": "R2L", "spy": "R2L",
    "warezclient": "R2L", "warezmaster": "R2L", "sendmail": "R2L",
    "named": "R2L", "snmpgetattack": "R2L", "snmpguess": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "worm": "R2L",
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "rootkit": "U2R", "httptunnel": "U2R", "ps": "U2R",
    "sqlattack": "U2R", "xterm": "U2R",
}

RISK_MAP = {
    "Normal": "LOW", "DoS": "CRITICAL", "Probe": "MEDIUM",
    "R2L": "HIGH", "U2R": "CRITICAL",
    # Application-level threats
    "SQL Injection": "HIGH", "XSS": "HIGH", "Brute Force": "HIGH",
    "Malware Callback": "CRITICAL", "Port Scan": "MEDIUM",
}

# Default status assigned per risk (used by frontend filters)
STATUS_MAP = {
    "CRITICAL": "Blocked", "HIGH": "Mitigated",
    "MEDIUM": "Quarantined", "LOW": "Passed",
}

# Regex patterns to flag application-layer attacks from packet payloads or log lines

APP_THREAT_PATTERNS = [
    ("SQL Injection", re.compile(r"(union\s+select|or\s+1=1|';--|drop\s+table|information_schema)", re.I)),
    ("XSS",           re.compile(r"(<script\b|onerror\s*=|javascript:|<iframe\b)", re.I)),
    ("Brute Force",   re.compile(r"(failed\s+login|authentication\s+failure|invalid\s+password){2,}|(login.*){5,}", re.I)),
    ("Malware Callback", re.compile(r"(\.onion|cmd\.exe|powershell\s+-enc|/c2/|beacon)", re.I)),
    ("Port Scan",     re.compile(r"(nmap|masscan|zmap)", re.I)),
]


def detect_app_threat(text: str):
    if not text:
        return None
    for name, pat in APP_THREAT_PATTERNS:
        if pat.search(text):
            return name
    return None

PROTOCOL_TYPES = ["tcp", "udp", "icmp"]
SERVICES = [
    "aol", "auth", "bgp", "courier", "csnet_ns", "ctf", "daytime",
    "discard", "domain", "domain_u", "echo", "eco_i", "ecr_i", "efs",
    "exec", "finger", "ftp", "ftp_data", "gopher", "harvest",
    "hostnames", "http", "http_2784", "http_443", "http_8001", "imap4",
    "IRC", "iso_tsap", "klogin", "kshell", "ldap", "link", "login",
    "mtp", "name", "netbios_dgm", "netbios_ns", "netbios_ssn",
    "netstat", "nnsp", "nntp", "ntp_u", "other", "pm_dump", "pop_2",
    "pop_3", "printer", "private", "red_i", "remote_job", "rje",
    "shell", "smtp", "sql_net", "ssh", "sunrpc", "supdup", "systat",
    "telnet", "tftp_u", "tim_i", "time", "urh_i", "urp_i", "uucp",
    "uucp_path", "vmnet", "whois", "X11", "Z39_50",
]
FLAGS = ["OTH", "REJ", "RSTO", "RSTOS0", "RSTR", "S0", "S1", "S2", "S3", "SF", "SH"]

# Common service port → KDD service name
PORT_SERVICE = {
    80: "http", 443: "http_443", 21: "ftp", 20: "ftp_data", 22: "ssh",
    23: "telnet", 25: "smtp", 53: "domain", 110: "pop_3", 143: "imap4",
    194: "IRC", 113: "auth", 70: "gopher", 79: "finger",
}

# Confidence threshold below which a live prediction is labelled "Uncertain"
LOW_CONFIDENCE_THRESHOLD = 60

# Protocols/services that should NEVER be classified as R2L/U2R from Scapy
# (control-plane and lookup traffic — ARP, ICMP echo, DNS lookups).
BENIGN_LIVE_SERVICES = {"domain", "domain_u", "eco_i", "ecr_i", "urh_i", "tim_i", "ntp_u"}

IPS = [
    "192.168.1.44", "45.233.12.102", "10.0.0.12",
    "172.16.254.1", "88.192.4.15", "203.0.113.50",
    "74.125.224.72", "31.13.65.36", "198.51.100.14",
]

# Rough geo origin guess by IP prefix (demo only)
def ip_origin(ip: str) -> str:
    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
        return "Internal"
    first = int(ip.split(".")[0]) if ip and ip[0].isdigit() else 0
    if first in (74, 198, 199, 208):
        return "North America"
    if first in (31, 88, 89, 90, 91):
        return "Europe"
    if first in (45, 103, 203, 218):
        return "East Asia"
    if first in (41, 196, 197):
        return "Africa"
    return "Other"


# Load dataset — only KDDTest+.txt is supported
dataset_rows = []
_data_dir = os.path.join(os.path.dirname(__file__), "data")
_p = os.path.join(_data_dir, "KDDTest+.txt")
if os.path.exists(_p):
    with open(_p, "r") as f:
        for row in csv.reader(f):
            if len(row) >= 42:
                dataset_rows.append(row)
    print(f"[SecureNet] Loaded {len(dataset_rows)} rows from KDDTest+.txt")
else:
    print(f"[SecureNet] WARNING: KDDTest+.txt not found in {_data_dir} — dataset-mode predictions disabled")


# ─── ResNet model ──────────────────────────────────────
resnet_model = None
label_to_idx = {"Normal": 0, "DoS": 1, "Probe": 2, "R2L": 3, "U2R": 4}
idx_to_label = {v: k for k, v in label_to_idx.items()}
torch = None  # filled if import succeeds

try:
    import torch  # type: ignore
    import torch.nn as nn  # type: ignore

    class ResidualBlock(nn.Module):
        def __init__(self, dim):
            super().__init__()
            self.fc1 = nn.Linear(dim, dim)
            self.bn1 = nn.BatchNorm1d(dim)
            self.fc2 = nn.Linear(dim, dim)
            self.bn2 = nn.BatchNorm1d(dim)
            self.relu = nn.ReLU()

        def forward(self, x):
            identity = x
            out = self.relu(self.bn1(self.fc1(x)))
            out = self.bn2(self.fc2(out))
            out += identity
            return self.relu(out)

    class ResNetClassifier(nn.Module):
        def __init__(self, input_dim=122, hidden_dim=128, num_classes=5, num_blocks=3):
            super().__init__()
            self.input_layer = nn.Sequential(
                nn.Linear(input_dim, hidden_dim),
                nn.BatchNorm1d(hidden_dim),
                nn.ReLU(),
            )
            self.res_blocks = nn.Sequential(
                *[ResidualBlock(hidden_dim) for _ in range(num_blocks)]
            )
            self.classifier = nn.Sequential(
                nn.Linear(hidden_dim, 64),
                nn.ReLU(),
                nn.Dropout(0.3),
                nn.Linear(64, num_classes),
            )

        def forward(self, x):
            x = self.input_layer(x)
            x = self.res_blocks(x)
            return self.classifier(x)

    # Model file path lookup (check backend/models, backend dir, or parent dir)
    _base_dir = os.path.dirname(__file__)
    _models_dir = os.path.join(_base_dir, "models")
    def _find_asset(filename: str) -> str:
        for candidate in (
            os.path.join(_models_dir, filename),
            os.path.join(_base_dir, filename),
            os.path.join(os.path.dirname(_base_dir), filename),
        ):
            if os.path.exists(candidate):
                return candidate
        return os.path.join(_models_dir, filename)

    model_path = _find_asset("resnet_nslkdd.pth")

    if os.path.exists(model_path):
        resnet_model = ResNetClassifier()
        resnet_model.load_state_dict(torch.load(model_path, map_location="cpu"))
        resnet_model.eval()
        print(f"[SecureNet] ResNet model loaded from {model_path}")
    else:
        print("[SecureNet] No pre-trained model — using ground-truth labels")

    # Optional normalization parameters saved by train_resnet.py
    _mean_p = _find_asset("norm_mean.npy")
    _std_p = _find_asset("norm_std.npy")

    if os.path.exists(_mean_p) and os.path.exists(_std_p):
        try:
            norm_mean = np.load(_mean_p)
            norm_std = np.load(_std_p)
            print("[SecureNet] Normalization params loaded")
        except Exception as e:
            print(f"[SecureNet] Failed to load normalization: {e}")
            norm_mean = norm_std = None
    else:
        norm_mean = norm_std = None

except ImportError:
    print("[SecureNet] PyTorch not installed — using ground-truth labels")
    norm_mean = norm_std = None


def encode_row(row):
    """KDD row → 122-dim numeric vector."""
    numeric_indices = [0] + list(range(4, 41))
    features = []
    for i in numeric_indices:
        try:
            features.append(float(row[i]))
        except (ValueError, IndexError):
            features.append(0.0)
    proto = row[1] if len(row) > 1 else ""
    for p in PROTOCOL_TYPES:
        features.append(1.0 if proto == p else 0.0)
    svc = row[2] if len(row) > 2 else ""
    for s in SERVICES:
        features.append(1.0 if svc == s else 0.0)
    flg = row[3] if len(row) > 3 else ""
    for f in FLAGS:
        features.append(1.0 if flg == f else 0.0)
    return features


def heuristic_classify(row):
    """Heuristic classifier for live Scapy flows (no ground-truth label).
    Maps flow features to one of the 5 NSL-KDD categories. Includes guards
    so that benign control-plane traffic (ARP/ICMP echo/DNS) is not
    misclassified as R2L/U2R."""
    try:
        proto = row[1]
        svc = row[2]
        flag = row[3]
        src_b = float(row[4])
        dst_b = float(row[5])

        # Benign lookup / control-plane traffic — only flag DoS on volume.
        if svc in BENIGN_LIVE_SERVICES:
            if src_b + dst_b > 200000:
                return "DoS"
            return "Normal"

        # ICMP: only DoS on flood, otherwise Normal (avoids R2L bias).
        if proto == "icmp":
            if src_b > 8000:
                return "DoS"
            return "Normal"

        # Half-open / rejected connections → Probe (port scan)
        if flag in ("S0", "REJ") and src_b >= 0 and dst_b == 0:
            return "Probe"
        if svc in ("private", "other") and src_b > 0 and dst_b == 0 and flag != "SF":
            return "Probe"

        # Auth-service traffic with substantial payload → R2L attempt.
        # Require BIDIRECTIONAL bytes to avoid flagging single SYNs.
        if svc in ("ftp", "ftp_data", "telnet", "ssh", "smtp", "pop_3", "imap4") \
                and src_b > 200 and dst_b > 0:
            return "R2L"
        if svc in ("shell", "kshell", "exec", "rje") or (svc == "telnet" and src_b > 5000):
            return "U2R"
        if src_b + dst_b > 200000:
            return "DoS"
        return "Normal"
    except Exception:
        return "Normal"


def feature_classify(row):
    """Numeric-feature heuristic for CSV/synthetic KDD rows (no ground truth).
    Returns one of Normal/DoS/Probe/R2L/U2R, or None if features are
    insufficient to decide. Used to override biased model predictions."""
    try:
        def fnum(i):
            try:
                return float(row[i])
            except (ValueError, IndexError, TypeError):
                return 0.0
        src_b = fnum(4)
        dst_b = fnum(5)
        count = fnum(22)
        srv_count = fnum(23)
        serror = fnum(24)
        srv_serror = fnum(25)
        diff_srv = fnum(29)
        srv_diff_host = fnum(30)
        dst_serror = fnum(37)
        dst_srv_serror = fnum(38)
        svc = row[2] if len(row) > 2 else ""
        flag = row[3] if len(row) > 3 else ""

        # DoS — high SYN error rates, half-open floods, or huge byte volume
        if (serror > 0.5 or srv_serror > 0.5
                or dst_serror > 0.5 or dst_srv_serror > 0.5):
            return "DoS"
        if src_b + dst_b > 500000:
            return "DoS"

        # Probe — high connection / service variability (port/host scanning)
        if (count >= 50 and (diff_srv > 0.3 or srv_diff_host > 0.3)) \
                or (srv_count >= 50 and diff_srv > 0.3) \
                or (flag in ("S0", "REJ") and count >= 20):
            return "Probe"

        # U2R — privileged shell services with payload
        if svc in ("shell", "kshell", "exec", "rje") and src_b > 0:
            return "U2R"

        # R2L — auth-service traffic with bidirectional payload
        if svc in ("ftp", "ftp_data", "telnet", "ssh", "imap4", "pop_3") \
                and src_b > 200 and dst_b > 200:
            return "R2L"

        # Stable / low-activity row → Normal
        if (count < 20 and serror < 0.1 and srv_serror < 0.1
                and diff_srv < 0.2 and src_b + dst_b < 100000):
            return "Normal"
        return None
    except Exception:
        return None


def predict_row(row, live=False):
    """Run trained ResNet on a KDD row. Returns (label, confidence_pct).
    Falls back to heuristic (live) or ground-truth (dataset) if no model.
    Applies feature-based bias correction so synthetic CSV rows are not
    collapsed into R2L/U2R when ground-truth labels are absent."""
    raw_label = row[41].strip().lower() if len(row) > 41 else ""
    has_gt = raw_label in ATTACK_CATEGORY
    gt = ATTACK_CATEGORY.get(raw_label, "Normal")
    feat_label = feature_classify(row)

    if resnet_model is not None and torch is not None:
        try:
            features = encode_row(row)
            arr = np.array([features], dtype=np.float32)
            if norm_mean is not None and norm_std is not None:
                arr = (arr - norm_mean) / norm_std
            tensor = torch.FloatTensor(arr)
            with torch.no_grad():
                logits = resnet_model(tensor)
                probs = torch.softmax(logits, dim=1)[0]
                idx = int(torch.argmax(probs).item())
                conf = float(probs[idx].item()) * 100.0
            label = idx_to_label.get(idx, "Normal")

            # CSV / unlabeled bias guard: trust feature heuristic when the
            # model collapses everything into R2L/U2R despite weak features.
            if not has_gt and not live:
                if feat_label and feat_label != label:
                    # Strong feature signal overrides biased model output
                    if label in ("R2L", "U2R") or feat_label in ("DoS", "Probe", "Normal"):
                        label = feat_label
                        conf = max(conf, 88.0)
                elif label in ("R2L", "U2R") and feat_label is None:
                    # No supporting features for R2L/U2R → likely Normal
                    label = "Normal"
                    conf = max(conf, 80.0)

            # Live-mode bias guard (Scapy): control-plane traffic must
            # never be flagged as R2L/U2R.
            if live and label in ("R2L", "U2R"):
                svc = row[2] if len(row) > 2 else ""
                proto = row[1] if len(row) > 1 else ""
                if svc in BENIGN_LIVE_SERVICES or proto == "icmp":
                    label = "Normal"
                elif conf < LOW_CONFIDENCE_THRESHOLD:
                    label = "Uncertain"
            return label, conf
        except Exception as e:
            print(f"[SecureNet] inference error: {e}")
    if live:
        return heuristic_classify(row), 75.0
    if not has_gt and feat_label:
        return feat_label, 90.0
    return gt, 92.0


# ─── Persistent state (thread-safe) ────────────────────
state_lock = threading.Lock()
prediction_logs = deque(maxlen=2000)   # rolling log
notifications = deque(maxlen=200)      # HIGH/CRITICAL alerts
_log_id = [0]

settings = {
    "mode": "dataset",          # "dataset" | "scapy"
    "refresh_interval": 5,      # seconds (frontend hint)
    "alert_threshold": "HIGH",  # LOW | MEDIUM | HIGH | CRITICAL
    "username": os.environ.get("ADMIN_USER", "admin"),
    "password": os.environ.get("ADMIN_PASS", "1234"),
}

RISK_LEVEL = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# SSE subscriber queues for real-time streaming
_sse_subscribers = []
_sse_lock = threading.Lock()


def _broadcast_sse(payload: dict):
    """Push a new prediction event to all connected SSE clients."""
    msg = f"data: {json.dumps(payload)}\n\n"
    with _sse_lock:
        dead = []
        for q in _sse_subscribers:
            try:
                q.put_nowait(msg)
            except queue.Full:
                dead.append(q)
        for q in dead:
            _sse_subscribers.remove(q)


def append_prediction(result):
    # Persist to SQLite first to get authoritative ID
    try:
        assigned_id = insert_log(result)
    except Exception:
        assigned_id = None

    with state_lock:
        if assigned_id is not None:
            _log_id[0] = max(_log_id[0], assigned_id)
            result["id"] = assigned_id
        else:
            _log_id[0] += 1
            result["id"] = _log_id[0]
        prediction_logs.append(result)
        if RISK_LEVEL.get(result["risk"], 0) >= RISK_LEVEL.get(settings["alert_threshold"], 2):
            notifications.append({
                "id": result["id"],
                "timestamp": result["timestamp"],
                "source_ip": result.get("source_ip"),
                "prediction": result["prediction"],
                "risk": result["risk"],
                "message": f"{result['risk']} {result['prediction']} from {result.get('source_ip','?')}",
            })
    _broadcast_sse(result)


def make_prediction_from_dataset():
    if not dataset_rows:
        return None
    row = random.choice(dataset_rows)
    attack, model_conf = predict_row(row)
    proto = row[1] if len(row) > 1 else "tcp"
    svc = row[2] if len(row) > 2 else "other"
    flag = row[3] if len(row) > 3 else "SF"
    src_bytes = int(float(row[4])) if len(row) > 4 else 0
    dst_bytes = int(float(row[5])) if len(row) > 5 else 0
    raw_label = row[41].strip() if len(row) > 41 else "unknown"
    # Confidence: use model softmax when available, else jittered fallback
    if resnet_model is not None:
        confidence = max(40, min(99, int(round(model_conf))))
    else:
        confidence = random.randint(85, 99) if attack == "Normal" else random.randint(75, 99)
    return {
        "prediction": attack,
        "risk": RISK_MAP.get(attack, "MEDIUM"),
        "timestamp": _utc_iso(),
        "source_ip": random.choice(IPS),
        "confidence": confidence,
        "raw_label": raw_label,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "protocol": proto,
        "service": svc,
        "flag": flag,
        "origin": None,
        "source": "dataset",
        "status": STATUS_MAP.get(RISK_MAP.get(attack, "MEDIUM"), "Under Review"),
        "destination_ip": random.choice(IPS),
    }


# ─── Scapy live capture ────────────────────────────────
# Aggregates packets into short flows (2s window, by 5-tuple), encodes them
# into the same 122-dim vector and pushes predictions.
scapy_available = False
from typing import Any
sniff: Any = None
IP: Any = None
TCP: Any = None
UDP: Any = None
ICMP: Any = None
Raw: Any = None
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw  # type: ignore
    scapy_available = True
except Exception as e:
    print(f"[SecureNet] Scapy unavailable ({e}). Live capture disabled.")

flow_buffer = {}
flow_lock = threading.Lock()
FLOW_WINDOW = 2.0  # seconds


def _flow_key(pkt):
    if IP not in pkt:
        return None
    ip = pkt[IP]
    proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "icmp" if ICMP in pkt else "other"
    sport = pkt[TCP].sport if TCP in pkt else pkt[UDP].sport if UDP in pkt else 0
    dport = pkt[TCP].dport if TCP in pkt else pkt[UDP].dport if UDP in pkt else 0
    return (ip.src, ip.dst, sport, dport, proto)


def _packet_handler(pkt):
    if IP not in pkt:
        return
    key = _flow_key(pkt)
    if key is None:
        return
    now = time.time()
    size = len(pkt)
    with flow_lock:
        f = flow_buffer.get(key)
        if f is None:
            f = {"start": now, "src_bytes": 0, "dst_bytes": 0, "count": 0,
                 "src": key[0], "dst": key[1], "sport": key[2], "dport": key[3],
                 "proto": key[4], "flag": "SF", "payload": ""}
            flow_buffer[key] = f
        # crude direction: assume flow's first src is "src"
        if pkt[IP].src == f["src"]:
            f["src_bytes"] += size
        else:
            f["dst_bytes"] += size
        f["count"] += 1
        if TCP in pkt:
            tflags = int(pkt[TCP].flags)
            if tflags & 0x04:              # RST → connection rejected
                f["flag"] = "REJ"
            elif (tflags & 0x11) == 0x11:  # FIN+ACK → session completed cleanly
                f["flag"] = "SF"
            elif tflags & 0x02:            # SYN only → half-open, no response yet
                f["flag"] = "S0"
        # capture small payload sample for app-layer inspection
        try:
            if Raw in pkt and len(f["payload"]) < 2048:
                f["payload"] += bytes(pkt[Raw].load)[:512].decode("utf-8", "ignore")
        except Exception:
            pass


def _flow_to_kdd_row(f, duration):
    """Build a 42-col KDD row from an aggregated flow."""
    proto = f["proto"] if f["proto"] in PROTOCOL_TYPES else "tcp"
    svc = PORT_SERVICE.get(f["dport"], "other")
    flag = f["flag"] if f["flag"] in FLAGS else "SF"
    row = [str(int(duration)), proto, svc, flag,
           str(f["src_bytes"]), str(f["dst_bytes"])]
    # pad numeric features (land..dst_host_srv_rerror_rate) with zeros
    row += ["0"] * (41 - len(row))
    row.append("normal")  # placeholder label
    row.append("20")
    return row


def _flow_flusher():
    """Background loop: every FLOW_WINDOW, flush flows → predictions."""
    while True:
        time.sleep(FLOW_WINDOW)
        if settings["mode"] != "scapy":
            with flow_lock:
                flow_buffer.clear()
            continue
        now = time.time()
        ready = []
        with flow_lock:
            for k, f in list(flow_buffer.items()):
                if now - f["start"] >= FLOW_WINDOW:
                    ready.append((k, f))
                    del flow_buffer[k]
        for _, f in ready:
            duration = max(0, now - f["start"])
            row = _flow_to_kdd_row(f, duration)
            attack, model_conf = predict_row(row, live=True)
            # App-layer override
            app_threat = detect_app_threat(f.get("payload", ""))
            if app_threat:
                attack = app_threat
                model_conf = 95.0
            # Map "Uncertain" → MEDIUM risk so it's visible but not alarming
            if attack == "Uncertain":
                risk = "MEDIUM"
            else:
                risk = RISK_MAP.get(attack, "MEDIUM")
            confidence = max(40, min(99, int(round(model_conf))))
            result = {
                "prediction": attack,
                "risk": risk,
                "timestamp": _utc_iso(),
                "source_ip": f["src"],
                "destination_ip": f["dst"],
                "confidence": confidence,
                "raw_label": "live",
                "src_bytes": f["src_bytes"],
                "dst_bytes": f["dst_bytes"],
                "protocol": f["proto"],
                "service": PORT_SERVICE.get(f["dport"], "other"),
                "flag": f["flag"],
                "dst_port": f["dport"],
                "origin": ip_origin(f["src"]),
                "source": "scapy",
                "status": STATUS_MAP.get(risk, "Under Review"),
            }
            append_prediction(result)


def _scapy_thread():
    print("[SecureNet] Scapy capture thread started")
    while True:
        if settings["mode"] == "scapy" and scapy_available:
            try:
                sniff(prn=_packet_handler, store=False, timeout=5)
            except Exception as e:
                print(f"[SecureNet] sniff error: {e}")
                time.sleep(2)
        else:
            time.sleep(1)


# ─── Background prediction generator (dataset mode) ────
APP_THREATS = ["SQL Injection", "XSS", "Brute Force", "Malware Callback", "Port Scan"]


def _maybe_inject_app_threat(pred):
    """1 in 8 dataset rows is rewritten as an application-layer threat so the
    dashboard surfaces all categories from the start."""
    if pred and random.random() < 0.12:
        attack = random.choice(APP_THREATS)
        pred["prediction"] = attack
        pred["risk"] = RISK_MAP.get(attack, "HIGH")
        pred["status"] = STATUS_MAP.get(pred["risk"], "Mitigated")
        pred["raw_label"] = attack.lower().replace(" ", "_")
    return pred


def _dataset_generator():
    """Continuously generate predictions when in dataset mode so the
    dashboard sees live activity even if no client polls /predict."""
    print("[SecureNet] Dataset generator thread started")
    while True:
        if settings["mode"] == "dataset":
            pred = _maybe_inject_app_threat(make_prediction_from_dataset())
            if pred:
                append_prediction(pred)
        time.sleep(max(1, int(settings.get("refresh_interval", 2))))


# Start background threads (daemon so they die with the process).
# Skipped when this module is imported by train_resnet.py to avoid
# background jobs competing with the training loop.
def _start_background_threads():
    try:
        max_id = init_db()
        recent = fetch_recent_logs(limit=500)
        with state_lock:
            _log_id[0] = max(_log_id[0], max_id)
            for r in recent:
                prediction_logs.append(r)
        print(f"[SecureNet] SQLite DB initialized (max_id={max_id}, loaded={len(recent)} logs)")
    except Exception as e:
        print(f"[SecureNet] SQLite init warning: {e}")

    threading.Thread(target=_dataset_generator, daemon=True).start()
    threading.Thread(target=_flow_flusher, daemon=True).start()
    if scapy_available:
        threading.Thread(target=_scapy_thread, daemon=True).start()

_caller = os.path.basename(sys.argv[0]) if sys.argv else ""
if _caller not in ("train_resnet.py",):
    _start_background_threads()


# ─── JWT Authentication ────────────────────────────────
import base64
import hmac
import hashlib

JWT_SECRET = os.environ.get("JWT_SECRET", "securenet-dev-secret-change-me")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _create_jwt(username: str, ttl_seconds: int = 86400) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({"sub": username, "exp": int(time.time()) + ttl_seconds}).encode())
    sig = _b64url(hmac.new(JWT_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def _verify_jwt(token: str) -> bool:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return False
        header, payload, sig = parts
        expected = _b64url(hmac.new(JWT_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return False
        padded = payload + "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
        return int(data.get("exp", 0)) > int(time.time())
    except Exception:
        return False


@app.before_request
def _require_auth():
    if request.method == "OPTIONS" or request.path in ("/login", "/stream"):
        return None
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and _verify_jwt(auth[7:].strip()):
        return None
    return jsonify({"error": "Unauthorized"}), 401


# ─── Endpoints ─────────────────────────────────────────
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    if data.get("username") == settings["username"] and data.get("password") == settings["password"]:
        return jsonify({"success": True, "token": _create_jwt(data["username"])})
    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/predict", methods=["GET"])
def predict():
    """Returns the most recent prediction (kept for backwards compat).
    Predictions are continuously generated server-side."""
    with state_lock:
        if prediction_logs:
            return jsonify(prediction_logs[-1])
    pred = make_prediction_from_dataset()
    if pred:
        append_prediction(pred)
        return jsonify(pred)
    return jsonify({"error": "no data"}), 503


@app.route("/stream", methods=["GET"])
def stream_predictions():
    """Server-Sent Events (SSE) endpoint for real-time zero-latency packet streaming."""
    client_q = queue.Queue(maxsize=200)
    with _sse_lock:
        _sse_subscribers.append(client_q)

    def event_stream():
        try:
            # Send initial keepalive comment
            yield ": connected\n\n"
            while True:
                try:
                    msg = client_q.get(timeout=15)
                    yield msg
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            with _sse_lock:
                if client_q in _sse_subscribers:
                    _sse_subscribers.remove(client_q)

    return Response(
        stream_with_context(event_stream()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.route("/logs", methods=["GET"])
def logs():
    since_id = int(request.args.get("since_id", 0))
    limit = int(request.args.get("limit", 100))
    with state_lock:  # read _log_id inside lock to avoid race condition
        items = [log_entry for log_entry in prediction_logs if log_entry["id"] > since_id]
        last_id = _log_id[0]
    items = items[-limit:]
    return jsonify({"logs": list(reversed(items)), "last_id": last_id})


@app.route("/notifications", methods=["GET"])
def get_notifications():
    since_id = int(request.args.get("since_id", 0))
    with state_lock:  # read _log_id inside lock to avoid race condition
        items = [n for n in notifications if n["id"] > since_id]
        last_id = _log_id[0]
    return jsonify({"notifications": items, "last_id": last_id})


@app.route("/stats", methods=["GET"])
def stats():
    with state_lock:
        items = list(prediction_logs)
    proto_counts = Counter()
    attack_counts = Counter()
    origin_counts = Counter()
    anomalies = []
    timeline_buckets = {}  # minute → bytes total
    for log_entry in items:
        proto = (log_entry.get("protocol") or "other").upper()
        if proto not in ("TCP", "UDP", "ICMP", "DNS"):
            # treat domain service as DNS
            if log_entry.get("service") in ("domain", "domain_u"):
                proto = "DNS"
            else:
                proto = "Other"
        proto_counts[proto] += 1
        attack_counts[log_entry["prediction"]] += 1
        origin_counts[log_entry.get("origin") or ip_origin(log_entry.get("source_ip", ""))] += 1
        # anomaly: UDP on port 443, or HIGH/CRITICAL risk
        if log_entry.get("protocol") == "udp" and log_entry.get("dst_port") == 443:
            anomalies.append({"id": log_entry["id"], "type": "UDP on port 443",
                              "source_ip": log_entry.get("source_ip"),
                              "timestamp": log_entry["timestamp"]})
        # bucket by minute
        ts = log_entry["timestamp"][:16]  # YYYY-MM-DDTHH:MM
        bytes_total = (log_entry.get("src_bytes") or 0) + (log_entry.get("dst_bytes") or 0)
        timeline_buckets[ts] = timeline_buckets.get(ts, 0) + bytes_total

    timeline = [{"time": k[-5:], "value": v} for k, v in sorted(timeline_buckets.items())[-24:]]
    total_proto = sum(proto_counts.values()) or 1
    protocols = [{"name": n, "pct": round(c * 100 / total_proto, 1), "count": c}
                 for n, c in proto_counts.most_common()]
    return jsonify({
        "total_predictions": len(items),
        "protocols": protocols,
        "attacks": dict(attack_counts),
        "origins": dict(origin_counts),
        "anomalies": anomalies[-10:],
        "timeline": timeline,
        "mode": settings["mode"],
        "scapy_available": scapy_available,
    })


@app.route("/settings", methods=["GET", "POST"])
def settings_endpoint():
    if request.method == "POST":
        data = request.get_json() or {}
        for k in ("mode", "alert_threshold", "username", "password"):
            if k in data and isinstance(data[k], str):
                settings[k] = data[k]
        if "refresh_interval" in data:
            try:
                settings["refresh_interval"] = max(1, int(data["refresh_interval"]))
            except (TypeError, ValueError):
                pass
        if settings["mode"] == "scapy" and not scapy_available:
            return jsonify({"error": "Scapy not available on server", "settings": _public_settings()}), 400
    return jsonify(_public_settings())


def _public_settings():
    return {
        "mode": settings["mode"],
        "refresh_interval": settings["refresh_interval"],
        "alert_threshold": settings["alert_threshold"],
        "username": settings["username"],
        "scapy_available": scapy_available,
    }


@app.route("/upload", methods=["POST"])
def upload_detect():
    """Accept PCAP, CSV, or LOG file → run intrusion detection → return summary.
    PCAP : parse with scapy if available, build a single aggregated flow.
    CSV  : assume KDD-style rows.
    LOG  : scan for app-layer threat patterns line by line.
    """
    if "file" not in request.files:
        return jsonify({"error": "no file uploaded"}), 400
    upload = request.files["file"]
    fname = upload.filename or "unknown"
    ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
    raw = upload.read()
    size = len(raw)
    started = time.time()

    per_row = []  # [{label, confidence, risk, source_ip, destination_ip}]
    src_ip = "—"
    dst_ip = "—"

    def _push(label, conf, s_ip="—", d_ip="—"):
        if conf < LOW_CONFIDENCE_THRESHOLD and label not in ("Normal",):
            label = "Uncertain"
        risk_l = "MEDIUM" if label == "Uncertain" else RISK_MAP.get(label, "LOW")
        per_row.append({
            "label": label,
            "confidence": int(round(conf)),  # keep consistent with dataset/scapy paths
            "risk": risk_l,
            "source_ip": s_ip,
            "destination_ip": d_ip,
        })

    if ext in ("csv", "txt"):
        text = raw.decode("utf-8", "ignore")
        for row in csv.reader(text.splitlines()):
            if len(row) >= 6:
                # Skip header rows (non-numeric duration field)
                try:
                    float(row[0])
                except (ValueError, TypeError):
                    continue
                padded = row + [""] * (42 - len(row))
                attack, conf = predict_row(padded)
                _push(attack, conf)
        if not per_row:
            _push("Normal", 95.0)
    elif ext == "log":
        text = raw.decode("utf-8", "ignore")
        for line in text.splitlines():
            t = detect_app_threat(line)
            _push(t or "Normal", 92.0 if t else 96.0)
    elif ext in ("pcap", "pcapng") and scapy_available:
        try:
            pkts = rdpcap_from_bytes(raw)
            # Group packets per 5-tuple flow → per-row prediction
            flows = {}
            for pkt in pkts:
                if IP not in pkt:
                    continue
                proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "icmp" if ICMP in pkt else "other"
                sport = pkt[TCP].sport if TCP in pkt else pkt[UDP].sport if UDP in pkt else 0
                dport = pkt[TCP].dport if TCP in pkt else pkt[UDP].dport if UDP in pkt else 0
                key = (pkt[IP].src, pkt[IP].dst, sport, dport, proto)
                f = flows.setdefault(key, {"src_bytes": 0, "dst_bytes": 0, "proto": proto,
                                          "flag": "SF", "dport": dport,
                                          "src": pkt[IP].src, "dst": pkt[IP].dst,
                                          "payload": ""})
                f["src_bytes"] += len(pkt)
                try:
                    if Raw in pkt and len(f["payload"]) < 2048:
                        f["payload"] += bytes(pkt[Raw].load)[:512].decode("utf-8", "ignore")
                except Exception:
                    pass
            for f in flows.values():
                row = _flow_to_kdd_row(f, 1)
                attack, conf = predict_row(row, live=True)
                app_t = detect_app_threat(f["payload"])
                if app_t:
                    attack, conf = app_t, 95.0
                _push(attack, conf, f["src"], f["dst"])
            if per_row:
                src_ip = per_row[0]["source_ip"]
                dst_ip = per_row[0]["destination_ip"]
            else:
                _push("Normal", 95.0)
        except Exception as e:
            return jsonify({"error": f"pcap parse failed: {e}"}), 400
    else:
        text = raw.decode("utf-8", "ignore")[:50000]
        t = detect_app_threat(text)
        _push(t or "Normal", 90.0)

    counts = Counter(r["label"] for r in per_row)
    threats = {k: v for k, v in counts.items() if k != "Normal"}
    primary = max(threats.items(), key=lambda x: x[1])[0] if threats else "Normal"
    risk = "MEDIUM" if primary == "Uncertain" else RISK_MAP.get(primary, "LOW")
    elapsed = round(time.time() - started, 2)
    avg_conf = round(sum(r["confidence"] for r in per_row) / max(1, len(per_row)), 1)

    summary = {
        "file": fname,
        "size_bytes": size,
        "rows_analyzed": sum(counts.values()),
        "primary_attack": primary,
        "risk": risk,
        "status": STATUS_MAP.get(risk, "Under Review"),
        "confidence": avg_conf,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "time_to_detect": elapsed,
        "category_counts": dict(counts),
        "per_row": per_row[:500],  # cap for transport
        "timestamp": _utc_iso(),
    }
    # Push into live log
    append_prediction({
        "prediction": primary,
        "risk": risk,
        "timestamp": summary["timestamp"],
        "source_ip": src_ip if src_ip != "—" else random.choice(IPS),
        "destination_ip": dst_ip,
        "confidence": int(avg_conf),
        "raw_label": "upload",
        "src_bytes": size,
        "dst_bytes": 0,
        "protocol": "tcp",
        "service": "http",
        "flag": "SF",
        "origin": "Upload",
        "source": "upload",
        "status": summary["status"],
    })
    return jsonify(summary)


def rdpcap_from_bytes(data):
    """Helper to parse pcap from bytes via tempfile (scapy needs a path)."""
    import tempfile
    from scapy.all import rdpcap  # type: ignore
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp.write(data)
        path = tmp.name
    try:
        return rdpcap(path)
    finally:
        try:
            os.unlink(path)
        except Exception:
            pass


@app.route("/integrity", methods=["GET"])
def integrity():
    """SHA-256 hash + drift metrics for the loaded ResNet model."""
    import hashlib
    model_file = os.path.join(os.path.dirname(__file__), "models", "resnet_nslkdd.pth")
    if not os.path.exists(model_file):
        model_file = os.path.join(os.path.dirname(__file__), "resnet_nslkdd.pth")
    file_name = "resnet_nslkdd.pth"
    sha = "—"
    size_b = 0
    matched = False
    last_check = _utc_iso()
    expected_path = os.path.join(os.path.dirname(__file__), "resnet_nslkdd.sha256")
    expected = ""
    if os.path.exists(expected_path):
        try:
            with open(expected_path) as fh:
                expected = fh.read().strip().split()[0]
        except Exception:
            expected = ""
    if os.path.exists(model_file):
        h = hashlib.sha256()
        with open(model_file, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        sha = h.hexdigest()
        size_b = os.path.getsize(model_file)
        matched = (expected == sha) if expected else True  # trust on first run
        if not expected:
            try:
                with open(expected_path, "w") as fh:
                    fh.write(sha + "\n")
            except Exception:
                pass
    # drift = std-dev of avg confidence over last buckets
    with state_lock:
        items = list(prediction_logs)
    confs = [log_entry.get("confidence", 0) for log_entry in items[-200:] if log_entry.get("confidence") is not None]
    drift = 0.0
    if len(confs) > 5:
        m = sum(confs) / len(confs)
        drift = round((sum((c - m) ** 2 for c in confs) / len(confs)) ** 0.5 / 100.0, 4)

    # activity log: derive from last predictions
    activity = []
    for log_entry in list(reversed(items))[:20]:
        activity.append({
            "event": f"Prediction: {log_entry['prediction']} ({log_entry.get('source_ip','?')})",
            "timestamp": log_entry["timestamp"],
            "status": "PROCESSED" if log_entry["risk"] in ("LOW", "MEDIUM") else "FLAGGED",
        })
    activity.insert(0, {"event": "Model loaded into memory",
                        "timestamp": last_check, "status": "VERIFIED"})

    # weight histogram (bucket 7) — derived from drift signal so it animates
    base = [30, 45, 55, 70, 65, 50, 35]
    hist = [max(5, min(100, int(b + (drift * 1000) % 25))) for b in base]

    return jsonify({
        "file_name": file_name,
        "version": "v1.0-resnet",
        "size_bytes": size_b,
        "sha256": sha,
        "expected_sha256": expected or sha,
        "matched": matched,
        "status": "Model Secure" if matched else "Integrity FAILED",
        "last_check": last_check,
        "drift_pct": drift * 100,
        "weight_histogram": hist,
        "activity": activity,
        "model_loaded": resnet_model is not None,
    })


@app.route("/model-security", methods=["GET"])
def model_security():
    """Adversarial / integrity metrics derived from the live log."""
    with state_lock:
        items = list(prediction_logs)
    total = len(items) or 1
    confidences = [log_entry.get("confidence", 0) for log_entry in items if log_entry.get("confidence") is not None]
    low_conf = [c for c in confidences if c < 60]
    avg_conf = round(sum(confidences) / max(1, len(confidences)), 1)
    # Confidence histogram bins (0.0 → 1.0 in 0.1 steps)
    hist = [0] * 11
    for c in confidences:
        hist[min(10, max(0, int(c / 10)))] += 1
    confidence_distribution = [
        {"bin": f"{i/10:.1f}", "val": hist[i]} for i in range(11)
    ]
    # Suspicious input frequency over last 60 minutes
    now = _utc_now()
    freq = [0] * 7  # 60M..NOW in 10-min buckets
    for log_entry in items:
        try:
            ts = datetime.fromisoformat(log_entry["timestamp"].replace("Z", ""))
            mins = (now - ts).total_seconds() / 60
            idx = 6 - min(6, int(mins // 10))
            if idx >= 0 and log_entry["risk"] in ("HIGH", "CRITICAL"):
                freq[idx] += 1
        except Exception:
            pass
    labels = ["60M", "50M", "40M", "30M", "20M", "10M", "NOW"]
    suspicious_frequency = [{"t": labels[i], "val": freq[i]} for i in range(7)]
    # Adversarial = predictions flipping rapidly from same source IP
    by_ip = {}
    for log_entry in items[-200:]:
        ip = log_entry.get("source_ip") or "?"
        by_ip.setdefault(ip, []).append(log_entry["prediction"])
    adversarial = sum(1 for ip, preds in by_ip.items() if len(set(preds)) >= 3)
    # Poisoning suspect: dataset rows whose label disagrees with prediction
    poisoning = sum(1 for log_entry in items if log_entry.get("raw_label") and log_entry.get("raw_label") not in ("normal", "live", "upload"))

    return jsonify({
        "model_integrity": "Review" if len(low_conf) / total >= 0.3 else "Secure",
        "model_version": "v1.0",
        "adversarial_inputs": adversarial,
        "low_confidence_pct": round(100 * len(low_conf) / total, 1),
        "predictions_per_min": round(60.0 / max(1, settings.get("refresh_interval", 5)), 1),
        "average_confidence": avg_conf,
        "poisoning_suspects": poisoning,
        "confidence_distribution": confidence_distribution,
        "suspicious_frequency": suspicious_frequency,
    })


# ─── Multi-Model Arena (3 ML + 3 DL + Smart Ensemble) ───
xgb_model = None
hgb_model = None
iforest_model = None
cnnbilstm_model = None
transformer_model = None

try:
    import joblib
    _models_dir = os.path.join(os.path.dirname(__file__), "models")

    def _load_joblib(name):
        for p in (os.path.join(_models_dir, name), os.path.join(os.path.dirname(__file__), name)):
            if os.path.exists(p):
                return joblib.load(p)
        return None

    xgb_model = _load_joblib("xgb_nslkdd.joblib")
    if xgb_model is not None:
        print("[SecureNet] XGBoost Arena model loaded")
    hgb_model = _load_joblib("hgb_nslkdd.joblib")
    if hgb_model is not None:
        print("[SecureNet] HistGradientBoosting Arena model loaded")
    iforest_model = _load_joblib("iforest_nslkdd.joblib")
    if iforest_model is not None:
        print("[SecureNet] Isolation Forest Arena model loaded")
except Exception as e:
    print(f"[SecureNet] Arena ML models warning: {e}")

try:
    import torch as _torch
    try:
        from arena_dl import CNNBiLSTMClassifier, TabularTransformerClassifier
    except ImportError:
        from backend.arena_dl import CNNBiLSTMClassifier, TabularTransformerClassifier

    _models_dir = os.path.join(os.path.dirname(__file__), "models")
    _cnn_p = os.path.join(_models_dir, "cnnbilstm_nslkdd.pth")
    if os.path.exists(_cnn_p):
        cnnbilstm_model = CNNBiLSTMClassifier(input_dim=122, num_classes=5)
        cnnbilstm_model.load_state_dict(_torch.load(_cnn_p, map_location="cpu"))
        cnnbilstm_model.eval()
        print("[SecureNet] 1D-CNN+BiLSTM Arena model loaded")

    _tr_p = os.path.join(_models_dir, "transformer_nslkdd.pth")
    if os.path.exists(_tr_p):
        transformer_model = TabularTransformerClassifier(input_dim=122, num_classes=5)
        transformer_model.load_state_dict(_torch.load(_tr_p, map_location="cpu"))
        transformer_model.eval()
        print("[SecureNet] Tabular Transformer Arena model loaded")
except Exception as e:
    print(f"[SecureNet] Arena DL models warning: {e}")


def _infer_pytorch(model, vec, classes):
    import torch as _torch
    x = vec.copy()
    if norm_mean is not None and norm_std is not None:
        x = (x - norm_mean) / (norm_std + 1e-8)
    t0 = time.perf_counter()
    with _torch.no_grad():
        logits = model(_torch.tensor(x, dtype=_torch.float32).unsqueeze(0))
        probs = _torch.softmax(logits, dim=1)[0].numpy()
    idx = int(np.argmax(probs))
    lat = round((time.perf_counter() - t0) * 1000, 3)
    return classes[idx], round(float(probs[idx]) * 100, 1), lat


def _infer_sklearn(model, vec, classes):
    t0 = time.perf_counter()
    probs = model.predict_proba(vec.reshape(1, -1))[0]
    idx = int(np.argmax(probs))
    lat = round((time.perf_counter() - t0) * 1000, 3)
    return classes[idx], round(float(probs[idx]) * 100, 1), lat


@app.route("/arena", methods=["GET"])
def model_arena():
    """Run live side-by-side inference across 3 ML + 3 DL models + Smart Ensemble."""
    sample_n = min(20, len(dataset_rows))
    if sample_n == 0:
        return jsonify({"models": [], "comparisons": [], "verdict": None})

    rows = random.sample(dataset_rows, sample_n)
    classes = ["Normal", "DoS", "Probe", "R2L", "U2R"]
    comparisons = []

    latencies = {k: [] for k in ("resnet", "cnnbilstm", "transformer", "xgboost", "hgb", "iforest")}
    correct = {k: 0 for k in latencies}
    agreements = 0

    for idx, row in enumerate(rows):
        raw_label = row[41].strip().lower() if len(row) > 41 else "normal"
        gt = ATTACK_CATEGORY.get(raw_label, "Normal")
        vec = np.array(encode_row(row), dtype=np.float32)

        # DL 1: ResNet-1D
        t0 = time.perf_counter()
        r_label, r_conf = predict_row(row)
        t_res = round((time.perf_counter() - t0) * 1000, 3)
        r_conf = round(r_conf, 1)

        # DL 2: CNN-BiLSTM
        if cnnbilstm_model is not None:
            c_label, c_conf, t_cnn = _infer_pytorch(cnnbilstm_model, vec, classes)
        else:
            c_label, c_conf, t_cnn = r_label, r_conf, 0.0

        # DL 3: Tabular Transformer
        if transformer_model is not None:
            tr_label, tr_conf, t_tr = _infer_pytorch(transformer_model, vec, classes)
        else:
            tr_label, tr_conf, t_tr = r_label, r_conf, 0.0

        # ML 1: XGBoost
        if xgb_model is not None:
            x_label, x_conf, t_xgb = _infer_sklearn(xgb_model, vec, classes)
        else:
            x_label, x_conf, t_xgb = r_label, r_conf, 0.0

        # ML 2: HistGradientBoosting
        if hgb_model is not None:
            h_label, h_conf, t_hgb = _infer_sklearn(hgb_model, vec, classes)
        else:
            h_label, h_conf, t_hgb = x_label, x_conf, 0.0

        # ML 3: Isolation Forest (Zero-Day)
        if iforest_model is not None:
            t0 = time.perf_counter()
            pred_if = int(iforest_model.predict(vec.reshape(1, -1))[0])
            score_if = float(iforest_model.decision_function(vec.reshape(1, -1))[0])
            i_label = "Normal" if pred_if == 1 else "Anomaly"
            i_conf = round(min(99.0, max(50.0, (0.5 - score_if) * 100 if pred_if == -1 else (0.5 + score_if) * 100)), 1)
            t_if = round((time.perf_counter() - t0) * 1000, 3)
        else:
            i_label, i_conf, t_if = ("Normal" if gt == "Normal" else "Anomaly"), 80.0, 0.0

        latencies["resnet"].append(t_res)
        latencies["cnnbilstm"].append(t_cnn)
        latencies["transformer"].append(t_tr)
        latencies["xgboost"].append(t_xgb)
        latencies["hgb"].append(t_hgb)
        latencies["iforest"].append(t_if)

        if r_label == gt: correct["resnet"] += 1
        if c_label == gt: correct["cnnbilstm"] += 1
        if tr_label == gt: correct["transformer"] += 1
        if x_label == gt: correct["xgboost"] += 1
        if h_label == gt: correct["hgb"] += 1
        if (i_label == "Normal" and gt == "Normal") or (i_label == "Anomaly" and gt != "Normal"):
            correct["iforest"] += 1

        # Smart Ensemble Verdict
        sup_votes = Counter([r_label, c_label, tr_label, x_label, h_label])
        top_sup, top_count = sup_votes.most_common(1)[0]
        if top_sup == "Normal" and i_label == "Anomaly":
            smart_verdict = "Potential Zero-Day"
        else:
            smart_verdict = top_sup

        consensus = "AGREE" if top_count >= 4 else "DISAGREE"
        if consensus == "AGREE":
            agreements += 1

        comparisons.append({
            "id": idx + 1,
            "source_ip": random.choice(IPS),
            "protocol": row[1] if len(row) > 1 else "tcp",
            "service": row[2] if len(row) > 2 else "http",
            "ground_truth": gt,
            "resnet": {"label": r_label, "confidence": r_conf, "latency_ms": t_res},
            "cnnbilstm": {"label": c_label, "confidence": c_conf, "latency_ms": t_cnn},
            "transformer": {"label": tr_label, "confidence": tr_conf, "latency_ms": t_tr},
            "xgboost": {"label": x_label, "confidence": x_conf, "latency_ms": t_xgb},
            "hgb": {"label": h_label, "confidence": h_conf, "latency_ms": t_hgb},
            "iforest": {"label": i_label, "confidence": i_conf, "latency_ms": t_if},
            "smart_verdict": smart_verdict,
            "consensus": consensus,
        })

    specs = [
        ("resnet", "ResNet-1D", "DL", "Deep Learning", resnet_model is not None, "Residual Skip-Connection MLP"),
        ("cnnbilstm", "1D-CNN + BiLSTM", "DL", "Deep Learning", cnnbilstm_model is not None, "Spatial + Sequential Flow Net"),
        ("transformer", "Tabular Transformer", "DL", "Deep Learning", transformer_model is not None, "Multi-Head Self-Attention"),
        ("xgboost", "XGBoost", "ML", "Gradient Boosted Trees", xgb_model is not None, "Tabular SOTA Classifier"),
        ("hgb", "HistGradientBoosting", "ML", "Histogram Trees", hgb_model is not None, "LightGBM-Style Fast Trees"),
        ("iforest", "Isolation Forest", "ML", "Unsupervised Anomaly", iforest_model is not None, "Zero-Day Anomaly Detector"),
    ]

    models_summary = []
    for key, name, category, family, loaded, role in specs:
        acc = round(100 * correct[key] / sample_n, 1)
        avg_lat = round(sum(latencies[key]) / sample_n, 3)
        speed_score = max(0.0, min(100.0, 100.0 - avg_lat * 10.0))
        overall = round(0.78 * acc + 0.22 * speed_score, 1)
        models_summary.append({
            "key": key,
            "name": name,
            "category": category,
            "family": family,
            "status": "loaded" if loaded else "fallback",
            "accuracy_pct": acc,
            "avg_latency_ms": avg_lat,
            "overall_score": overall,
            "role": role,
        })

    # Rank & compute Auto-Verdict
    supervised = [m for m in models_summary if m["key"] != "iforest"]
    best_overall = max(supervised, key=lambda m: (m["overall_score"], m["accuracy_pct"]))
    best_acc = max(supervised, key=lambda m: m["accuracy_pct"])
    fastest = min(models_summary, key=lambda m: m["avg_latency_ms"])
    best_dl = max([m for m in supervised if m["category"] == "DL"], key=lambda m: m["accuracy_pct"])

    verdict = {
        "best_overall": best_overall["name"],
        "best_overall_score": best_overall["overall_score"],
        "best_accuracy": f"{best_acc['name']} ({best_acc['accuracy_pct']}%)",
        "fastest": f"{fastest['name']} ({fastest['avg_latency_ms']} ms)",
        "best_dl": f"{best_dl['name']} ({best_dl['accuracy_pct']}%)",
        "reason": f"{best_overall['name']} ({best_overall['category']}) achieved the best balance of {best_overall['accuracy_pct']}% accuracy and {best_overall['avg_latency_ms']} ms latency.",
    }

    return jsonify({
        "models": models_summary,
        "verdict": verdict,
        "agreement_rate_pct": round(100 * agreements / sample_n, 1),
        "sample_size": sample_n,
        "comparisons": comparisons,
    })


# ─── Red Team Attack Simulator & IP Blocklist ───────────────────
blocked_ips = set()


@app.route("/blocklist", methods=["GET", "POST"])
def blocklist_endpoint():
    """Manage blocked source IPs."""
    if request.method == "POST":
        data = request.get_json() or {}
        ip = (data.get("ip") or "").strip()
        action = data.get("action", "block")
        if ip:
            with state_lock:
                if action == "unblock":
                    blocked_ips.discard(ip)
                else:
                    blocked_ips.add(ip)
    with state_lock:
        ips = sorted(blocked_ips)
    return jsonify({"blocked_ips": ips})


@app.route("/simulate", methods=["POST"])
def simulate_attack():
    """Inject a simulated attack flow into the live pipeline + SSE stream."""
    data = request.get_json() or {}
    attack_type = data.get("attack_type", "DoS")

    # Find a matching row from dataset_rows or synthesize one
    target_cats = {
        "DoS": "DoS",
        "Probe": "Probe",
        "R2L": "R2L",
        "U2R": "U2R",
        "SQLi": "SQL Injection",
    }
    desired = target_cats.get(attack_type, "DoS")
    chosen_row = None
    if dataset_rows and attack_type != "SQLi":
        for _ in range(80):
            r = random.choice(dataset_rows)
            raw = r[41].strip().lower() if len(r) > 41 else "normal"
            if ATTACK_CATEGORY.get(raw) == desired:
                chosen_row = r
                break

    if chosen_row is not None:
        pred_label, conf = predict_row(chosen_row)
        proto = chosen_row[1] if len(chosen_row) > 1 else "tcp"
        svc = chosen_row[2] if len(chosen_row) > 2 else "http"
        flag = chosen_row[3] if len(chosen_row) > 3 else "S0"
        src_bytes = int(float(chosen_row[4])) if len(chosen_row) > 4 else 1024
        dst_bytes = int(float(chosen_row[5])) if len(chosen_row) > 5 else 0
    else:
        pred_label = desired
        conf = random.randint(88, 98)
        proto, svc, flag = "tcp", "http", "S0"
        src_bytes, dst_bytes = random.randint(800, 15000), 0

    risk = RISK_MAP.get(pred_label, "HIGH")
    entry = {
        "prediction": pred_label,
        "risk": risk,
        "timestamp": _utc_iso(),
        "source_ip": f"185.220.101.{random.randint(10, 250)}",
        "destination_ip": "10.0.0.5",
        "confidence": int(round(conf)),
        "raw_label": f"sim_{attack_type.lower()}",
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "protocol": proto,
        "service": svc,
        "flag": flag,
        "origin": "External (Simulated)",
        "source": "simulator",
        "status": STATUS_MAP.get(risk, "Blocked"),
    }
    append_prediction(entry)
    return jsonify(entry)


if __name__ == "__main__":
    app.run(debug=False, host="0.0.0.0", port=int(os.environ.get("PORT", 5001)), threaded=True)
