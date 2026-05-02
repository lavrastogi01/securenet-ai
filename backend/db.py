import os
import sqlite3
import threading
from typing import Any, Dict, List, Optional

DB_PATH = os.path.join(os.path.dirname(__file__), "securenet.db")
_db_lock = threading.Lock()


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> int:
    """Initialize SQLite database with WAL mode and return the current max log ID."""
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS prediction_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    prediction TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    confidence INTEGER,
                    raw_label TEXT,
                    src_bytes INTEGER DEFAULT 0,
                    dst_bytes INTEGER DEFAULT 0,
                    protocol TEXT,
                    service TEXT,
                    flag TEXT,
                    dst_port INTEGER,
                    origin TEXT,
                    source TEXT,
                    status TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON prediction_logs(timestamp);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_logs_risk ON prediction_logs(risk);"
            )
            conn.commit()
            cur = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM prediction_logs")
            row = cur.fetchone()
            return int(row["max_id"]) if row else 0
        finally:
            conn.close()


def insert_log(entry: Dict[str, Any]) -> int:
    """Insert a prediction log entry into SQLite and return its assigned ID."""
    with _db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute(
                """
                INSERT INTO prediction_logs (
                    prediction, risk, timestamp, source_ip, destination_ip,
                    confidence, raw_label, src_bytes, dst_bytes, protocol,
                    service, flag, dst_port, origin, source, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.get("prediction", "Unknown"),
                    entry.get("risk", "MEDIUM"),
                    entry.get("timestamp", ""),
                    entry.get("source_ip"),
                    entry.get("destination_ip"),
                    entry.get("confidence"),
                    entry.get("raw_label"),
                    entry.get("src_bytes", 0),
                    entry.get("dst_bytes", 0),
                    entry.get("protocol"),
                    entry.get("service"),
                    entry.get("flag"),
                    entry.get("dst_port"),
                    entry.get("origin"),
                    entry.get("source"),
                    entry.get("status"),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()


def fetch_recent_logs(limit: int = 500, since_id: int = 0) -> List[Dict[str, Any]]:
    """Fetch recent logs from SQLite ordered oldest-to-newest (or newest-first if needed)."""
    with _db_lock:
        conn = _get_conn()
        try:
            if since_id > 0:
                cur = conn.execute(
                    "SELECT * FROM prediction_logs WHERE id > ? ORDER BY id DESC LIMIT ?",
                    (since_id, limit),
                )
            else:
                cur = conn.execute(
                    "SELECT * FROM prediction_logs ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
            rows = [dict(r) for r in cur.fetchall()]
            rows.reverse()  # oldest -> newest to match deque order
            return rows
        finally:
            conn.close()
