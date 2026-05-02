# Network Intrusion Detection System (SecureNet)

An advanced Network Intrusion Detection System (NIDS) powered by a Deep Residual Neural Network (ResNet) trained on the NSL-KDD dataset. The system features a real-time React/TypeScript frontend dashboard and a Python/Flask backend capable of both live packet capture (via Scapy) and simulated dataset traffic.

## Features

- **Deep Learning Classifier**: ResNet-1D model trained on NSL-KDD for detecting DoS, Probe, R2L, and U2R attacks.
- **6-Model AI Arena (3 ML + 3 DL + Smart Ensemble)**: Live side-by-side benchmark comparing **ResNet-1D**, **1D-CNN + BiLSTM**, and **Tabular Transformer** against **XGBoost**, **HistGradientBoosting**, and **Isolation Forest** (Zero-Day Anomaly Detector) with automatic Champion Verdict and latency/consensus tracking.
- **SQLite Persistence & SSE Streaming**: Threat logs persist in `backend/securenet.db` and stream to the dashboard in real time via Server-Sent Events (`/stream`).
- **SOC & Red Team Tools**: Built-in Red Team Attack Simulator, Deep Packet Inspector with XAI explanations, `iptables` mitigation commands, and IP blocklist.
- **JWT Authentication**: HMAC-SHA256 bearer token protection for backend API endpoints.
- **Live Traffic Capture**: Uses Scapy for real-time packet sniffing and flow aggregation.
- **Application-layer Threat Detection**: Basic regex-based heuristics for identifying SQLi, XSS, and Malware callbacks in payloads.
- **Adversarial Security**: Built-in monitoring for model drift, low-confidence predictions, and adversarial input patterns.
- **Real-time Dashboard**: Modern React UI with live feeds, geographic origin mapping, and interactive charts.

## Prerequisites

- Node.js (v16+)
- Python 3.9+
- (Optional) `libpcap` for Scapy live capture capabilities

## Setup Instructions

### 1. Backend Setup

Navigate to the `backend` directory:
```bash
cd backend
```

Create and activate a virtual environment:
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

Install the required Python packages:
```bash
pip install -r requirements.txt
```

**Train the Models:**
Pre-trained models are already included in `backend/models/`. To retrain from scratch:
```bash
python train_resnet.py
python train_arena_models.py
```

### 2. Environment Configuration

Copy the `.env.example` file to `.env` in the root directory:
```bash
cp .env.example .env
```
Update `.env` with your desired secure credentials.

### 3. Frontend Setup

In the root directory, install the Node dependencies:
```bash
npm install
```

## Running the Application

**Start the Backend Server:**
In the `backend` directory (with your virtual environment activated):
```bash
python app.py
```
The Flask server will start on `http://localhost:5000`.

**Start the Frontend Server:**
In the root directory:
```bash
npm run dev
```
The React development server will start (typically on `http://localhost:8080`). Open this URL in your browser to access the dashboard.

## Login

By default, use the credentials specified in your `.env` file. If not set, it defaults to:
- **Username:** admin
- **Password:** 1234

## Docker Deployment

To run both backend and frontend with one command:
```bash
docker compose up --build
```

## 2-Minute Live Demo Flow (Interview Walkthrough)

1. **Login & Live Dashboard (`/dashboard`):**
   - Sign in with `admin` / `1234` (issues a signed HMAC-SHA256 JWT).
   - Show real-time traffic updates streaming over **SSE (`/stream`)** and persisted in **SQLite (`backend/securenet.db`)**.
2. **SOC & Red Team Simulation (`/threat-logs`):**
   - Click **Simulate DoS** or **Simulate SQLi** in the Red Team Attack Simulator bar.
   - Click any threat row to open the **Deep Packet Inspector (XAI)**, view the auto-generated `iptables` block rule, and toggle **Block IP in SOC**.
3. **6-Model AI Arena (`/model-arena`):**
   - Click **Run Live Benchmark** to evaluate 20 live flows across **3 DL** (`ResNet-1D`, `1D-CNN + BiLSTM`, `Tabular Transformer`) and **3 ML** (`XGBoost`, `HistGradientBoosting`, `Isolation Forest`) models.
   - Highlight the **Recommended Champion** verdict, latency comparison, and **Potential Zero-Day** escalation from Isolation Forest.

## Resume Summary

> Built **SecureNet AI**, a real-time Network Intrusion Detection System benchmarking 6 ML/DL models (`ResNet-1D`, `CNN-BiLSTM`, `Tabular Transformer`, `XGBoost`, `HistGradientBoosting`, `Isolation Forest`) with Flask SSE streaming, SQLite WAL persistence, JWT authentication, Docker Compose, and a React/TypeScript SOC dashboard.

## Project Structure

```text
securenet-ai-main/
├── backend/
│   ├── data/                  # NSL-KDD datasets & demo CSV
│   ├── models/                # Trained ResNet, CNN-BiLSTM, Transformer, XGBoost, HistGB, Isolation Forest & norm files
│   ├── app.py                 # Flask API, SSE stream, JWT auth & 6-model inference
│   ├── arena_dl.py            # Shared PyTorch CNN-BiLSTM & Tabular Transformer architectures
│   ├── db.py                  # SQLite WAL-mode persistence layer
│   ├── train_resnet.py        # ResNet training script
│   ├── train_arena_models.py  # 6-Model Arena training script (ML + DL)
│   ├── Dockerfile             # Backend container definition
│   └── requirements.txt       # Python dependencies
├── src/
│   ├── components/            # Reusable layout, sidebar, header, & UI components
│   ├── contexts/              # AuthContext & LiveDataContext (SSE + polling)
│   ├── pages/                 # Dashboard, ModelArena, ThreatLogs, ModelSecurity, etc.
│   ├── services/              # Typed API client with JWT auth headers
│   └── test/                  # Vitest unit tests
├── Dockerfile                 # Frontend multi-stage Nginx build
├── docker-compose.yml         # Full-stack container orchestration
├── package.json               # Frontend dependencies & scripts
└── README.md
```
