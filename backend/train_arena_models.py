"""
Train the 6-Model Arena models (3 ML + 3 DL) using the exact same 122-dim encoding
as ResNet in backend/app.py.
Models saved to backend/models/:
  - xgb_nslkdd.joblib (XGBoost)
  - hgb_nslkdd.joblib (HistGradientBoosting)
  - iforest_nslkdd.joblib (Isolation Forest - Zero-Day)
  - cnnbilstm_nslkdd.pth (1D-CNN + BiLSTM)
  - transformer_nslkdd.pth (Tabular Transformer)
"""
import os
import sys
import csv
import joblib
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader
from xgboost import XGBClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest

sys.path.insert(0, os.path.dirname(__file__))
from app import encode_row, ATTACK_CATEGORY
from arena_dl import CNNBiLSTMClassifier, TabularTransformerClassifier

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
TRAIN_FILE = os.path.join(DATA_DIR, "KDDTrain+.txt")
MODELS_DIR = os.path.join(os.path.dirname(__file__), "models")
CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
LABEL_TO_IDX = {c: i for i, c in enumerate(CLASSES)}


def load_data(limit=25000):
    X, y = [], []
    with open(TRAIN_FILE, "r") as f:
        reader = csv.reader(f)
        for i, row in enumerate(reader):
            if limit and i >= limit:
                break
            if len(row) < 42:
                continue
            raw_label = row[41].strip().lower()
            cat = ATTACK_CATEGORY.get(raw_label, "Normal")
            X.append(encode_row(row))
            y.append(LABEL_TO_IDX[cat])
    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int64)


def train_pytorch_model(model, X_norm, y, save_path, epochs=5, batch_size=256):
    ds = TensorDataset(torch.from_numpy(X_norm), torch.from_numpy(y))
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True)
    opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
    loss_fn = nn.CrossEntropyLoss()
    model.train()
    for ep in range(epochs):
        total_loss = 0.0
        for xb, yb in loader:
            opt.zero_grad()
            out = model(xb)
            loss = loss_fn(out, yb)
            loss.backward()
            opt.step()
            total_loss += float(loss.item())
        print(f"  Epoch {ep + 1}/{epochs} loss={total_loss / len(loader):.4f}")
    model.eval()
    torch.save(model.state_dict(), save_path)
    print(f"[Arena] Saved PyTorch model to {save_path}")


def main():
    os.makedirs(MODELS_DIR, exist_ok=True)
    print("[Arena] Loading NSL-KDD training subset...")
    X, y = load_data(limit=25000)
    print(f"[Arena] Loaded {len(X)} samples with {X.shape[1]} features")

    # Normalize using saved norm_mean/norm_std if available for DL models
    mean_p = os.path.join(MODELS_DIR, "norm_mean.npy")
    std_p = os.path.join(MODELS_DIR, "norm_std.npy")
    if os.path.exists(mean_p) and os.path.exists(std_p):
        mean = np.load(mean_p).astype(np.float32)
        std = np.load(std_p).astype(np.float32)
        X_norm = (X - mean) / (std + 1e-8)
    else:
        X_norm = X

    # 1. XGBoost
    xgb_path = os.path.join(MODELS_DIR, "xgb_nslkdd.joblib")
    if not os.path.exists(xgb_path):
        print("[Arena] Training XGBoost Classifier...")
        xgb = XGBClassifier(
            n_estimators=80, max_depth=6, learning_rate=0.15,
            subsample=0.8, colsample_bytree=0.8, eval_metric="mlogloss",
            n_jobs=-1, random_state=42,
        )
        xgb.fit(X, y)
        joblib.dump(xgb, xgb_path)
        print(f"[Arena] Saved XGBoost to {xgb_path}")
    else:
        print(f"[Arena] XGBoost already exists at {xgb_path}")

    # 2. HistGradientBoosting (LightGBM-style)
    hgb_path = os.path.join(MODELS_DIR, "hgb_nslkdd.joblib")
    print("[Arena] Training HistGradientBoosting Classifier...")
    hgb = HistGradientBoostingClassifier(max_iter=80, max_depth=8, learning_rate=0.12, random_state=42)
    hgb.fit(X, y)
    joblib.dump(hgb, hgb_path)
    print(f"[Arena] Saved HistGradientBoosting to {hgb_path}")

    # 3. Isolation Forest (Zero-Day)
    if_path = os.path.join(MODELS_DIR, "iforest_nslkdd.joblib")
    if not os.path.exists(if_path):
        print("[Arena] Training Isolation Forest...")
        X_normal = X[y == LABEL_TO_IDX["Normal"]]
        iforest = IsolationForest(n_estimators=100, contamination=0.05, n_jobs=-1, random_state=42)
        iforest.fit(X_normal)
        joblib.dump(iforest, if_path)
        print(f"[Arena] Saved Isolation Forest to {if_path}")
    else:
        print(f"[Arena] Isolation Forest already exists at {if_path}")

    # 4. 1D-CNN + BiLSTM
    print("[Arena] Training 1D-CNN + BiLSTM...")
    cnn_lstm = CNNBiLSTMClassifier(input_dim=122, num_classes=len(CLASSES))
    train_pytorch_model(cnn_lstm, X_norm, y, os.path.join(MODELS_DIR, "cnnbilstm_nslkdd.pth"), epochs=5)

    # 5. Tabular Transformer
    print("[Arena] Training Tabular Transformer...")
    transformer = TabularTransformerClassifier(input_dim=122, num_classes=len(CLASSES))
    train_pytorch_model(transformer, X_norm, y, os.path.join(MODELS_DIR, "transformer_nslkdd.pth"), epochs=5)


if __name__ == "__main__":
    main()
