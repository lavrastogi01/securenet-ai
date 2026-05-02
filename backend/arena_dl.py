"""
Shared PyTorch Deep Learning architectures for the 6-Model Arena:
- CNNBiLSTMClassifier: 1D-CNN + Bidirectional LSTM
- TabularTransformerClassifier: Self-Attention over grouped feature tokens
"""
import torch
import torch.nn as nn


class CNNBiLSTMClassifier(nn.Module):
    def __init__(self, input_dim: int = 122, num_classes: int = 5):
        super().__init__()
        self.conv = nn.Sequential(
            nn.Conv1d(1, 32, kernel_size=5, padding=2),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(32, 64, kernel_size=3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.MaxPool1d(2),
        )
        self.lstm = nn.LSTM(
            input_size=64,
            hidden_size=48,
            num_layers=1,
            batch_first=True,
            bidirectional=True,
        )
        self.head = nn.Sequential(
            nn.Dropout(0.2),
            nn.Linear(96, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, 122) -> (B, 1, 122)
        h = self.conv(x.unsqueeze(1))        # (B, 64, 30)
        h = h.transpose(1, 2)                # (B, 30, 64)
        out, _ = self.lstm(h)                # (B, 30, 96)
        return self.head(out[:, -1, :])      # (B, num_classes)


class TabularTransformerClassifier(nn.Module):
    def __init__(self, input_dim: int = 122, num_tokens: int = 16, d_model: int = 64, num_classes: int = 5):
        super().__init__()
        self.num_tokens = num_tokens
        # Project input_dim into num_tokens * d_model embeddings
        self.tokenizer = nn.Sequential(
            nn.Linear(input_dim, num_tokens * d_model),
            nn.LayerNorm(num_tokens * d_model),
        )
        self.d_model = d_model
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=4,
            dim_feedforward=128,
            dropout=0.1,
            batch_first=True,
        )
        self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=2)
        self.head = nn.Sequential(
            nn.LayerNorm(d_model),
            nn.Linear(d_model, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        b = x.size(0)
        tokens = self.tokenizer(x).view(b, self.num_tokens, self.d_model)
        encoded = self.encoder(tokens)
        pooled = encoded.mean(dim=1)
        return self.head(pooled)
