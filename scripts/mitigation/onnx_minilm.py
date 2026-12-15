"""Small ONNX inference wrapper for the archived all-MiniLM-L6-v2 model.

This avoids downloading another copy of the Sentence Transformers stack while
preserving its tokenize -> attention-mask mean-pool -> L2-normalize pipeline.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer


class OnnxMiniLM:
    def __init__(self, model_root: Path, max_length: int = 256):
        self.model_root = Path(model_root)
        self.max_length = max_length
        self.tokenizer = Tokenizer.from_file(str(self.model_root / "tokenizer.json"))
        self.tokenizer.enable_truncation(max_length=max_length)
        self.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")
        self.session = ort.InferenceSession(
            str(self.model_root / "onnx" / "model.onnx"),
            providers=["CPUExecutionProvider"],
        )

    def encode(self, texts: Iterable[str], batch_size: int = 16) -> np.ndarray:
        rows = list(texts)
        output: list[np.ndarray] = []
        for start in range(0, len(rows), batch_size):
            encoded = self.tokenizer.encode_batch(rows[start : start + batch_size])
            input_ids = np.asarray([item.ids for item in encoded], dtype=np.int64)
            attention_mask = np.asarray([item.attention_mask for item in encoded], dtype=np.int64)
            token_type_ids = np.asarray([item.type_ids for item in encoded], dtype=np.int64)
            hidden = self.session.run(
                ["last_hidden_state"],
                {
                    "input_ids": input_ids,
                    "attention_mask": attention_mask,
                    "token_type_ids": token_type_ids,
                },
            )[0]
            mask = attention_mask[:, :, None].astype(np.float32)
            pooled = (hidden * mask).sum(axis=1) / np.clip(mask.sum(axis=1), 1e-9, None)
            pooled /= np.clip(np.linalg.norm(pooled, axis=1, keepdims=True), 1e-12, None)
            output.append(pooled.astype(np.float32))
        return np.vstack(output) if output else np.empty((0, 384), dtype=np.float32)
