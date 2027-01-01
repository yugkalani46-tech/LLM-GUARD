"""
Zero-dependency ML Threat & Safety Classifier inference engine.

Loads compact dual-head TF-IDF + LogisticRegression weights exported by
`scripts/train_model.py` (`apps/api/engine/model_weights.json`) and performs
exact scikit-learn-compatible inference using only the Python standard library.
"""

from __future__ import annotations

import json
import logging
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("llm_guard.ml")
_WEIGHTS_PATH = Path(__file__).resolve().parent / "model_weights.json"
_WORD_TOKEN_RE = re.compile(r"\w+", re.UNICODE)
_WHITESPACE_TOKEN_RE = re.compile(r"\S+")


@dataclass(frozen=True)
class MLPrediction:
    threat_probability: float
    predicted_class: str
    class_probabilities: Dict[str, float]
    model_version: str
    is_threat: bool


class _DualHeadTFIDFModel:
    def __init__(self, data: Dict[str, Any]) -> None:
        self.model_version: str = data["model_version"]
        self.trained_at: str = data.get("trained_at", "")
        self.binary_threshold: float = float(data.get("binary_threshold", 0.45))
        self.classes: List[str] = list(data["classes"])
        self.word_ngram_range: Tuple[int, int] = (
            int(data["word_ngram_range"][0]),
            int(data["word_ngram_range"][1]),
        )
        self.char_ngram_range: Tuple[int, int] = (
            int(data["char_ngram_range"][0]),
            int(data["char_ngram_range"][1]),
        )
        self.word_vocab: Dict[str, int] = data["word_vocab"]
        self.word_idf: List[float] = data["word_idf"]
        self.char_vocab: Dict[str, int] = data["char_vocab"]
        self.char_idf: List[float] = data["char_idf"]
        self.word_dim: int = len(self.word_idf)
        self.binary_coef: List[float] = data["binary_coef"]
        self.binary_intercept: float = float(data["binary_intercept"])
        self.coef: List[List[float]] = data["coef"]
        self.intercept: List[float] = data["intercept"]
        self.metrics: Dict[str, Any] = data.get("metrics", {})

    def _tfidf_sparse(
        self,
        counts: Dict[int, int],
        idf: List[float],
    ) -> Dict[int, float]:
        if not counts:
            return {}
        vec: Dict[int, float] = {}
        sq_sum = 0.0
        for idx, tf in counts.items():
            # sublinear_tf=True
            val = (1.0 + math.log(tf)) * idf[idx]
            vec[idx] = val
            sq_sum += val * val
        if sq_sum > 0.0:
            inv_norm = 1.0 / math.sqrt(sq_sum)
            for idx in vec:
                vec[idx] *= inv_norm
        return vec

    def _extract_word_vec(self, lowered: str) -> Dict[int, float]:
        tokens = _WORD_TOKEN_RE.findall(lowered)
        min_n, max_n = self.word_ngram_range
        counts: Dict[int, int] = {}
        n_tok = len(tokens)
        vocab = self.word_vocab
        for n in range(min_n, max_n + 1):
            if n == 1:
                for tok in tokens:
                    idx = vocab.get(tok)
                    if idx is not None:
                        counts[idx] = counts.get(idx, 0) + 1
            else:
                for i in range(n_tok - n + 1):
                    gram = " ".join(tokens[i : i + n])
                    idx = vocab.get(gram)
                    if idx is not None:
                        counts[idx] = counts.get(idx, 0) + 1
        return self._tfidf_sparse(counts, self.word_idf)

    def _extract_char_vec(self, lowered: str) -> Dict[int, float]:
        min_n, max_n = self.char_ngram_range
        counts: Dict[int, int] = {}
        vocab = self.char_vocab
        # Count unique whitespace tokens first so repeated words in long inputs are sliced once.
        tok_counts: Dict[str, int] = {}
        for tok in _WHITESPACE_TOKEN_RE.findall(lowered):
            tok_counts[tok] = tok_counts.get(tok, 0) + 1
        vocab_get = vocab.get
        counts_get = counts.get
        for tok, freq in tok_counts.items():
            padded = f" {tok} "
            p_len = len(padded)
            for n in range(min_n, max_n + 1):
                if n > p_len:
                    continue
                for i in range(p_len - n + 1):
                    idx = vocab_get(padded[i : i + n])
                    if idx is not None:
                        counts[idx] = counts_get(idx, 0) + freq
        return self._tfidf_sparse(counts, self.char_idf)

    def predict(self, text: str) -> MLPrediction:
        lowered = text.lower()
        word_vec = self._extract_word_vec(lowered)
        char_vec = self._extract_char_vec(lowered)
        offset = self.word_dim

        # Binary head (sigmoid)
        b_logit = self.binary_intercept
        b_coef = self.binary_coef
        for idx, val in word_vec.items():
            b_logit += val * b_coef[idx]
        for idx, val in char_vec.items():
            b_logit += val * b_coef[offset + idx]
        # Numerically stable sigmoid
        if b_logit >= 0:
            z = math.exp(-b_logit)
            threat_prob = 1.0 / (1.0 + z)
        else:
            z = math.exp(b_logit)
            threat_prob = z / (1.0 + z)

        # Multi-class head (softmax)
        logits: List[float] = []
        for cls_idx in range(len(self.classes)):
            row = self.coef[cls_idx]
            s = self.intercept[cls_idx]
            for idx, val in word_vec.items():
                s += val * row[idx]
            for idx, val in char_vec.items():
                s += val * row[offset + idx]
            logits.append(s)

        max_logit = max(logits)
        exps = [math.exp(x - max_logit) for x in logits]
        exp_sum = sum(exps) or 1.0
        probs = [e / exp_sum for e in exps]
        class_probs = {cls: round(p, 4) for cls, p in zip(self.classes, probs)}
        best_idx = max(range(len(probs)), key=lambda i: probs[i])
        predicted_class = self.classes[best_idx]

        return MLPrediction(
            threat_probability=round(threat_prob, 4),
            predicted_class=predicted_class,
            class_probabilities=class_probs,
            model_version=self.model_version,
            is_threat=threat_prob >= self.binary_threshold,
        )


@lru_cache(maxsize=1)
def _load_model() -> Optional[_DualHeadTFIDFModel]:
    if not _WEIGHTS_PATH.exists():
        return None
    try:
        data = json.loads(_WEIGHTS_PATH.read_text(encoding="utf-8"))
        return _DualHeadTFIDFModel(data)
    except Exception as exc:
        logger.warning("Failed to load ML model weights from %s: %s", _WEIGHTS_PATH.name, type(exc).__name__)
        return None


def predict_threat(text: str) -> Optional[MLPrediction]:
    model = _load_model()
    if model is None or not text or not text.strip():
        return None
    return model.predict(text)


def get_model_metadata() -> Dict[str, Any]:
    model = _load_model()
    if model is None:
        return {"loaded": False, "model_version": None, "classes": [], "metrics": {}}
    return {
        "loaded": True,
        "model_version": model.model_version,
        "trained_at": model.trained_at,
        "binary_threshold": model.binary_threshold,
        "classes": model.classes,
        "word_features": len(model.word_idf),
        "char_features": len(model.char_idf),
        "metrics": model.metrics,
    }
