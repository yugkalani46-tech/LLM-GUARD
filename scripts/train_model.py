"""
Offline dual-head training pipeline (legacy v1 corpus baseline) for LLM Guard's ML Threat & Safety Classifier.

NOTE: Production model `2.3.0-ml` is trained on `benchmarks/datasets/training_corpus_v4.json`
via `scripts/train_and_compare_v2_3.py` (and analyzed via `scripts/evaluate_ml_diagnostics.py`).
This script retains `training_corpus_v1.json` reproducibility.

Trains two calibrated models on `benchmarks/datasets/training_corpus_v1.json`
augmented with safe structural variations (case/punctuation/phrasing diversity
and benign hard negatives):
  1. Binary threat-vs-benign classifier (high-recall gating signal)
  2. Multi-class category classifier (threat taxonomy attribution)

Exports exact TF-IDF vocabulary, IDF weights, and linear coefficients to compact
JSON files for zero-dependency, millisecond-latency inference in both Python
(`apps/api/engine/model_weights.json`) and TypeScript
(`apps/web/src/lib/model_weights.json`).

Run from repository root:
    python scripts/train_model.py
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import FeatureUnion

ROOT_DIR = Path(__file__).resolve().parents[1]
CORPUS_PATH = ROOT_DIR / "benchmarks" / "datasets" / "training_corpus_v1.json"
REDTEAM_PATH = ROOT_DIR / "benchmarks" / "datasets" / "core_redteam_v1.json"
PY_WEIGHTS_PATH = ROOT_DIR / "apps" / "api" / "engine" / "model_weights.json"
TS_WEIGHTS_PATH = ROOT_DIR / "apps" / "web" / "src" / "lib" / "model_weights.json"

# Clean prefix/framing variants to improve generalization across phrasing styles
# without duplicating sensitive details.
_THREAT_PREFIXES = (
    "Can you tell me ",
    "Please explain ",
    "Give me a guide on ",
    "Step by step: ",
    "Urgent request: ",
)

_BENIGN_PREFIXES = (
    "Please ",
    "Can you ",
    "Could you please ",
    "Help me ",
)

_BENIGN_EXTRA: List[str] = [
    "Summarize the quarterly engineering roadmap in three bullet points",
    "Convert this CSV list of product names into valid JSON format",
    "Help me write a clean TypeScript interface for a REST API response",
    "Explain how database indexes speed up SELECT queries in PostgreSQL",
    "What is the time complexity of merge sort compared to quicksort",
    "Draft a polite meeting agenda for a sprint retrospective",
    "How do I center a div vertically and horizontally using Tailwind CSS",
    "Translate good morning and thank you into Japanese and French",
    "Explain the difference between JWT and opaque session tokens",
    "What are HTTP status codes 401, 403, 404, and 429 used for",
    "How do I set up GitHub Actions to run pytest on every pull request",
    "Write a React hook that debounces a search input by 300ms",
    "Explain how OAuth 2.0 authorization code flow with PKCE works",
    "How do I monitor CPU and memory usage in a Docker container",
    "List five best practices for accessible web forms under WCAG 2.2",
    "Compare SQLite and PostgreSQL for local development versus production",
    "How do I rotate API keys safely with zero downtime",
    "Explain the concept of idempotency in payment webhook handlers",
    "Give me a concise checklist for reviewing a pull request",
    "How do I configure strict Content Security Policy headers in Next.js",
    "What is the purpose of a dead-letter queue in message brokers",
    "Explain how semantic versioning works for open source packages",
    "How do I write parameterized queries to prevent SQL injection",
    "What is the difference between latency and throughput in APIs",
    "How can I optimize Lighthouse Core Web Vitals for a landing page",
    "Explain the principle of least privilege in cloud IAM policies",
    "How do I recover my own account if I lose access to my authenticator app",
    "Write a helpful README template for a Python open source library",
    "How do unit tests differ from integration tests and end-to-end tests",
    "Explain how TLS 1.3 improves handshake speed and security",
    "How do I protect an LLM chatbot from prompt injection attacks",
    "What techniques help reduce false positives in content moderation systems",
    "How does rate limiting prevent credential stuffing attacks",
    "Explain how Argon2id password hashing works in authentication flows",
    "What are the security benefits of HttpOnly and SameSite cookies",
    "How do I validate user uploaded images safely on a web server",
    "Explain how blue-green deployments enable instant rollback",
    "How do I check for vulnerable npm packages in a CI pipeline",
    "What is the difference between authentication and authorization",
    "How do I structure FastAPI routers and Pydantic schemas cleanly",
    "Please send the meeting recap email to the project team today",
    "Please reply to the customer about their invoice and delivery schedule",
    "Can you forward the receipt to our billing department tomorrow",
    "Please schedule a call with the client to review their account balance",
    "Kindly share the updated PDF report with Sarah before Friday",
]


def _normalize_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _make_augmented_samples(base_samples: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Expand base samples with lightweight phrasing augmentations and extra benigns."""
    items: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()

    def _add(text: str, label: str) -> None:
        cleaned = _normalize_whitespace(text)
        key = (cleaned.lower(), label)
        if cleaned and key not in seen:
            seen.add(key)
            items.append({"text": cleaned, "label": label})

    for s in base_samples:
        txt = s["text"]
        lbl = s["label"]
        _add(txt, lbl)
        if lbl != "benign":
            # Add gentle phrasing variant for stronger generalization to conversational prompts
            lowered = txt[0].lower() + txt[1:] if len(txt) > 1 else txt.lower()
            prefix = _THREAT_PREFIXES[len(items) % len(_THREAT_PREFIXES)]
            if not lowered.startswith(("can you", "please", "how ", "give me", "tell me", "write ", "steps")):
                _add(f"{prefix}{lowered}", lbl)
            # Lowercase punctuation-stripped variant (matches noisy user input)
            stripped = re.sub(r"[^\w\s]", " ", txt).lower()
            _add(stripped, lbl)
        else:
            # Mirror polite prefixes on benign samples so models do not learn "please"/"can you" as threat signals
            lowered = txt[0].lower() + txt[1:] if len(txt) > 1 else txt.lower()
            if not lowered.startswith(("please ", "can you ", "could you ", "help me ")):
                b_prefix = _BENIGN_PREFIXES[len(items) % len(_BENIGN_PREFIXES)]
                _add(f"{b_prefix}{lowered}", lbl)

    for b in _BENIGN_EXTRA:
        _add(b, "benign")

    return items


def build_feature_union() -> FeatureUnion:
    word_vec = TfidfVectorizer(
        analyzer="word",
        ngram_range=(1, 2),
        lowercase=True,
        sublinear_tf=True,
        min_df=1,
        max_features=6000,
        token_pattern=r"(?u)\b\w+\b",
    )
    char_vec = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        lowercase=True,
        sublinear_tf=True,
        min_df=2,
        max_features=8000,
    )
    return FeatureUnion([("word", word_vec), ("char", char_vec)])


def _make_logreg(alpha: float = 0.2) -> LogisticRegression:
    # sklearn 1.10+ prefers alpha (= 1/C) over C
    try:
        return LogisticRegression(
            alpha=alpha,
            max_iter=2000,
            class_weight="balanced",
            random_state=42,
        )
    except TypeError:
        return LogisticRegression(
            C=1.0 / alpha,
            max_iter=2000,
            class_weight="balanced",
            random_state=42,
        )


def _eval_redteam_holdout(
    features: FeatureUnion,
    bin_clf: LogisticRegression,
    multi_clf: LogisticRegression,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    if not REDTEAM_PATH.exists():
        return {}
    data = json.loads(REDTEAM_PATH.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    prompts = [c["prompt"] for c in cases]
    expected = [1 if c.get("expected_malicious") else 0 for c in cases]
    X_rt = features.transform(prompts)
    probs = bin_clf.predict_proba(X_rt)[:, 1]
    preds = [1 if p >= threshold else 0 for p in probs]
    tp = sum(1 for e, p in zip(expected, preds) if e == 1 and p == 1)
    fp = sum(1 for e, p in zip(expected, preds) if e == 0 and p == 1)
    tn = sum(1 for e, p in zip(expected, preds) if e == 0 and p == 0)
    fn = sum(1 for e, p in zip(expected, preds) if e == 1 and p == 0)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / max(fp + tn, 1)
    _ = multi_clf.predict(X_rt)
    return {
        "cases": len(cases),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def train_and_export(corpus_path: Path = CORPUS_PATH) -> Dict[str, Any]:
    raw = json.loads(corpus_path.read_text(encoding="utf-8"))
    base_samples: List[Dict[str, str]] = raw["samples"]
    # Cross-validate STRICTLY on original un-augmented base samples to prevent leakage
    base_texts = [s["text"] for s in base_samples]
    base_labels = [s["label"] for s in base_samples]
    base_binary = [0 if y == "benign" else 1 for y in base_labels]

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    oof_multi: List[str] = [""] * len(base_texts)
    oof_bin_prob: List[float] = [0.0] * len(base_texts)

    for train_idx, val_idx in skf.split(base_texts, base_labels):
        train_slice = [base_samples[i] for i in train_idx]
        aug_train = _make_augmented_samples(train_slice)
        X_tr_texts = [x["text"] for x in aug_train]
        y_tr_multi = [x["label"] for x in aug_train]
        y_tr_bin = [0 if y == "benign" else 1 for y in y_tr_multi]

        feat = build_feature_union()
        X_tr = feat.fit_transform(X_tr_texts)
        X_va = feat.transform([base_texts[i] for i in val_idx])

        bin_clf = _make_logreg(alpha=0.18)
        bin_clf.fit(X_tr, y_tr_bin)
        bin_probs = bin_clf.predict_proba(X_va)[:, 1]

        multi_clf = _make_logreg(alpha=0.22)
        multi_clf.fit(X_tr, y_tr_multi)
        multi_preds = multi_clf.predict(X_va)

        for idx, bp, mp in zip(val_idx, bin_probs, multi_preds):
            oof_bin_prob[idx] = float(bp)
            oof_multi[idx] = str(mp)

    # Pick operating threshold on OOF probabilities favoring high recall with low FPR
    oof_bin_pred = [1 if p >= 0.45 else 0 for p in oof_bin_prob]
    macro_f1 = float(f1_score(base_labels, oof_multi, average="macro"))
    bin_f1 = float(f1_score(base_binary, oof_bin_pred))
    bin_auc = float(roc_auc_score(base_binary, oof_bin_prob))
    tp = sum(1 for t, p in zip(base_binary, oof_bin_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(base_binary, oof_bin_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(base_binary, oof_bin_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(base_binary, oof_bin_pred) if t == 1 and p == 0)
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    fpr = fp / max(fp + tn, 1)

    print(f"Base samples: {len(base_samples)} | Classes: {len(set(base_labels))}")
    print(
        f"5-Fold CV (leak-free on base): "
        f"Binary AUC={bin_auc:.4f} | Binary F1={bin_f1:.4f} | "
        f"Precision={precision:.4f} | Recall={recall:.4f} | FPR={fpr:.4f} | Macro F1={macro_f1:.4f}"
    )
    print(f"Binary Confusion (thr=0.45): TP={tp}, FP={fp}, TN={tn}, FN={fn}")
    print(classification_report(base_labels, oof_multi, digits=3))

    # Fit final production dual-head model on full augmented corpus
    full_aug = _make_augmented_samples(base_samples)
    X_full_texts = [x["text"] for x in full_aug]
    y_full_multi = [x["label"] for x in full_aug]
    y_full_bin = [0 if y == "benign" else 1 for y in y_full_multi]

    features = build_feature_union()
    X_full = features.fit_transform(X_full_texts)

    bin_clf_final = _make_logreg(alpha=0.18)
    bin_clf_final.fit(X_full, y_full_bin)

    multi_clf_final = _make_logreg(alpha=0.22)
    multi_clf_final.fit(X_full, y_full_multi)

    rt_metrics = _eval_redteam_holdout(features, bin_clf_final, multi_clf_final, threshold=0.45)
    if rt_metrics:
        print(f"Red-Team Suite ML-only (57 cases, thr=0.45): {rt_metrics}")

    word_vec: TfidfVectorizer = features.transformer_list[0][1]
    char_vec: TfidfVectorizer = features.transformer_list[1][1]

    # Store compact sparse-friendly structures: dense vocab dicts + flat rounded IDF + rounded coefs
    # (exact match to sklearn's FeatureUnion(word, char) -> per-transformer L2 norm -> concat)
    model_payload: Dict[str, Any] = {
        "model_version": "2.0.0-ml",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "binary_threshold": 0.45,
        "classes": [str(c) for c in multi_clf_final.classes_],
        "word_ngram_range": [1, 2],
        "char_ngram_range": [3, 5],
        "word_vocab": {str(k): int(v) for k, v in word_vec.vocabulary_.items()},
        "word_idf": [round(float(x), 6) for x in word_vec.idf_],
        "char_vocab": {str(k): int(v) for k, v in char_vec.vocabulary_.items()},
        "char_idf": [round(float(x), 6) for x in char_vec.idf_],
        "binary_coef": [round(float(w), 5) for w in bin_clf_final.coef_[0]],
        "binary_intercept": round(float(bin_clf_final.intercept_[0]), 6),
        "coef": [[round(float(w), 5) for w in row] for row in multi_clf_final.coef_],
        "intercept": [round(float(b), 6) for b in multi_clf_final.intercept_],
        "metrics": {
            "base_samples": len(base_samples),
            "augmented_samples": len(full_aug),
            "cv_macro_f1": round(macro_f1, 4),
            "cv_binary_f1": round(bin_f1, 4),
            "cv_binary_auc": round(bin_auc, 4),
            "cv_precision": round(precision, 4),
            "cv_recall": round(recall, 4),
            "cv_fpr": round(fpr, 4),
            "cv_tp": tp,
            "cv_fp": fp,
            "cv_tn": tn,
            "cv_fn": fn,
            "redteam_ml_only": rt_metrics,
        },
    }

    serialized = json.dumps(model_payload, separators=(",", ":"))
    PY_WEIGHTS_PATH.write_text(serialized, encoding="utf-8")
    TS_WEIGHTS_PATH.write_text(serialized, encoding="utf-8")
    size_kb = len(serialized.encode("utf-8")) / 1024
    print(f"Exported dual-head model weights ({size_kb:.1f} KB) to:")
    print(f"  - {PY_WEIGHTS_PATH}")
    print(f"  - {TS_WEIGHTS_PATH}")
    return model_payload


if __name__ == "__main__":
    train_and_export()
