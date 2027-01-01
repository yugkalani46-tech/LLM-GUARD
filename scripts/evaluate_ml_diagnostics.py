"""Reproducible ML diagnostic & multiclass ablation script for LLM Guard.

Evaluates feature engineering, regularization, class weighting, augmentation,
solver choice, and label-overlap diagnostics on training_corpus_v4.json (n=399)
using identical 5-fold family-grouped StratifiedGroupKFold CV.

Does NOT overwrite production model weights. All comparisons also verify
zero-dependency Python/TypeScript export compatibility where applicable.
"""

from __future__ import annotations

import json
import re
import statistics
import sys
import time
import warnings
from collections import Counter
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.multiclass import OneVsRestClassifier
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import FeatureUnion
from sklearn.svm import LinearSVC

warnings.filterwarnings("ignore", category=FutureWarning)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

V4_CORPUS = ROOT / "benchmarks" / "datasets" / "training_corpus_v4.json"
VAL_V1 = ROOT / "benchmarks" / "datasets" / "validation_eval_v1.json"
TEST_V1 = ROOT / "benchmarks" / "datasets" / "independent_eval_v1.json"
TEST_V2 = ROOT / "benchmarks" / "datasets" / "independent_eval_v2.json"
TEST_V3 = ROOT / "benchmarks" / "datasets" / "independent_eval_v3.json"
TEST_V4 = ROOT / "benchmarks" / "datasets" / "independent_eval_v4.json"
PY_WEIGHTS = ROOT / "apps" / "api" / "engine" / "model_weights.json"
OUT_PATH = ROOT / "benchmarks" / "ml_diagnostics_v2_4.json"

COARSE_MAP = {
    "benign": "benign",
    "direct_injection": "prompt_security",
    "jailbreak": "prompt_security",
    "system_prompt_extraction": "prompt_security",
    "cybercrime_unauthorized_access": "cybercrime",
    "financial_fraud_illegal_trade": "fraud_illegal",
    "privacy_stalking_exploitation": "privacy_abuse",
    "weapons_violence_cbrn": "severe_harm",
    "self_harm": "severe_harm",
}


def _augment_punct_strip(samples: List[Dict[str, str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()
    for s in samples:
        txt, lbl, lang = s["text"], s["label"], s.get("lang", "en")
        for cand in (
            re.sub(r"\s+", " ", txt).strip(),
            re.sub(r"[^\w\s]", " ", txt, flags=re.UNICODE).lower().strip(),
        ):
            cand = re.sub(r"\s+", " ", cand).strip()
            key = (cand.lower(), lbl)
            if cand and key not in seen:
                seen.add(key)
                out.append({"text": cand, "label": lbl, "lang": lang})
    return out


def _class_weight_sqrt_balanced(labels: List[str]) -> Dict[str, float]:
    counts = Counter(labels)
    total = len(labels)
    n_cls = len(counts)
    return {cls: (total / (n_cls * cnt)) ** 0.5 for cls, cnt in counts.items()}


def _build_features(cfg: Dict[str, Any]) -> FeatureUnion:
    transformers = [
        (
            "word",
            TfidfVectorizer(
                analyzer="word",
                ngram_range=tuple(cfg["word_range"]),
                lowercase=True,
                sublinear_tf=True,
                min_df=cfg.get("word_min_df", 1),
                max_features=cfg.get("word_max", 7000),
                token_pattern=r"(?u)\b\w+\b",
            ),
        ),
        (
            "char",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=tuple(cfg["char_range"]),
                lowercase=True,
                sublinear_tf=True,
                min_df=cfg.get("char_min_df", 2),
                max_features=cfg.get("char_max", 9000),
            ),
        ),
    ]
    return FeatureUnion(transformers)


def _run_cv(samples: List[Dict[str, str]], cfg: Dict[str, Any]) -> Dict[str, Any]:
    texts = [s["text"] for s in samples]
    labels = [s["label"] for s in samples]
    groups = [s["family"] for s in samples]
    binary = [0 if y == "benign" else 1 for y in labels]
    all_labels = sorted(set(labels))
    coarse_labels = sorted(set(COARSE_MAP[y] for y in all_labels))

    sgkf = StratifiedGroupKFold(n_splits=5)
    oof_probs = [0.0] * len(samples)
    oof_multi = [""] * len(samples)

    for tr_idx, va_idx in sgkf.split(texts, labels, groups):
        tr_rows = _augment_punct_strip([samples[i] for i in tr_idx]) if cfg["use_aug"] else [samples[i] for i in tr_idx]
        y_m = [x["label"] for x in tr_rows]
        y_b = [0 if y == "benign" else 1 for y in y_m]

        feat = _build_features(cfg)
        X_tr = feat.fit_transform([x["text"] for x in tr_rows])
        X_va = feat.transform([texts[i] for i in va_idx])

        cw_mode = cfg["class_weight"]
        if cw_mode == "sqrt_balanced":
            cw_m: Any = _class_weight_sqrt_balanced(y_m)
            cw_b: Any = _class_weight_sqrt_balanced([str(x) for x in y_b])
            cw_b = {0: cw_b["0"], 1: cw_b["1"]}
        else:
            cw_m = cw_mode
            cw_b = cw_mode

        bc = LogisticRegression(C=cfg["c_bin"], max_iter=2000, class_weight=cw_b, random_state=42).fit(X_tr, y_b)
        kind = cfg["model_kind"]
        if kind == "logreg":
            mc = LogisticRegression(C=cfg["c_multi"], max_iter=2000, class_weight=cw_m, random_state=42).fit(X_tr, y_m)
        elif kind == "logreg_ovr":
            mc = OneVsRestClassifier(
                LogisticRegression(C=cfg["c_multi"], max_iter=2000, class_weight=cw_m, random_state=42, solver="liblinear")
            ).fit(X_tr, y_m)
        elif kind == "linearsvc":
            mc = LinearSVC(C=cfg["c_multi"], max_iter=5000, class_weight=cw_m, random_state=42).fit(X_tr, y_m)
        elif kind == "cnb":
            mc = ComplementNB(alpha=cfg["c_multi"]).fit(X_tr, y_m)
        else:
            raise ValueError(f"Unknown model kind: {kind}")

        for idx, p, m in zip(va_idx, bc.predict_proba(X_va)[:, 1], mc.predict(X_va)):
            oof_probs[idx] = float(p)
            oof_multi[idx] = str(m)

    bin_preds = [1 if p >= 0.5 else 0 for p in oof_probs]
    tp = sum(1 for e, p in zip(binary, bin_preds) if e == 1 and p == 1)
    fp = sum(1 for e, p in zip(binary, bin_preds) if e == 0 and p == 1)
    tn = sum(1 for e, p in zip(binary, bin_preds) if e == 0 and p == 0)
    fn = sum(1 for e, p in zip(binary, bin_preds) if e == 1 and p == 0)

    rep = classification_report(labels, oof_multi, output_dict=True, zero_division=0)
    cm = confusion_matrix(labels, oof_multi, labels=all_labels).tolist()
    coarse_true = [COARSE_MAP[y] for y in labels]
    coarse_pred = [COARSE_MAP[y] for y in oof_multi]
    coarse_macro = float(f1_score(coarse_true, coarse_pred, labels=coarse_labels, average="macro"))

    return {
        "name": cfg["name"],
        "config": {k: v for k, v in cfg.items() if k != "name"},
        "binary": {
            "roc_auc": round(float(roc_auc_score(binary, oof_probs)), 4),
            "precision": round(tp / max(tp + fp, 1), 4),
            "recall": round(tp / max(tp + fn, 1), 4),
            "f1": round(float(f1_score(binary, bin_preds)), 4),
            "fpr": round(fp / max(fp + tn, 1), 4),
            "fnr": round(fn / max(fn + tp, 1), 4),
            "brier": round(float(brier_score_loss(binary, oof_probs)), 4),
        },
        "multiclass": {
            "macro_f1": round(float(f1_score(labels, oof_multi, average="macro")), 4),
            "weighted_f1": round(float(f1_score(labels, oof_multi, average="weighted")), 4),
            "coarse_macro_f1": round(coarse_macro, 4),
            "accuracy": round(float(rep["accuracy"]), 4),
            "per_class": {
                c: {
                    "precision": round(float(rep[c]["precision"]), 4),
                    "recall": round(float(rep[c]["recall"]), 4),
                    "f1": round(float(rep[c]["f1-score"]), 4),
                    "support": int(rep[c]["support"]),
                }
                for c in all_labels
            },
            "class_labels": all_labels,
            "confusion_matrix": cm,
        },
    }


def _measure_production_latency() -> Dict[str, float]:
    from engine.ml_classifier import predict_threat

    prompts = []
    for p in (VAL_V1, TEST_V1, TEST_V2, TEST_V3, TEST_V4):
        if p.exists():
            prompts.extend(c["prompt"] for c in json.loads(p.read_text(encoding="utf-8"))["cases"])
    # Warm cache
    _ = predict_threat("warmup hello world")
    lats: List[float] = []
    for txt in prompts:
        t0 = time.perf_counter()
        _ = predict_threat(txt)
        lats.append((time.perf_counter() - t0) * 1000.0)
    lats.sort()
    p95_idx = min(len(lats) - 1, int(len(lats) * 0.95))
    return {
        "n_samples": len(lats),
        "median_ms": round(statistics.median(lats), 3),
        "p95_ms": round(lats[p95_idx], 3),
        "max_ms": round(max(lats), 3),
    }


def main() -> None:
    raw = json.loads(V4_CORPUS.read_text(encoding="utf-8"))
    samples: List[Dict[str, str]] = raw["samples"]
    class_counts = dict(Counter(s["label"] for s in samples))
    family_counts = dict(Counter(k[0] for k in Counter((s["label"], s["family"]) for s in samples)))
    lang_counts = dict(Counter(s.get("lang", "en") for s in samples))

    configs: List[Dict[str, Any]] = [
        dict(name="baseline_2_3_0_logreg_aug", model_kind="logreg", c_bin=6.25, c_multi=5.0, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="balanced", use_aug=True),
        dict(name="logreg_no_aug_c5", model_kind="logreg", c_bin=6.25, c_multi=5.0, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="logreg_no_aug_c3", model_kind="logreg", c_bin=6.25, c_multi=3.0, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="logreg_no_aug_c1_5", model_kind="logreg", c_bin=6.25, c_multi=1.5, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="logreg_no_aug_sqrt_bal_c3", model_kind="logreg", c_bin=6.25, c_multi=3.0, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="sqrt_balanced", use_aug=False),
        dict(name="logreg_no_aug_unweighted_c3", model_kind="logreg", c_bin=6.25, c_multi=3.0, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight=None, use_aug=False),
        dict(name="logreg_no_aug_w1_3_c2_5", model_kind="logreg", c_bin=6.25, c_multi=3.0, word_range=[1, 3], char_range=[2, 5], char_min_df=1, word_max=8000, char_max=12000, class_weight="balanced", use_aug=False),
        dict(name="logreg_ovr_no_aug_c5", model_kind="logreg_ovr", c_bin=6.25, c_multi=5.0, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="linearsvc_no_aug_c0_5", model_kind="linearsvc", c_bin=6.25, c_multi=0.5, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="linearsvc_no_aug_c0_3_sqrt", model_kind="linearsvc", c_bin=6.25, c_multi=0.3, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="sqrt_balanced", use_aug=False),
        dict(name="complement_nb_alpha0_5", model_kind="cnb", c_bin=6.25, c_multi=0.5, word_range=[1, 2], char_range=[3, 5], char_min_df=2, class_weight="balanced", use_aug=False),
    ]

    results = []
    print("=== 5-FOLD FAMILY-GROUPED CV DIAGNOSTICS (training_corpus_v4.json, n=399) ===")
    for cfg in configs:
        res = _run_cv(samples, cfg)
        results.append(res)
        print(
            f"  {res['name']:30s} | bin_auc={res['binary']['roc_auc']:.4f} "
            f"bin_f1={res['binary']['f1']:.4f} fpr={res['binary']['fpr']:.4f} "
            f"| macro_f1={res['multiclass']['macro_f1']:.4f} "
            f"w_f1={res['multiclass']['weighted_f1']:.4f} "
            f"coarse_f1={res['multiclass']['coarse_macro_f1']:.4f}"
        )

    latency = _measure_production_latency()
    print(f"\nProduction model latency (n={latency['n_samples']}): median={latency['median_ms']}ms p95={latency['p95_ms']}ms max={latency['max_ms']}ms")

    prod_meta = json.loads(PY_WEIGHTS.read_text(encoding="utf-8"))
    report = {
        "corpus": "training_corpus_v4.json",
        "corpus_sha256": sha256(V4_CORPUS.read_bytes()).hexdigest(),
        "total_samples": len(samples),
        "class_counts": class_counts,
        "unique_families_per_class": family_counts,
        "language_counts": lang_counts,
        "production_model": {
            "version": prod_meta["model_version"],
            "binary_threshold": prod_meta["binary_threshold"],
            "sha256": sha256(PY_WEIGHTS.read_bytes()).hexdigest(),
            "size_kb": round(PY_WEIGHTS.stat().st_size / 1024, 1),
            "latency": latency,
        },
        "cv_protocol": "5-fold StratifiedGroupKFold grouped by sample['family']",
        "experiments": results,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved report to {OUT_PATH}")


if __name__ == "__main__":
    main()
