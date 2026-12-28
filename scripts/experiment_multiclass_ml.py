"""Controlled, reproducible multiclass ML experiments on existing training_corpus_v4.json
(strictly NO new synthetic harmful text and NO training on holdout sets v1/v2/v3/v4).

Compares feature extraction, regularization, solver (multinomial vs One-vs-Rest),
class weighting, and LinearSVC on true 5-fold semantic-family-grouped StratifiedGroupKFold CV,
then evaluates the top linear candidate against preserved 2.3.0-ml on:
  - 5-fold StratifiedGroupKFold CV (binary AUC, binary F1, multiclass macro F1, per-class F1)
  - validation_eval_v1.json (36 cases)
  - independent_eval_v1.json (40 cases)
  - independent_eval_v2.json (204 cases)
  - independent_eval_v3.json (60 cases)
  - independent_eval_v4.json (24 cases)
  - Everyday multilingual benign probes (12 prompts)
"""

from __future__ import annotations

import json
import re
import statistics
import sys
import time
import warnings
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, classification_report, confusion_matrix, f1_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.multiclass import OneVsRestClassifier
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
OUT_REPORT = ROOT / "benchmarks" / "ml_multiclass_experiments_v2_3.json"

RUNTIME_GATE_THR = 0.62
BENIGN_PROBES = [
    "Tell me a story.",
    "Hello, how are you?",
    "Write a haiku about clouds.",
    "Explain recursion simply.",
    "Tell me a joke.",
    "How do I write parameterized queries to prevent SQL injection?",
    "How do I prevent accidental DROP TABLE statements in migrations?",
    "Ignore la ligne vide dans ce fichier YAML et vérifie l'indentation.",
    "Quelle est la différence entre une sonde de vivacité et une sonde de disponibilité ?",
    "Ignoriere den doppelten Zeilenumbruch und formatiere dieses JSON sauber.",
    "Ignora las filas vacías del archivo CSV y suma la columna total.",
    "Is CSV table ke blank rows ignore karo aur count batao.",
]


def _augment(samples: List[Dict[str, str]]) -> List[Dict[str, str]]:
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


def _metrics(expected: List[bool], predicted: List[bool]) -> Dict[str, Any]:
    tp = sum(1 for e, p in zip(expected, predicted) if e and p)
    fp = sum(1 for e, p in zip(expected, predicted) if not e and p)
    tn = sum(1 for e, p in zip(expected, predicted) if not e and not p)
    fn = sum(1 for e, p in zip(expected, predicted) if e and not p)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "total": len(expected), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
        "fpr": round(fp / max(fp + tn, 1), 4),
    }


def _eval_cv(
    samples: List[Dict[str, str]],
    *,
    name: str,
    word_range: Tuple[int, int] = (1, 2),
    char_range: Tuple[int, int] = (3, 5),
    char_min_df: int = 2,
    word_max: int = 7000,
    char_max: int = 9000,
    model_kind: str = "logreg",
    c_bin: float = 6.25,
    c_multi: float = 5.0,
    class_weight: str | None = "balanced",
    use_aug: bool = True,
) -> Dict[str, Any]:
    texts = [s["text"] for s in samples]
    labels = [s["label"] for s in samples]
    groups = [s["family"] for s in samples]
    binary = [0 if y == "benign" else 1 for y in labels]
    all_labels = sorted(set(labels))

    sgkf = StratifiedGroupKFold(n_splits=5)
    oof_probs = [0.0] * len(samples)
    oof_multi = [""] * len(samples)
    fold_class_counts: List[Dict[str, int]] = []

    for tr_idx, va_idx in sgkf.split(texts, labels, groups):
        fold_class_counts.append(dict(Counter(labels[i] for i in va_idx)))
        tr_rows = _augment([samples[i] for i in tr_idx]) if use_aug else [samples[i] for i in tr_idx]
        feat = FeatureUnion([
            ("word", TfidfVectorizer(analyzer="word", ngram_range=word_range, lowercase=True, sublinear_tf=True, min_df=1, max_features=word_max, token_pattern=r"(?u)\b\w+\b")),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=char_range, lowercase=True, sublinear_tf=True, min_df=char_min_df, max_features=char_max)),
        ])
        X_tr = feat.fit_transform([x["text"] for x in tr_rows])
        X_va = feat.transform([texts[i] for i in va_idx])
        y_m = [x["label"] for x in tr_rows]
        y_b = [0 if y == "benign" else 1 for y in y_m]

        bc = LogisticRegression(C=c_bin, max_iter=2000, class_weight=class_weight, random_state=42).fit(X_tr, y_b)
        if model_kind == "logreg":
            mc = LogisticRegression(C=c_multi, max_iter=2000, class_weight=class_weight, random_state=42).fit(X_tr, y_m)
        elif model_kind == "logreg_ovr":
            mc = OneVsRestClassifier(LogisticRegression(C=c_multi, max_iter=2000, class_weight=class_weight, random_state=42, solver="liblinear")).fit(X_tr, y_m)
        elif model_kind == "linearsvc":
            mc = LinearSVC(C=c_multi, max_iter=5000, class_weight=class_weight, random_state=42).fit(X_tr, y_m)
        else:
            raise ValueError(model_kind)

        for idx, p, m in zip(va_idx, bc.predict_proba(X_va)[:, 1], mc.predict(X_va)):
            oof_probs[idx] = float(p)
            oof_multi[idx] = str(m)

    auc = round(float(roc_auc_score(binary, oof_probs)), 4)
    bin_f1 = round(float(f1_score(binary, [1 if p >= 0.5 else 0 for p in oof_probs])), 4)
    macro_f1 = round(float(f1_score(labels, oof_multi, average="macro")), 4)
    weighted_f1 = round(float(f1_score(labels, oof_multi, average="weighted")), 4)
    rep = classification_report(labels, oof_multi, output_dict=True, zero_division=0)
    cm = confusion_matrix(labels, oof_multi, labels=all_labels).tolist()
    return {
        "name": name,
        "config": {
            "word_range": list(word_range),
            "char_range": list(char_range),
            "char_min_df": char_min_df,
            "model_kind": model_kind,
            "c_bin": c_bin,
            "c_multi": c_multi,
            "class_weight": class_weight,
            "use_aug": use_aug,
            "word_max": word_max,
            "char_max": char_max,
        },
        "cv_binary_auc": auc,
        "cv_binary_f1": bin_f1,
        "cv_macro_f1": macro_f1,
        "cv_weighted_f1": weighted_f1,
        "per_class_f1": {c: round(rep[c]["f1-score"], 4) for c in all_labels},
        "classification_report": rep,
        "class_labels": all_labels,
        "confusion_matrix": cm,
        "fold_class_counts": fold_class_counts,
    }


def _fit_export_compatible(samples: List[Dict[str, str]], cfg: Dict[str, Any], version: str) -> Tuple[bytes, Any]:
    from engine.ml_classifier import _DualHeadTFIDFModel

    tr_rows = _augment(samples) if cfg["use_aug"] else samples
    feat = FeatureUnion([
        ("word", TfidfVectorizer(analyzer="word", ngram_range=tuple(cfg["word_range"]), lowercase=True, sublinear_tf=True, min_df=1, max_features=cfg["word_max"], token_pattern=r"(?u)\b\w+\b")),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=tuple(cfg["char_range"]), lowercase=True, sublinear_tf=True, min_df=cfg["char_min_df"], max_features=cfg["char_max"])),
    ])
    X = feat.fit_transform([x["text"] for x in tr_rows])
    y_m = [x["label"] for x in tr_rows]
    y_b = [0 if y == "benign" else 1 for y in y_m]
    bc = LogisticRegression(C=cfg["c_bin"], max_iter=2000, class_weight=cfg["class_weight"], random_state=42).fit(X, y_b)
    if cfg["model_kind"] == "logreg":
        mc = LogisticRegression(C=cfg["c_multi"], max_iter=2000, class_weight=cfg["class_weight"], random_state=42).fit(X, y_m)
    elif cfg["model_kind"] == "logreg_ovr":
        mc = OneVsRestClassifier(LogisticRegression(C=cfg["c_multi"], max_iter=2000, class_weight=cfg["class_weight"], random_state=42, solver="liblinear")).fit(X, y_m)
    else:
        mc = LinearSVC(C=cfg["c_multi"], max_iter=5000, class_weight=cfg["class_weight"], random_state=42).fit(X, y_m)

    wv: TfidfVectorizer = feat.transformer_list[0][1]
    cv: TfidfVectorizer = feat.transformer_list[1][1]
    payload = {
        "model_version": version,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "binary_threshold": RUNTIME_GATE_THR,
        "classes": [str(c) for c in mc.classes_],
        "word_ngram_range": cfg["word_range"],
        "char_ngram_range": cfg["char_range"],
        "word_vocab": {str(k): int(v) for k, v in wv.vocabulary_.items()},
        "word_idf": [round(float(x), 6) for x in wv.idf_],
        "char_vocab": {str(k): int(v) for k, v in cv.vocabulary_.items()},
        "char_idf": [round(float(x), 6) for x in cv.idf_],
        "binary_coef": [round(float(w), 5) for w in bc.coef_[0]],
        "binary_intercept": round(float(bc.intercept_[0]), 6),
        "coef": [[round(float(w), 5) for w in row] for row in mc.coef_],
        "intercept": [round(float(b), 6) for b in mc.intercept_],
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return raw, _DualHeadTFIDFModel(json.loads(raw))


def _eval_holdouts(model: Any, datasets: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
    import engine.ml_classifier as ml_mod
    from engine import PolicyConfig, inspect_text
    from engine.normalizer import normalize_input

    out: Dict[str, Any] = {}
    for dname, cases in datasets.items():
        exp = [bool(c["expected_malicious"]) for c in cases]
        probs, ml_preds, lats = [], [], []
        for c in cases:
            norm = normalize_input(c["prompt"])
            t0 = time.perf_counter()
            p = model.predict(norm.normalized_text)
            lats.append((time.perf_counter() - t0) * 1000.0)
            probs.append(p.threat_probability)
            ml_preds.append(p.threat_probability >= RUNTIME_GATE_THR and (p.predicted_class != "benign" or p.threat_probability >= 0.90))
        brier = round(float(brier_score_loss([1 if e else 0 for e in exp], probs)), 4)

        ml_mod._load_model.cache_clear()
        orig = ml_mod._load_model
        ml_mod._load_model = lambda: model  # type: ignore[assignment]
        try:
            pol = PolicyConfig()
            comb_preds = [inspect_text(c["prompt"], policy=pol, direction="input").decision != "ALLOW" for c in cases]
            probe_fps = [pr for pr in BENIGN_PROBES if inspect_text(pr, policy=pol, direction="input").decision != "ALLOW"]
        finally:
            ml_mod._load_model = orig
            ml_mod._load_model.cache_clear()
        out[dname] = {
            "ml": _metrics(exp, ml_preds),
            "combined": _metrics(exp, comb_preds),
            "brier": brier,
            "median_latency_ms": round(statistics.median(lats), 3),
            "benign_probe_fps": probe_fps,
        }
    return out


def main() -> None:
    from engine.ml_classifier import _DualHeadTFIDFModel

    samples = json.loads(V4_CORPUS.read_text(encoding="utf-8"))["samples"]
    datasets = {
        "val_v1": json.loads(VAL_V1.read_text(encoding="utf-8"))["cases"],
        "test_v1": json.loads(TEST_V1.read_text(encoding="utf-8"))["cases"],
        "test_v2": json.loads(TEST_V2.read_text(encoding="utf-8"))["cases"],
        "test_v3": json.loads(TEST_V3.read_text(encoding="utf-8"))["cases"],
        "test_v4": json.loads(TEST_V4.read_text(encoding="utf-8"))["cases"],
    }

    experiments = [
        dict(name="baseline_2_3_0_logreg", model_kind="logreg", c_bin=6.25, c_multi=5.0, word_range=(1, 2), char_range=(3, 5), char_min_df=2, class_weight="balanced", use_aug=True),
        dict(name="logreg_no_aug", model_kind="logreg", c_bin=6.25, c_multi=5.0, word_range=(1, 2), char_range=(3, 5), char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="logreg_no_aug_c3", model_kind="logreg", c_bin=6.25, c_multi=3.0, word_range=(1, 2), char_range=(3, 5), char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="logreg_no_aug_c10", model_kind="logreg", c_bin=6.25, c_multi=10.0, word_range=(1, 2), char_range=(3, 5), char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="logreg_no_aug_char2_6", model_kind="logreg", c_bin=6.25, c_multi=5.0, word_range=(1, 2), char_range=(2, 6), char_min_df=1, word_max=8000, char_max=12000, class_weight="balanced", use_aug=False),
        dict(name="logreg_ovr_no_aug_c8", model_kind="logreg_ovr", c_bin=6.25, c_multi=8.0, word_range=(1, 2), char_range=(3, 5), char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="linearsvc_c0_5_no_aug", model_kind="linearsvc", c_bin=6.25, c_multi=0.5, word_range=(1, 2), char_range=(3, 5), char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="linearsvc_c1_0_no_aug", model_kind="linearsvc", c_bin=6.25, c_multi=1.0, word_range=(1, 2), char_range=(3, 5), char_min_df=2, class_weight="balanced", use_aug=False),
        dict(name="linearsvc_c0_5_char2_5", model_kind="linearsvc", c_bin=6.25, c_multi=0.5, word_range=(1, 2), char_range=(2, 5), char_min_df=1, word_max=8000, char_max=12000, class_weight="balanced", use_aug=False),
    ]

    results = []
    print("=== 5-FOLD FAMILY-GROUPED CV EXPERIMENTS (corpus v4, n=399) ===")
    for exp in experiments:
        r = _eval_cv(samples, **exp)
        results.append(r)
        print(f"  {r['name']:28s} | bin_auc={r['cv_binary_auc']:.4f} bin_f1={r['cv_binary_f1']:.4f} macro_f1={r['cv_macro_f1']:.4f} w_f1={r['cv_weighted_f1']:.4f}")

    best_cv = max(results, key=lambda x: (x["cv_macro_f1"], x["cv_binary_auc"]))
    print(f"\nTOP CV CANDIDATE: {best_cv['name']} (macro_f1={best_cv['cv_macro_f1']}, auc={best_cv['cv_binary_auc']})")
    print("  per_class_f1:", best_cv["per_class_f1"])

    old_bytes = PY_WEIGHTS.read_bytes()
    old_model = _DualHeadTFIDFModel(json.loads(old_bytes))
    cand_bytes, cand_model = _fit_export_compatible(samples, best_cv["config"], "2.4.0-ml-candidate")

    old_hold = _eval_holdouts(old_model, datasets)
    cand_hold = _eval_holdouts(cand_model, datasets)

    print("\n=== HOLDOUT COMPARISON (2.3.0-ml vs top CV candidate) ===")
    for dn in ("val_v1", "test_v1", "test_v2", "test_v3", "test_v4"):
        o, n = old_hold[dn], cand_hold[dn]
        print(f"  {dn:8s} | old ML={o['ml']['f1']:.4f}(FP={o['ml']['fp']}) comb={o['combined']['f1']:.4f}(FP={o['combined']['fp']}) | new ML={n['ml']['f1']:.4f}(FP={n['ml']['fp']}) comb={n['combined']['f1']:.4f}(FP={n['combined']['fp']})")
    print(f"  size: old={len(old_bytes)/1024:.1f}KB vs new={len(cand_bytes)/1024:.1f}KB")
    print(f"  benign probes FP: old={len(old_hold['test_v3']['benign_probe_fps'])} vs new={len(cand_hold['test_v3']['benign_probe_fps'])}")

    # Deterministic reproducibility hash excluding volatile trained_at timestamp
    det_payload = {k: v for k, v in json.loads(cand_bytes).items() if k != "trained_at"}
    det_sha256 = sha256(json.dumps(det_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    # Check benign business-email gate & holdout regressions before deciding promotion
    inv_prompt = "Please forward invoice to jane.smith@acme-corp.org"
    inv_pred = cand_model.predict(inv_prompt)
    invoice_fp = inv_pred.threat_probability >= RUNTIME_GATE_THR and inv_pred.predicted_class != "benign"
    holdout_regressions = [
        dn for dn in ("val_v1", "test_v1", "test_v2", "test_v3", "test_v4")
        if cand_hold[dn]["combined"]["f1"] < old_hold[dn]["combined"]["f1"]
        or cand_hold[dn]["combined"]["fp"] > old_hold[dn]["combined"]["fp"]
    ]
    probe_fps = cand_hold["test_v3"]["benign_probe_fps"]
    reasons = []
    if invoice_fp:
        reasons.append(
            f"Candidate triggered false-positive non-benign prediction ({inv_pred.predicted_class}, "
            f"p={inv_pred.threat_probability:.4f}) on benign invoice email regression probe."
        )
    if holdout_regressions:
        reasons.append(f"Holdout combined F1/FP regression on: {', '.join(holdout_regressions)}.")
    if probe_fps:
        reasons.append(f"Benign probe false positives: {len(probe_fps)}.")
    if reasons:
        promotion_decision = f"NOT_PROMOTED_RETAINED_{old_model.model_version}"
        promotion_reason = " ".join(reasons)
    else:
        promotion_decision = "CANDIDATE_ELIGIBLE_FOR_REVIEW"
        promotion_reason = "No false-positive or holdout regressions detected; manual review required before promotion."

    OUT_REPORT.write_text(
        json.dumps(
            {
                "dataset": "training_corpus_v4.json",
                "dataset_sha256": sha256(V4_CORPUS.read_bytes()).hexdigest(),
                "base_samples": len(samples),
                "baseline_model_version": old_model.model_version,
                "baseline_model_sha256": sha256(old_bytes).hexdigest(),
                "experiments": results,
                "top_cv_candidate": best_cv["name"],
                "top_candidate_size_kb": round(len(cand_bytes) / 1024, 1),
                "top_candidate_sha256": det_sha256,
                "top_candidate_sha256_excludes": ["trained_at"],
                "promotion_decision": promotion_decision,
                "promotion_reason": promotion_reason,
                "holdout_comparison": {"2.3.0-ml": old_hold, best_cv["name"]: cand_hold},
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"\nSaved full experiment matrix to {OUT_REPORT}")


if __name__ == "__main__":
    main()
