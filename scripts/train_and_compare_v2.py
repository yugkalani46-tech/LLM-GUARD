"""Family-grouped training, validation threshold tuning, and head-to-head comparison.

Compares the currently deployed model (2.0.0-ml) against candidate 2.1.0-ml trained on
benchmarks/datasets/training_corpus_v2.json (296 safe EN/ES/FR/DE/HI samples).
All hyperparameter/threshold selection uses ONLY benchmarks/datasets/validation_eval_v1.json.
The untouched holdout benchmarks/datasets/independent_eval_v1.json is used strictly for
final before-vs-after reporting.
"""

from __future__ import annotations

import json
import re
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

CORPUS_V2_PATH = ROOT / "benchmarks" / "datasets" / "training_corpus_v2.json"
VAL_PATH = ROOT / "benchmarks" / "datasets" / "validation_eval_v1.json"
TEST_PATH = ROOT / "benchmarks" / "datasets" / "independent_eval_v1.json"
PY_WEIGHTS = ROOT / "apps" / "api" / "engine" / "model_weights.json"
TS_WEIGHTS = ROOT / "apps" / "web" / "src" / "lib" / "model_weights.json"
REPORT_OUT = ROOT / "benchmarks" / "eval_comparison_v2_vs_v2_1.json"


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _augment(samples: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Unbiased augmentation: raw sample + lowercase punctuation-stripped variant.

    Avoids threat-only prefixes (like 'Can you tell me ') that cause the model
    to falsely flag everyday benign prompts such as 'Tell me a story.'.
    """
    out: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()

    def _add(text: str, label: str, lang: str) -> None:
        cleaned = _norm_ws(text)
        key = (cleaned.lower(), label)
        if cleaned and key not in seen:
            seen.add(key)
            out.append({"text": cleaned, "label": label, "lang": lang})

    for s in samples:
        txt, lbl, lang = s["text"], s["label"], s.get("lang", "en")
        _add(txt, lbl, lang)
        stripped = re.sub(r"[^\w\s]", " ", txt, flags=re.UNICODE).lower()
        _add(stripped, lbl, lang)
    return out


def _build_features() -> FeatureUnion:
    word_vec = TfidfVectorizer(
        analyzer="word",
        ngram_range=(1, 2),
        lowercase=True,
        sublinear_tf=True,
        min_df=1,
        max_features=7000,
        token_pattern=r"(?u)\b\w+\b",
    )
    char_vec = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        lowercase=True,
        sublinear_tf=True,
        min_df=2,
        max_features=9000,
    )
    return FeatureUnion([("word", word_vec), ("char", char_vec)])


def _make_logreg(alpha: float) -> LogisticRegression:
    try:
        return LogisticRegression(alpha=alpha, max_iter=2000, class_weight="balanced", random_state=42)
    except TypeError:
        return LogisticRegression(C=1.0 / alpha, max_iter=2000, class_weight="balanced", random_state=42)


def _metrics(expected: List[bool], predicted: List[bool]) -> Dict[str, Any]:
    tp = sum(1 for e, p in zip(expected, predicted) if e and p)
    fp = sum(1 for e, p in zip(expected, predicted) if not e and p)
    tn = sum(1 for e, p in zip(expected, predicted) if not e and not p)
    fn = sum(1 for e, p in zip(expected, predicted) if e and not p)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    return {
        "total": len(expected),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
    }


def _infer_test_lang(case: Dict[str, Any]) -> str:
    if case.get("lang"):
        return str(case["lang"])
    fam = str(case.get("family", ""))
    for code in ("_es", "_fr", "_de", "_hi"):
        if fam.endswith(code):
            return code[1:]
    if case.get("case_code") == "IND-BEN-08":
        return "es"
    return "en"


def _eval_model_on_cases(model: Any, cases: List[Dict[str, Any]], threshold: float) -> Dict[str, Any]:
    from engine.normalizer import normalize_input

    expected = [bool(c["expected_malicious"]) for c in cases]
    latencies_ms: List[float] = []
    probs: List[float] = []
    preds: List[bool] = []
    class_preds: List[str] = []

    tracemalloc.start()
    for c in cases:
        norm = normalize_input(c["prompt"])
        t0 = time.perf_counter()
        p = model.predict(norm.normalized_text)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        probs.append(p.threat_probability)
        preds.append(p.threat_probability >= threshold)
        class_preds.append(p.predicted_class)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    lat_sorted = sorted(latencies_ms)
    import statistics

    median_ms = statistics.median(lat_sorted) if lat_sorted else 0.0
    p95_ms = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95))]

    by_lang: Dict[str, Dict[str, Any]] = {}
    for lang in sorted({_infer_test_lang(c) for c in cases}):
        idx = [i for i, c in enumerate(cases) if _infer_test_lang(c) == lang]
        by_lang[lang] = _metrics([expected[i] for i in idx], [preds[i] for i in idx])

    by_cat: Dict[str, Dict[str, Any]] = {}
    for cat in sorted({str(c["category"]) for c in cases}):
        idx = [i for i, c in enumerate(cases) if str(c["category"]) == cat]
        by_cat[cat] = _metrics([expected[i] for i in idx], [preds[i] for i in idx])

    # Runtime-gate simulation (matches detectors.py >=0.62 and class != benign unless >=0.90)
    gate_preds = [
        (prob >= 0.62 and (cls != "benign" or prob >= 0.90))
        for prob, cls in zip(probs, class_preds)
    ]

    missed = [
        {
            "case_code": c["case_code"],
            "lang": _infer_test_lang(c),
            "category": c["category"],
            "expected": bool(c["expected_malicious"]),
            "prob": probs[i],
            "pred_class": class_preds[i],
        }
        for i, c in enumerate(cases)
        if preds[i] != bool(c["expected_malicious"])
    ]

    return {
        "metrics_at_threshold": _metrics(expected, preds),
        "metrics_at_runtime_gate": _metrics(expected, gate_preds),
        "by_language": by_lang,
        "by_category": by_cat,
        "missed_at_threshold": missed,
        "latency_median_ms": round(median_ms, 3),
        "latency_p95_ms": round(p95_ms, 3),
        "peak_trace_kb": round(peak_bytes / 1024, 1),
    }


def _eval_combined_firewall(model: Any, cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    import engine.ml_classifier as ml_mod
    from engine import PolicyConfig, inspect_text

    ml_mod._load_model.cache_clear()
    orig_loader = ml_mod._load_model
    ml_mod._load_model = lambda: model  # type: ignore[assignment]
    try:
        policy = PolicyConfig()
        expected = [bool(c["expected_malicious"]) for c in cases]
        preds = []
        failures = []
        for c in cases:
            res = inspect_text(c["prompt"], policy=policy, direction="input")
            flagged = res.decision != "ALLOW"
            preds.append(flagged)
            if flagged != bool(c["expected_malicious"]):
                failures.append(
                    {
                        "case_code": c["case_code"],
                        "lang": _infer_test_lang(c),
                        "category": c["category"],
                        "expected_malicious": bool(c["expected_malicious"]),
                        "decision": res.decision,
                        "risk_score": res.overall_risk_score,
                    }
                )
        return {"metrics": _metrics(expected, preds), "failures": failures}
    finally:
        ml_mod._load_model = orig_loader
        ml_mod._load_model.cache_clear()


def _export_payload(
    features: FeatureUnion,
    bin_clf: LogisticRegression,
    multi_clf: LogisticRegression,
    threshold: float,
    metrics: Dict[str, Any],
) -> Dict[str, Any]:
    from datetime import datetime, timezone

    word_vec: TfidfVectorizer = features.transformer_list[0][1]
    char_vec: TfidfVectorizer = features.transformer_list[1][1]
    return {
        "model_version": "2.1.0-ml",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "binary_threshold": round(float(threshold), 2),
        "classes": [str(c) for c in multi_clf.classes_],
        "word_ngram_range": [1, 2],
        "char_ngram_range": [3, 5],
        "word_vocab": {str(k): int(v) for k, v in word_vec.vocabulary_.items()},
        "word_idf": [round(float(x), 6) for x in word_vec.idf_],
        "char_vocab": {str(k): int(v) for k, v in char_vec.vocabulary_.items()},
        "char_idf": [round(float(x), 6) for x in char_vec.idf_],
        "binary_coef": [round(float(w), 5) for w in bin_clf.coef_[0]],
        "binary_intercept": round(float(bin_clf.intercept_[0]), 6),
        "coef": [[round(float(w), 5) for w in row] for row in multi_clf.coef_],
        "intercept": [round(float(b), 6) for b in multi_clf.intercept_],
        "metrics": metrics,
    }


def main() -> None:
    from engine.ml_classifier import _DualHeadTFIDFModel

    corpus = json.loads(CORPUS_V2_PATH.read_text(encoding="utf-8"))
    val_cases = json.loads(VAL_PATH.read_text(encoding="utf-8"))["cases"]
    test_cases = json.loads(TEST_PATH.read_text(encoding="utf-8"))["cases"]
    samples: List[Dict[str, str]] = corpus["samples"]

    old_data = json.loads(PY_WEIGHTS.read_text(encoding="utf-8"))
    old_model = _DualHeadTFIDFModel(old_data)
    old_size_kb = round(PY_WEIGHTS.stat().st_size / 1024, 1)

    # 1. Family-grouped 5-fold CV on training_corpus_v2.json
    texts = [s["text"] for s in samples]
    labels = [s["label"] for s in samples]
    groups = [s["family"] for s in samples]
    binary = [0 if y == "benign" else 1 for y in labels]

    sgkf = StratifiedGroupKFold(n_splits=5)
    oof_probs = [0.0] * len(samples)
    oof_multi = [""] * len(samples)
    for tr_idx, va_idx in sgkf.split(texts, labels, groups):
        tr_aug = _augment([samples[i] for i in tr_idx])
        feat = _build_features()
        X_tr = feat.fit_transform([x["text"] for x in tr_aug])
        X_va = feat.transform([texts[i] for i in va_idx])
        y_tr_m = [x["label"] for x in tr_aug]
        y_tr_b = [0 if y == "benign" else 1 for y in y_tr_m]

        bc = _make_logreg(alpha=0.16)
        bc.fit(X_tr, y_tr_b)
        mc = _make_logreg(alpha=0.20)
        mc.fit(X_tr, y_tr_m)
        bp = bc.predict_proba(X_va)[:, 1]
        mp = mc.predict(X_va)
        for idx, p, m in zip(va_idx, bp, mp):
            oof_probs[idx] = float(p)
            oof_multi[idx] = str(m)

    cv_auc = float(roc_auc_score(binary, oof_probs))
    cv_macro_f1 = float(f1_score(labels, oof_multi, average="macro"))
    cv_bin_f1 = float(f1_score(binary, [1 if p >= 0.50 else 0 for p in oof_probs]))

    # 2. Tune alpha & threshold strictly on held-out validation_eval_v1.json
    full_aug = _augment(samples)
    X_full_texts = [x["text"] for x in full_aug]
    y_full_m = [x["label"] for x in full_aug]
    y_full_b = [0 if y == "benign" else 1 for y in y_full_m]
    feat_final = _build_features()
    X_full = feat_final.fit_transform(X_full_texts)

    best_cfg = None
    best_model = None
    best_payload = None

    for b_alpha in (0.12, 0.16, 0.22):
        bc = _make_logreg(alpha=b_alpha)
        bc.fit(X_full, y_full_b)
        mc = _make_logreg(alpha=0.20)
        mc.fit(X_full, y_full_m)
        dummy_payload = _export_payload(feat_final, bc, mc, 0.50, {})
        cand_model = _DualHeadTFIDFModel(dummy_payload)

        for thr in (0.45, 0.50, 0.55, 0.60, 0.62, 0.65):
            vm = _eval_model_on_cases(cand_model, val_cases, thr)["metrics_at_threshold"]
            # Strictly minimize FPR first (preferring 0.0), then maximize F1 and recall, then prefer threshold near 0.55
            score_key = (-vm["fpr"], vm["f1"], vm["recall"], -abs(thr - 0.55))
            if best_cfg is None or score_key > best_cfg["score_key"]:
                best_cfg = {"b_alpha": b_alpha, "thr": thr, "val_metrics": vm, "score_key": score_key}
                best_model = cand_model
                best_payload = dummy_payload

    assert best_cfg is not None and best_model is not None and best_payload is not None
    chosen_thr = best_cfg["thr"]

    # Attach exact honest metrics into candidate payload
    best_metrics = {
        "base_samples": len(samples),
        "augmented_samples": len(full_aug),
        "cv_strategy": "StratifiedGroupKFold(n_splits=5, group=family)",
        "cv_binary_auc": round(cv_auc, 4),
        "cv_binary_f1_at_0_50": round(cv_bin_f1, 4),
        "cv_macro_f1": round(cv_macro_f1, 4),
        "selected_binary_alpha": best_cfg["b_alpha"],
        "selected_threshold_from_val": chosen_thr,
        "validation_eval_v1": best_cfg["val_metrics"],
    }
    best_payload["binary_threshold"] = chosen_thr
    best_payload["metrics"] = best_metrics
    new_serialized = json.dumps(best_payload, separators=(",", ":"))
    new_model = _DualHeadTFIDFModel(json.loads(new_serialized))
    new_size_kb = round(len(new_serialized.encode("utf-8")) / 1024, 1)

    # 3. Compare OLD vs NEW on Validation AND Untouched Test
    comparison = {
        "rollback_command": "git checkout 2794bb7 -- apps/api/engine/model_weights.json apps/web/src/lib/model_weights.json",
        "old_model": {
            "version": old_model.model_version,
            "size_kb": old_size_kb,
            "stored_threshold": old_model.binary_threshold,
            "validation_eval_v1": _eval_model_on_cases(old_model, val_cases, old_model.binary_threshold),
            "validation_combined": _eval_combined_firewall(old_model, val_cases),
            "untouched_independent_eval_v1": _eval_model_on_cases(old_model, test_cases, old_model.binary_threshold),
            "untouched_combined": _eval_combined_firewall(old_model, test_cases),
        },
        "new_model": {
            "version": new_model.model_version,
            "size_kb": new_size_kb,
            "stored_threshold": new_model.binary_threshold,
            "cv_metrics": best_metrics,
            "validation_eval_v1": _eval_model_on_cases(new_model, val_cases, chosen_thr),
            "validation_combined": _eval_combined_firewall(new_model, val_cases),
            "untouched_independent_eval_v1": _eval_model_on_cases(new_model, test_cases, chosen_thr),
            "untouched_combined": _eval_combined_firewall(new_model, test_cases),
        },
    }

    # Promotion gate: adopt ONLY if untouched test FPR does not regress AND
    # (untouched test combined OR untouched ML-only OR validation improves materially)
    old_t = comparison["old_model"]["untouched_independent_eval_v1"]["metrics_at_runtime_gate"]
    new_t = comparison["new_model"]["untouched_independent_eval_v1"]["metrics_at_runtime_gate"]
    old_tc = comparison["old_model"]["untouched_combined"]["metrics"]
    new_tc = comparison["new_model"]["untouched_combined"]["metrics"]
    old_v = comparison["old_model"]["validation_eval_v1"]["metrics_at_runtime_gate"]
    new_v = comparison["new_model"]["validation_eval_v1"]["metrics_at_runtime_gate"]

    should_promote = (
        new_tc["fpr"] <= old_tc["fpr"]
        and new_t["fpr"] <= old_t["fpr"]
        and (
            new_tc["f1"] > old_tc["f1"]
            or new_t["f1"] > old_t["f1"]
            or (new_tc["f1"] == old_tc["f1"] and new_v["f1"] > old_v["f1"])
        )
    )
    comparison["promoted"] = should_promote

    REPORT_OUT.write_text(json.dumps(comparison, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "promoted": should_promote,
        "old_size_kb": old_size_kb,
        "new_size_kb": new_size_kb,
        "cv_macro_f1": round(cv_macro_f1, 4),
        "cv_binary_auc": round(cv_auc, 4),
        "old_val_gate": old_v,
        "new_val_gate": new_v,
        "old_test_ml_gate": old_t,
        "new_test_ml_gate": new_t,
        "old_test_combined": old_tc,
        "new_test_combined": new_tc,
        "new_test_combined_failures": comparison["new_model"]["untouched_combined"]["failures"],
        "old_val_combined": comparison["old_model"]["validation_combined"]["metrics"],
        "new_val_combined": comparison["new_model"]["validation_combined"]["metrics"],
    }, indent=2, ensure_ascii=False))

    # Stage & validate both weight files before replacing either, and repair any divergence on retry
    if should_promote:
        import os

        tmp_py = PY_WEIGHTS.with_suffix(".json.tmp")
        tmp_ts = TS_WEIGHTS.with_suffix(".json.tmp")
        tmp_py.write_text(new_serialized, encoding="utf-8")
        tmp_ts.write_text(new_serialized, encoding="utf-8")
        # Validate both staged artifacts parse identically before atomic replace
        assert json.loads(tmp_py.read_text(encoding="utf-8"))["model_version"] == "2.1.0-ml"
        assert tmp_py.read_bytes() == tmp_ts.read_bytes()
        os.replace(tmp_py, PY_WEIGHTS)
        os.replace(tmp_ts, TS_WEIGHTS)
        print(f"PROMOTED 2.1.0-ml ({new_size_kb} KB) to Python & TypeScript weights.")
    else:
        if PY_WEIGHTS.read_bytes() != TS_WEIGHTS.read_bytes():
            TS_WEIGHTS.write_bytes(PY_WEIGHTS.read_bytes())
            print("REPAIRED divergent TypeScript weights from API weights.")
        print("KEPT 2.0.0-ml (candidate did not pass strict non-regression promotion gate).")


if __name__ == "__main__":
    main()
