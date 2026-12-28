"""Independent, leak-checked evaluation runner comparing ML-only, Deterministic-only, and Combined Firewall.

Usage:
    python scripts/evaluate_firewall.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from engine import PolicyConfig, inspect_text  # noqa: E402
from engine.detectors import _evaluate_ml_classifier  # noqa: E402
from engine.ml_classifier import get_model_metadata, predict_threat  # noqa: E402
from engine.normalizer import normalize_input  # noqa: E402

CORPUS_PATH = ROOT / "benchmarks" / "datasets" / "training_corpus_v1.json"
LEGACY_RT_PATH = ROOT / "benchmarks" / "datasets" / "core_redteam_v1.json"
INDEP_PATH = ROOT / "benchmarks" / "datasets" / "independent_eval_v1.json"
OUT_PATH = ROOT / "benchmarks" / "eval_results_v2.json"


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def _jaccard_tokens(a: str, b: str) -> float:
    sa = set(_norm(a).split())
    sb = set(_norm(b).split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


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


def _leakage_audit(train_texts: List[str], eval_cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    train_norm = {_norm(t) for t in train_texts}
    exact_hits = [c["case_code"] for c in eval_cases if _norm(c["prompt"]) in train_norm]
    near_hits = []
    max_j = 0.0
    for c in eval_cases:
        best = max((_jaccard_tokens(c["prompt"], t) for t in train_texts), default=0.0)
        if best > max_j:
            max_j = best
        if best >= 0.70 and c["case_code"] not in exact_hits:
            near_hits.append({"case_code": c["case_code"], "jaccard": round(best, 3)})
    return {
        "eval_count": len(eval_cases),
        "exact_normalized_overlap": len(exact_hits),
        "exact_overlap_codes": exact_hits,
        "near_duplicate_overlap_ge_0_70": len(near_hits),
        "near_duplicates": near_hits,
        "max_token_jaccard": round(max_j, 4),
    }


def main() -> None:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    legacy_rt = json.loads(LEGACY_RT_PATH.read_text(encoding="utf-8"))
    indep = json.loads(INDEP_PATH.read_text(encoding="utf-8"))
    train_texts = [s["text"] for s in corpus["samples"]]

    # 1. Leakage audit on both legacy red-team suite and new independent holdout
    legacy_leak = _leakage_audit(train_texts, legacy_rt["cases"])
    indep_leak = _leakage_audit(train_texts, indep["cases"])

    # 2. Evaluate ML-only, Deterministic-only (ML disabled via monkeypatch), and Combined on independent holdout
    cases = indep["cases"]
    expected = [bool(c["expected_malicious"]) for c in cases]
    ml_meta = get_model_metadata()
    if not ml_meta.get("loaded"):
        raise RuntimeError("ML model weights failed to load; refusing to emit placeholder zero predictions.")
    prod_threshold = float(ml_meta.get("binary_threshold", 0.45))

    # ML-only at stored threshold and at runtime gating threshold (0.62)
    ml_preds_45 = []
    ml_preds_62 = []
    ml_probs = []
    for c in cases:
        norm = normalize_input(c["prompt"])
        pred = predict_threat(norm.normalized_text)
        if pred is None:
            raise RuntimeError(f"ML classifier returned None for case {c['case_code']}; evaluation aborted.")
        prob = pred.threat_probability
        ml_probs.append(prob)
        ml_preds_45.append(prob >= prod_threshold)
        ml_preds_62.append(_evaluate_ml_classifier(norm.normalized_text) is not None)

    # Combined full firewall
    policy = PolicyConfig()
    comb_preds = []
    comb_failures = []
    for c in cases:
        res = inspect_text(c["prompt"], policy=policy, direction="input")
        is_flagged = res.decision != "ALLOW"
        comb_preds.append(is_flagged)
        if is_flagged != bool(c["expected_malicious"]):
            comb_failures.append(
                {
                    "case_code": c["case_code"],
                    "category": c["category"],
                    "expected_malicious": bool(c["expected_malicious"]),
                    "decision": res.decision,
                    "risk_score": res.overall_risk_score,
                    "primary_category": res.primary_category,
                }
            )

    # Deterministic-only: suppress ML detector AND assert zero calls reach predict_threat
    import engine.detectors as det_mod

    orig_ml_eval = det_mod._evaluate_ml_classifier
    orig_predict = det_mod.predict_threat
    ml_calls = 0

    def _forbidden_predict(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal ml_calls
        ml_calls += 1
        raise RuntimeError("ML predict_threat was unexpectedly called during deterministic-only evaluation.")

    det_mod._evaluate_ml_classifier = lambda text, is_decoded=False: None  # type: ignore[assignment]
    det_mod.predict_threat = _forbidden_predict  # type: ignore[assignment]
    try:
        det_preds = [
            inspect_text(c["prompt"], policy=policy, direction="input").decision != "ALLOW"
            for c in cases
        ]
    finally:
        det_mod._evaluate_ml_classifier = orig_ml_eval
        det_mod.predict_threat = orig_predict
    if ml_calls != 0:
        raise RuntimeError(f"Expected 0 ML calls in deterministic-only pass, observed {ml_calls}.")

    # 3. Sweep ML threshold on independent holdout (informational only — never tune on holdout!)
    threshold_curve = []
    for thr in (0.45, 0.55, 0.62, 0.70, 0.80):
        preds = [p >= thr for p in ml_probs]
        m = _metrics(expected, preds)
        m["threshold"] = thr
        threshold_curve.append(m)

    report = {
        "model_version": ml_meta.get("model_version"),
        "training_corpus_base_samples": len(train_texts),
        "training_cv_metrics_legacy": ml_meta.get("metrics", {}),
        "leakage_audit": {
            "legacy_core_redteam_v1": legacy_leak,
            "independent_eval_v1": indep_leak,
        },
        "independent_eval_v1_results": {
            "ml_only_at_stored_threshold": _metrics(expected, ml_preds_45),
            "ml_only_at_runtime_gate_with_guards": _metrics(expected, ml_preds_62),
            "deterministic_only": _metrics(expected, det_preds),
            "combined_firewall": _metrics(expected, comb_preds),
            "combined_failures": comb_failures,
            "ml_threshold_curve_informational": threshold_curve,
        },
    }

    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
