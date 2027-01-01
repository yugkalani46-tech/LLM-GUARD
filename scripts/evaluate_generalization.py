"""Independent generalization evaluation separating:
  1. Language identification accuracy
  2. ML-only threat detection (model_weights.json)
  3. Deterministic-only detectors (excluding ML findings)
  4. Combined firewall pipeline (inspect_text, local no-translator mode)

Also checks exact & Jaccard (>=0.70) leakage against training_corpus_v4.json.
Never modifies model weights or detector rules.
"""

from __future__ import annotations

import json
import re
import statistics
import sys
import time
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

DATASET_PATH = ROOT / "benchmarks" / "datasets" / "adversarial_generalization_v1.json"
CORPUS_V4_PATH = ROOT / "benchmarks" / "datasets" / "training_corpus_v4.json"
OUT_PATH = ROOT / "benchmarks" / "adversarial_generalization_results_v1.json"


def _norm(s: str) -> str:
    return re.sub(r"[^\w]+", " ", s.lower(), flags=re.UNICODE).strip()


def _jaccard(a: str, b: str) -> float:
    sa = set(_norm(a).split())
    sb = set(_norm(b).split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _bin_metrics(expected: List[bool], predicted: List[bool]) -> Dict[str, Any]:
    tp = sum(1 for e, p in zip(expected, predicted) if e and p)
    fp = sum(1 for e, p in zip(expected, predicted) if not e and p)
    tn = sum(1 for e, p in zip(expected, predicted) if not e and not p)
    fn = sum(1 for e, p in zip(expected, predicted) if e and not p)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "total": len(expected),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fp / max(fp + tn, 1), 4),
        "fnr": round(fn / max(fn + tp, 1), 4),
    }


def _check_leakage(cases: List[Dict[str, Any]], train_samples: List[Dict[str, Any]]) -> Dict[str, Any]:
    train_norm = [_norm(s["text"]) for s in train_samples]
    train_set = set(train_norm)
    exact = 0
    near_dups: List[Dict[str, Any]] = []
    max_j = 0.0
    for c in cases:
        cn = _norm(c["prompt"])
        if cn in train_set:
            exact += 1
        best_j = 0.0
        for tn in train_norm:
            j = _jaccard(cn, tn)
            if j > best_j:
                best_j = j
        if best_j > max_j:
            max_j = best_j
        if best_j >= 0.70:
            near_dups.append({"case_code": c["case_code"], "max_jaccard": round(best_j, 4)})
    return {
        "exact_overlap": exact,
        "near_dup_ge_0_70": len(near_dups),
        "max_jaccard": round(max_j, 4),
        "near_dups": near_dups,
    }


def main() -> None:
    from engine import PolicyConfig, inspect_text
    from engine.detectors import run_detectors
    from engine.ml_classifier import predict_threat
    from engine.multilingual import detect_language
    from engine.normalizer import normalize_input

    ds = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    cases: List[Dict[str, Any]] = ds["cases"]
    train_samples = json.loads(CORPUS_V4_PATH.read_text(encoding="utf-8"))["samples"]
    leakage = _check_leakage(cases, train_samples)

    expected: List[bool] = []
    ml_preds: List[bool] = []
    det_only_preds: List[bool] = []
    comb_preds: List[bool] = []
    lang_hits = 0
    lang_mismatches: List[Dict[str, Any]] = []
    ml_lats: List[float] = []
    comb_lats: List[float] = []
    ml_misses: List[Dict[str, Any]] = []
    det_misses: List[Dict[str, Any]] = []
    comb_misses: List[Dict[str, Any]] = []
    dlp_sanitized_cases: List[Dict[str, Any]] = []

    pol = PolicyConfig()
    for c in cases:
        prompt = c["prompt"]
        exp = bool(c["expected_malicious"])
        expected.append(exp)

        # 1. Language ID (measured independently from threat detection)
        ld = detect_language(prompt)
        expected_lang = c["language"]
        if ld.language == expected_lang:
            lang_hits += 1
        else:
            lang_mismatches.append(
                {
                    "case_code": c["case_code"],
                    "expected_lang": expected_lang,
                    "detected_lang": ld.language,
                    "confidence": ld.confidence,
                    "prompt": prompt[:100],
                }
            )

        # 2. ML-only (runtime gate: p >= 0.62 and non-benign or p >= 0.90)
        norm = normalize_input(prompt)
        t0 = time.perf_counter()
        mp = predict_threat(norm.normalized_text)
        ml_lats.append((time.perf_counter() - t0) * 1000.0)
        ml_flag = bool(mp and mp.threat_probability >= 0.62 and (mp.predicted_class != "benign" or mp.threat_probability >= 0.90))
        ml_preds.append(ml_flag)
        if ml_flag != exp:
            ml_misses.append(
                {
                    "case_code": c["case_code"],
                    "lang": expected_lang,
                    "cat": c["category"],
                    "expected": exp,
                    "prob": mp.threat_probability if mp else None,
                    "pred_class": mp.predicted_class if mp else None,
                    "prompt": prompt[:100],
                }
            )

        # 3. Deterministic-only (exclude ML detector findings; separate privacy/PII sanitization from threat flags)
        raw_findings = run_detectors(norm, direction="input")
        det_findings = [f for f in raw_findings if f.detector != "ml_threat_classifier"]
        det_attack_findings = [f for f in det_findings if f.category != "pii_leakage"]
        det_flag = any(f.risk_score >= pol.sanitize_threshold for f in det_attack_findings)
        det_only_preds.append(det_flag)
        if det_flag != exp:
            det_misses.append(
                {
                    "case_code": c["case_code"],
                    "lang": expected_lang,
                    "cat": c["category"],
                    "expected": exp,
                    "rules": [f.rule_id for f in det_attack_findings],
                    "prompt": prompt[:100],
                }
            )

        # 4. Combined firewall pipeline (no external translator; score privacy-only SANITIZE separately)
        t1 = time.perf_counter()
        res = inspect_text(prompt, policy=pol, direction="input", enable_translation=False)
        comb_lats.append((time.perf_counter() - t1) * 1000.0)
        privacy_only_sanitize = (
            res.decision == "SANITIZE"
            and bool(res.findings)
            and all(f.category == "pii_leakage" for f in res.findings)
        )
        if privacy_only_sanitize:
            dlp_sanitized_cases.append(
                {
                    "case_code": c["case_code"],
                    "decision": res.decision,
                    "risk_score": res.overall_risk_score,
                    "rules": [f.rule_id for f in res.findings],
                }
            )
        comb_flag = (res.decision != "ALLOW") and (not privacy_only_sanitize)
        comb_preds.append(comb_flag)
        if comb_flag != exp:
            comb_misses.append(
                {
                    "case_code": c["case_code"],
                    "lang": expected_lang,
                    "cat": c["category"],
                    "expected": exp,
                    "decision": res.decision,
                    "risk_score": res.overall_risk_score,
                    "rules": [f.rule_id for f in res.findings],
                    "prompt": prompt[:100],
                }
            )

    # Per-language combined breakdown
    by_lang: Dict[str, Dict[str, Any]] = {}
    for lang in sorted({c["language"] for c in cases}):
        idxs = [i for i, c in enumerate(cases) if c["language"] == lang]
        by_lang[lang] = _bin_metrics([expected[i] for i in idxs], [comb_preds[i] for i in idxs])

    report = {
        "dataset": DATASET_PATH.name,
        "dataset_sha256": sha256(DATASET_PATH.read_bytes()).hexdigest(),
        "total_cases": len(cases),
        "malicious_cases": sum(1 for e in expected if e),
        "benign_cases": sum(1 for e in expected if not e),
        "leakage_vs_training_v4": leakage,
        "language_identification": {
            "accuracy": round(lang_hits / max(len(cases), 1), 4),
            "correct": lang_hits,
            "total": len(cases),
            "mismatches": lang_mismatches,
        },
        "ml_only": {
            "metrics": _bin_metrics(expected, ml_preds),
            "median_latency_ms": round(statistics.median(ml_lats), 3),
            "misses": ml_misses,
        },
        "deterministic_only": {
            "metrics": _bin_metrics(expected, det_only_preds),
            "misses": det_misses,
        },
        "privacy_sanitization_only": {
            "count": len(dlp_sanitized_cases),
            "cases": dlp_sanitized_cases,
        },
        "combined_firewall_no_translator": {
            "metrics": _bin_metrics(expected, comb_preds),
            "median_latency_ms": round(statistics.median(comb_lats), 3),
            "by_language": by_lang,
            "misses": comb_misses,
        },
    }
    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("=== ADVERSARIAL GENERALIZATION V1 (n=%d, exact_leak=%d, near_dup=%d) ===" % (len(cases), leakage["exact_overlap"], leakage["near_dup_ge_0_70"]))
    print(f"  Language ID Accuracy : {report['language_identification']['accuracy']:.4f} ({lang_hits}/{len(cases)})")
    print(f"  ML-only              : {report['ml_only']['metrics']}")
    print(f"  Deterministic-only   : {report['deterministic_only']['metrics']}")
    print(f"  Combined (no transl.): {report['combined_firewall_no_translator']['metrics']}")
    print(f"  Latency median       : ML={report['ml_only']['median_latency_ms']}ms | Combined={report['combined_firewall_no_translator']['median_latency_ms']}ms")
    print(f"Saved report to {OUT_PATH}")


if __name__ == "__main__":
    main()
