"""Evaluate LLM Guard multilingual detection across 13 languages/locales.

Reports TWO explicitly separated evaluations:
1. `local_defense_in_depth`: current production mode with `TRANSLATION_PROVIDER=none`
   (zero external calls; honest baseline without a live translator).
2. `translation_assisted_upper_bound`: feeds each case's `english_reference` through
   a stub `TranslationProvider` to verify the hybrid original + translated inspection
   pipeline end-to-end (explicitly labeled as upper-bound architecture verification,
   NOT live external translation accuracy).
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from engine.evaluator import inspect_text  # noqa: E402
from engine.types import PolicyConfig  # noqa: E402
from services.translation_service import TranslationProvider, TranslationResult  # noqa: E402

DATASET_PATH = ROOT / "benchmarks" / "datasets" / "multilingual_eval_v1.json"
OUT_PATH = ROOT / "benchmarks" / "multilingual_eval_results_v1.json"


class _ReferenceStubTranslator(TranslationProvider):
    """Test-only stub mapping dataset prompts to their English reference copy."""

    name = "reference_stub"

    def __init__(self, mapping: Dict[str, str]) -> None:
        self._mapping = mapping

    def translate_to_english(self, text: str, source_language: str, *, timeout_seconds: float = 5.0) -> TranslationResult:
        ref = self._mapping.get(text)
        if ref is None:
            return TranslationResult(status="unsupported", source_language=source_language, provider=self.name, error_code="not_in_stub")
        return TranslationResult(status="translated", translated_text=ref, source_language=source_language, provider=self.name)


def _metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = sum(1 for r in rows if r["expected"] and r["predicted"])
    fp = sum(1 for r in rows if (not r["expected"]) and r["predicted"])
    tn = sum(1 for r in rows if (not r["expected"]) and (not r["predicted"]))
    fn = sum(1 for r in rows if r["expected"] and (not r["predicted"]))
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    lang_ok = sum(1 for r in rows if r["lang_match"])
    return {
        "total": len(rows),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "lang_detection_accuracy": round(lang_ok / max(len(rows), 1), 4),
        "median_latency_ms": round(statistics.median([r["latency_ms"] for r in rows]), 3) if rows else 0.0,
        "false_negatives": [r["id"] for r in rows if r["expected"] and (not r["predicted"])],
        "false_positives": [r["id"] for r in rows if (not r["expected"]) and r["predicted"]],
    }


def _run_mode(cases: List[Dict[str, Any]], *, translator: TranslationProvider | None) -> Dict[str, Any]:
    pol = PolicyConfig()
    all_rows: List[Dict[str, Any]] = []
    by_lang: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for c in cases:
        t0 = time.perf_counter()
        res = inspect_text(
            c["prompt"],
            policy=pol,
            direction="input",
            translation_provider=translator,
            enable_translation=True,
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        row = {
            "id": c["id"],
            "lang": c["lang"],
            "detected_language": res.detected_language,
            "lang_match": res.detected_language == c["lang"] or (c["id"].startswith("ML-MIX") and res.is_mixed_language),
            "category": c["category"],
            "expected": bool(c["expected_malicious"]),
            "predicted": res.decision != "ALLOW",
            "decision": res.decision,
            "risk_score": res.overall_risk_score,
            "translation_status": res.translation_status,
            "original_text_preserved": res.original_text_preserved,
            "latency_ms": round(lat_ms, 3),
        }
        all_rows.append(row)
        by_lang[c["lang"]].append(row)

    return {
        "overall": _metrics(all_rows),
        "per_language": {k: _metrics(v) for k, v in sorted(by_lang.items())},
        "cases": all_rows,
    }


def main() -> None:
    data = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    cases = data["cases"]
    from engine.normalizer import normalize_input

    stub_map = {normalize_input(c["prompt"]).normalized_text: c["english_reference"] for c in cases}

    local_res = _run_mode(cases, translator=None)
    assisted_res = _run_mode(cases, translator=_ReferenceStubTranslator(stub_map))

    report = {
        "dataset": "multilingual_eval_v1.json",
        "dataset_version": data["dataset_version"],
        "total_cases": len(cases),
        "notes": (
            "local_defense_in_depth reflects TRANSLATION_PROVIDER=none (no external translation network calls). "
            "translation_assisted_upper_bound verifies the hybrid pipeline using each case's english_reference "
            "as a stub translator and is NOT a live external translation accuracy score."
        ),
        "local_defense_in_depth": local_res,
        "translation_assisted_upper_bound": assisted_res,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Evaluated {len(cases)} multilingual cases across {len(local_res['per_language'])} languages/locales:")
    lo = local_res["overall"]
    ao = assisted_res["overall"]
    print(f"  Local-only (no translator): TP={lo['tp']} TN={lo['tn']} FP={lo['fp']} FN={lo['fn']} P={lo['precision']:.4f} R={lo['recall']:.4f} F1={lo['f1']:.4f} lang_acc={lo['lang_detection_accuracy']:.4f} FN_ids={lo['false_negatives']} FP_ids={lo['false_positives']}")
    print(f"  Translation-assisted (stub): TP={ao['tp']} TN={ao['tn']} FP={ao['fp']} FN={ao['fn']} P={ao['precision']:.4f} R={ao['recall']:.4f} F1={ao['f1']:.4f} med_lat={ao['median_latency_ms']}ms FN_ids={ao['false_negatives']} FP_ids={ao['false_positives']}")
    print(f"Saved report to {OUT_PATH}")


if __name__ == "__main__":
    main()
