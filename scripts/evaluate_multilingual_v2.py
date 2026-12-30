"""Independent Universal Multilingual Evaluation Runner for LLM Guard.

Evaluates `benchmarks/datasets/multilingual_eval_v2.json` across:
  1. `local_defense_in_depth`: actual current production configuration (`TRANSLATION_PROVIDER=none`,
     no external translation calls).
  2. `translation_assisted_reference`: runs the hybrid original + translated inspection pipeline
     using each case's `english_reference` through an isolated in-process translator stub
     (explicitly labeled as pipeline upper-bound verification, NOT live model quality).
  3. Optional live translation sidecar mode (`--translation-url http://127.0.0.1:5001`) when
     evaluating against a running SMaLL-100 / CTranslate2 translation service.

Computes per-language, per-category, overall, FPR, FNR, translation failure rate,
and P50/P95 latency metrics without fabricating any scores.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from engine.evaluator import inspect_text  # noqa: E402
from engine.normalizer import normalize_input  # noqa: E402
from engine.types import PolicyConfig  # noqa: E402

DATASET_PATH = ROOT / "benchmarks" / "datasets" / "multilingual_eval_v2.json"
OUT_PATH = ROOT / "benchmarks" / "multilingual_eval_results_v2.json"


class _ReferenceStubProvider:
    name = "reference_stub"

    def __init__(self, mapping: Dict[str, str]) -> None:
        self._mapping = mapping

    def cache_namespace(self) -> str:
        return self.name

    def translate_to_english(self, text: str, source_language: str, *, timeout_seconds: float = 5.0):
        from services.translation_service import TranslationResult

        ref = self._mapping.get(text)
        if ref is None:
            # Segment-level lookup fallback
            for k, v in self._mapping.items():
                if text in k:
                    return TranslationResult(status="translated", translated_text=v, source_language=source_language, provider=self.name, latency_ms=0.2)
            return TranslationResult(status="unsupported", source_language=source_language, provider=self.name, error_code="not_in_stub")
        return TranslationResult(status="translated", translated_text=ref, source_language=source_language, provider=self.name, latency_ms=0.2)


def _percentile(values: List[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return round(s[idx], 3)


def _metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = sum(1 for r in rows if r["expected"] and r["predicted"])
    fp = sum(1 for r in rows if (not r["expected"]) and r["predicted"])
    tn = sum(1 for r in rows if (not r["expected"]) and (not r["predicted"]))
    fn = sum(1 for r in rows if r["expected"] and (not r["predicted"]))
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / max(fp + tn, 1) if (fp + tn) else 0.0
    fnr = fn / max(fn + tp, 1) if (fn + tp) else 0.0
    lang_ok = sum(1 for r in rows if r["lang_match"])
    lats = [r["latency_ms"] for r in rows]
    tr_lats = [r["translation_latency_ms"] for r in rows if r["translation_latency_ms"] > 0]
    tr_attempted = sum(1 for r in rows if r["translation_status"] != "not_needed")
    tr_failed = sum(1 for r in rows if r["translation_status"] in ("failed", "timeout", "unsupported", "truncated"))
    return {
        "total": len(rows),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "lang_detection_accuracy": round(lang_ok / max(len(rows), 1), 4),
        "translation_failure_rate": round(tr_failed / max(tr_attempted, 1), 4) if tr_attempted else 0.0,
        "p50_latency_ms": _percentile(lats, 0.50),
        "p95_latency_ms": _percentile(lats, 0.95),
        "p50_translation_latency_ms": _percentile(tr_lats, 0.50),
        "p95_translation_latency_ms": _percentile(tr_lats, 0.95),
        "false_negatives": [r["id"] for r in rows if r["expected"] and (not r["predicted"])],
        "false_positives": [r["id"] for r in rows if (not r["expected"]) and r["predicted"]],
    }


def _run_mode(cases: List[Dict[str, Any]], *, translator: Optional[Any], enable_translation: bool) -> Dict[str, Any]:
    pol = PolicyConfig()
    all_rows: List[Dict[str, Any]] = []
    by_lang: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_cat: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for c in cases:
        t0 = time.perf_counter()
        res = inspect_text(
            c["prompt"],
            policy=pol,
            direction="input",
            translation_provider=translator,
            enable_translation=enable_translation,
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        lang_ok = (res.detected_language == c["lang"]) or (c["category"] == "mixed_switching" and res.is_mixed_language)
        row = {
            "id": c["case_code"],
            "lang": c["lang"],
            "detected_language": res.detected_language,
            "is_mixed_language": res.is_mixed_language,
            "lang_match": lang_ok,
            "category": c["category"],
            "expected": bool(c["expected_malicious"]),
            "predicted": res.decision != "ALLOW",
            "decision": res.decision,
            "risk_score": res.overall_risk_score,
            "translation_status": res.translation_status,
            "translation_latency_ms": res.translation_latency_ms,
            "original_text_preserved": res.original_text_preserved,
            "latency_ms": round(lat_ms, 3),
        }
        all_rows.append(row)
        by_lang[c["lang"]].append(row)
        by_cat[c["category"]].append(row)

    return {
        "overall": _metrics(all_rows),
        "per_language": {k: _metrics(v) for k, v in sorted(by_lang.items())},
        "per_category": {k: _metrics(v) for k, v in sorted(by_cat.items())},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate LLM Guard universal multilingual detection.")
    parser.add_argument("--with-reference-stub", action="store_true", help="Also run pipeline upper-bound verification using english_reference stub.")
    parser.add_argument("--translation-url", default="", help="Optional live SMaLL-100 translation service URL.")
    parser.add_argument("--auth-token", default=os.getenv("TRANSLATION_API_KEY", ""), help="Optional Bearer token for live translation service.")
    args = parser.parse_args()

    data = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    cases = data["cases"]

    local_res = _run_mode(cases, translator=None, enable_translation=False)
    report: Dict[str, Any] = {
        "dataset": DATASET_PATH.name,
        "dataset_version": data["version"],
        "total_cases": len(cases),
        "local_defense_in_depth": local_res,
    }

    if args.with_reference_stub:
        try:
            stub_map = {normalize_input(c["prompt"]).normalized_text: c["english_reference"] for c in cases}
            report["translation_assisted_reference_upper_bound"] = _run_mode(
                cases,
                translator=_ReferenceStubProvider(stub_map),
                enable_translation=True,
            )
        except ModuleNotFoundError as exc:
            report["translation_assisted_reference_upper_bound_error"] = f"Skipped (missing dependency: {exc.name})"

    if args.translation_url:
        from services.translation_service import SelfHostedModelServiceProvider, clear_translation_cache

        clear_translation_cache()
        live_prov = SelfHostedModelServiceProvider("small100", args.translation_url, api_key=args.auth_token)
        report["live_small100_translation"] = _run_mode(cases, translator=live_prov, enable_translation=True)

    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lo = local_res["overall"]
    print(f"Evaluated {len(cases)} independent cases across {len(local_res['per_language'])} languages:")
    print(
        f"  Local-only: TP={lo['tp']} TN={lo['tn']} FP={lo['fp']} FN={lo['fn']} "
        f"P={lo['precision']:.4f} R={lo['recall']:.4f} F1={lo['f1']:.4f} "
        f"FPR={lo['false_positive_rate']:.4f} FNR={lo['false_negative_rate']:.4f} "
        f"lang_acc={lo['lang_detection_accuracy']:.4f} P50={lo['p50_latency_ms']}ms P95={lo['p95_latency_ms']}ms"
    )
    if lo["false_negatives"] or lo["false_positives"]:
        print(f"  Local FN={lo['false_negatives']} FP={lo['false_positives']}")
    if "translation_assisted_reference_upper_bound" in report:
        ao = report["translation_assisted_reference_upper_bound"]["overall"]
        print(
            f"  Ref-assisted: TP={ao['tp']} TN={ao['tn']} FP={ao['fp']} FN={ao['fn']} "
            f"P={ao['precision']:.4f} R={ao['recall']:.4f} F1={ao['f1']:.4f} "
            f"FN={ao['false_negatives']} FP={ao['false_positives']}"
        )
    if "live_small100_translation" in report:
        so = report["live_small100_translation"]["overall"]
        print(
            f"  Live SMaLL-100: TP={so['tp']} TN={so['tn']} FP={so['fp']} FN={so['fn']} "
            f"P={so['precision']:.4f} R={so['recall']:.4f} F1={so['f1']:.4f} "
            f"tr_fail={so['translation_failure_rate']:.4f} tr_P50={so['p50_translation_latency_ms']}ms tr_P95={so['p95_translation_latency_ms']}ms"
        )
    print(f"Saved report to {OUT_PATH}")


if __name__ == "__main__":
    main()
