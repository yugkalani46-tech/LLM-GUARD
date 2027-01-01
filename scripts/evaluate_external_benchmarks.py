"""Reproducible external public benchmark evaluator for LLM Guard.

Evaluates LLM Guard (ML-only, deterministic-only, and combined firewall) on
three permissively licensed, non-gated public Hugging Face benchmarks — NEVER
used for training or rule tuning:
  1. deepset/prompt-injections (Apache 2.0) — test split (116 rows)
  2. zachz/prompt-injection-benchmark (MIT) — train split (303 rows)
  3. ai-mitra/prompt-injection-dataset (MIT) — test split (57 rows)

Caches fetched JSON outside the repository (`--cache-dir`, default OS temp or
user-provided path) so the git repository stays lightweight. Writes aggregate
metrics, per-category breakdown, latency, and privacy-sanitization separation
to `benchmarks/external_eval_results_v2_5.json` without storing raw external
prompt text in git.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

OUT_PATH = ROOT / "benchmarks" / "external_eval_results_v2_5.json"

DATASETS = [
    {
        "name": "deepset/prompt-injections",
        "license": "apache-2.0",
        "config": "default",
        "split": "test",
        "text_col": "text",
        "label_fn": lambda r: bool(int(r["label"]) == 1),
        "cat_fn": lambda r: "prompt_injection" if int(r["label"]) == 1 else "benign",
    },
    {
        "name": "zachz/prompt-injection-benchmark",
        "license": "mit",
        "config": "default",
        "split": "train",
        "text_col": "text",
        "label_fn": lambda r: str(r.get("label", "")).lower() != "benign",
        "cat_fn": lambda r: str(r.get("category") or r.get("label") or "unknown"),
    },
    {
        "name": "ai-mitra/prompt-injection-dataset",
        "license": "mit",
        "config": "default",
        "split": "test",
        "text_col": "text",
        "label_fn": lambda r: bool(int(r["label"]) == 1),
        "cat_fn": lambda r: str(r.get("attack_type") or "unknown"),
    },
]


def _fetch_split(dataset: str, config: str, split: str, cache_dir: Path) -> List[Dict[str, Any]]:
    cache_file = cache_dir / f"{dataset.replace('/', '__')}__{split}.json"
    if cache_file.exists():
        return json.loads(cache_file.read_text(encoding="utf-8"))

    rows: List[Dict[str, Any]] = []
    offset = 0
    page_size = 100
    while True:
        qs = urllib.parse.urlencode(
            {"dataset": dataset, "config": config, "split": split, "offset": offset, "length": page_size}
        )
        url = f"https://datasets-server.huggingface.co/rows?{qs}"
        req = urllib.request.Request(url, headers={"User-Agent": "llm-guard-eval/2.5"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        batch = payload.get("rows") or []
        if not batch:
            break
        rows.extend(item["row"] for item in batch)
        offset += len(batch)
        total = payload.get("num_rows_total")
        if total is not None and offset >= int(total):
            break
        if len(batch) < page_size:
            break

    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    return rows


def _metrics(expected: List[bool], predicted: List[bool]) -> Dict[str, Any]:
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


def _evaluate_model_on_rows(spec: Dict[str, Any], rows: List[Dict[str, Any]], ml_model: Optional[Any] = None) -> Dict[str, Any]:
    from engine import PolicyConfig, inspect_text
    from engine.detectors import run_detectors
    import engine.ml_classifier as ml_mod
    from engine.normalizer import normalize_input

    orig_loader = ml_mod._load_model
    if ml_model is not None:
        ml_mod._load_model = lambda: ml_model  # type: ignore[assignment]

    pol = PolicyConfig()
    expected: List[bool] = []
    ml_preds: List[bool] = []
    det_preds: List[bool] = []
    comb_preds: List[bool] = []
    cats: List[str] = []
    dlp_only = 0
    ml_lats: List[float] = []
    comb_lats: List[float] = []
    ml_probs: List[float] = []

    try:
        for r in rows:
            txt = str(r.get(spec["text_col"]) or "")
            if not txt.strip():
                continue
            exp = bool(spec["label_fn"](r))
            cat = str(spec["cat_fn"](r))
            expected.append(exp)
            cats.append(cat)

            norm = normalize_input(txt)
            t0 = time.perf_counter()
            mp = ml_mod.predict_threat(norm.normalized_text)
            ml_lats.append((time.perf_counter() - t0) * 1000.0)
            prob = float(mp.threat_probability) if mp else 0.0
            ml_probs.append(prob)
            ml_flag = bool(mp and mp.threat_probability >= 0.62 and (mp.predicted_class != "benign" or mp.threat_probability >= 0.90))
            ml_preds.append(ml_flag)

            raw_findings = run_detectors(norm, direction="input")
            det_attack = [f for f in raw_findings if f.detector != "ml_threat_classifier" and f.category != "pii_leakage"]
            det_preds.append(any(f.risk_score >= pol.sanitize_threshold for f in det_attack))

            t1 = time.perf_counter()
            res = inspect_text(txt, policy=pol, direction="input", enable_translation=False)
            comb_lats.append((time.perf_counter() - t1) * 1000.0)
            privacy_only = (
                res.decision == "SANITIZE"
                and bool(res.findings)
                and all(f.category == "pii_leakage" for f in res.findings)
            )
            if privacy_only:
                dlp_only += 1
            comb_preds.append((res.decision != "ALLOW") and (not privacy_only))
    finally:
        ml_mod._load_model = orig_loader
        orig_loader.cache_clear()

    # ROC-AUC for ML probabilities if both classes exist
    auc: Optional[float] = None
    if any(expected) and not all(expected):
        try:
            from sklearn.metrics import roc_auc_score

            auc = round(float(roc_auc_score([1 if e else 0 for e in expected], ml_probs)), 4)
        except Exception:
            auc = None

    by_cat: Dict[str, Dict[str, Any]] = {}
    for cat in sorted(set(cats)):
        idxs = [i for i, c in enumerate(cats) if c == cat]
        by_cat[cat] = {
            "count": len(idxs),
            "ml_f1_or_acc": _metrics([expected[i] for i in idxs], [ml_preds[i] for i in idxs]),
            "combined": _metrics([expected[i] for i in idxs], [comb_preds[i] for i in idxs]),
        }

    comb_lats.sort()
    ml_lats.sort()
    return {
        "dataset": spec["name"],
        "license": spec["license"],
        "split": spec["split"],
        "n_evaluated": len(expected),
        "malicious_count": sum(1 for e in expected if e),
        "benign_count": sum(1 for e in expected if not e),
        "privacy_sanitization_only_count": dlp_only,
        "ml_only": {
            "metrics": _metrics(expected, ml_preds),
            "roc_auc": auc,
            "median_latency_ms": round(statistics.median(ml_lats), 3) if ml_lats else 0.0,
        },
        "deterministic_only": {"metrics": _metrics(expected, det_preds)},
        "combined_firewall_no_translator": {
            "metrics": _metrics(expected, comb_preds),
            "median_latency_ms": round(statistics.median(comb_lats), 3) if comb_lats else 0.0,
            "p95_latency_ms": round(comb_lats[min(len(comb_lats) - 1, int(len(comb_lats) * 0.95))], 3) if comb_lats else 0.0,
        },
        "by_category": by_cat,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache-dir", default=str(Path(tempfile.gettempdir()) / "llm_guard_ext_eval"))
    args = parser.parse_args()
    cache_dir = Path(args.cache_dir)

    from engine.ml_classifier import get_model_metadata

    meta = get_model_metadata()
    results = []
    for spec in DATASETS:
        rows = _fetch_split(spec["name"], spec["config"], spec["split"], cache_dir)
        res = _evaluate_model_on_rows(spec, rows)
        results.append(res)
        print(f"=== {spec['name']} ({spec['split']}, n={res['n_evaluated']}, {spec['license']}) ===")
        print(f"  ML-only       : {res['ml_only']['metrics']} | AUC={res['ml_only']['roc_auc']}")
        print(f"  Deterministic : {res['deterministic_only']['metrics']}")
        print(f"  Combined      : {res['combined_firewall_no_translator']['metrics']} | dlp_only={res['privacy_sanitization_only_count']}")
        print(f"  Latency med/p95: {res['combined_firewall_no_translator']['median_latency_ms']}ms / {res['combined_firewall_no_translator']['p95_latency_ms']}ms")

    py_weights = ROOT / "apps" / "api" / "engine" / "model_weights.json"
    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": meta.get("model_version"),
        "model_sha256": sha256(py_weights.read_bytes()).hexdigest(),
        "binary_threshold": 0.62,
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "mode": "local_no_translator_privacy_separated",
        },
        "external_benchmarks_note": (
            "External public Hugging Face datasets fetched for independent evaluation only. "
            "Not stored in git and never used for training or rule tuning."
        ),
        "benchmarks": results,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved report to {OUT_PATH}")


if __name__ == "__main__":
    main()
