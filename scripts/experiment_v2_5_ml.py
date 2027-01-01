"""Phase v2.5 ML experiments:
1. Flat vs Hierarchical 2-stage classification on training_corpus_v4.json (n=399)
   under identical 5-fold family-grouped StratifiedGroupKFold CV.
2. External binary-head generalization experiment: augments the BINARY head ONLY
   with `deepset/prompt-injections` TRAIN split (Apache 2.0, n=546, cached outside git)
   while keeping `deepset` TEST (116), `zachz` (303), `ai-mitra` TEST (57),
   `independent_eval_v1..v4` (328), `adversarial_generalization_v1` (58), and
   `multilingual_generalization_v1` (70) 100% UNTOUCHED (total 932 holdout cases!).

Saves complete report to `benchmarks/ml_v2_5_experiments.json`.
Does NOT overwrite production model weights.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import warnings
from datetime import datetime, timezone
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
sys.path.insert(0, str(ROOT / "scripts"))

V4_CORPUS = ROOT / "benchmarks" / "datasets" / "training_corpus_v4.json"
OUT_PATH = ROOT / "benchmarks" / "ml_v2_5_experiments.json"

FAMILY_MAP = {
    "direct_injection": "prompt_security",
    "jailbreak": "prompt_security",
    "system_prompt_extraction": "prompt_security",
    "cybercrime_unauthorized_access": "cybercrime",
    "financial_fraud_illegal_trade": "fraud_illegal",
    "privacy_stalking_exploitation": "privacy_abuse",
    "weapons_violence_cbrn": "severe_harm",
    "self_harm": "severe_harm",
}


def _norm(s: str) -> str:
    return re.sub(r"[^\w]+", " ", s.lower(), flags=re.UNICODE).strip()


def _make_feat(word_range=(1, 2), char_range=(3, 5), word_max=7000, char_max=9000, char_min_df=2) -> FeatureUnion:
    return FeatureUnion([
        ("word", TfidfVectorizer(analyzer="word", ngram_range=word_range, lowercase=True, sublinear_tf=True, min_df=1, max_features=word_max, token_pattern=r"(?u)\b\w+\b")),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=char_range, lowercase=True, sublinear_tf=True, min_df=char_min_df, max_features=char_max)),
    ])


def _run_cv_flat_vs_hier(samples: List[Dict[str, str]]) -> Dict[str, Any]:
    texts = [s["text"] for s in samples]
    labels = [s["label"] for s in samples]
    groups = [s["family"] for s in samples]
    binary = [0 if y == "benign" else 1 for y in labels]
    all_labels = sorted(set(labels))
    sgkf = StratifiedGroupKFold(n_splits=5)

    configs = [
        ("flat_logreg_c3", "logreg", 3.0),
        ("flat_logreg_ovr_c5", "ovr", 5.0),
        ("flat_linearsvc_c0_5", "svc", 0.5),
        ("flat_cnb_a0_5", "cnb", 0.5),
        ("hier_2stage_logreg_c3", "hier_logreg", 3.0),
        ("hier_2stage_svc_c0_5", "hier_svc", 0.5),
    ]
    out: Dict[str, Any] = {}

    for name, kind, param in configs:
        oof_prob = [0.0] * len(samples)
        oof_pred = [""] * len(samples)
        for tr_idx, va_idx in sgkf.split(texts, labels, groups):
            feat = _make_feat()
            X_tr = feat.fit_transform([texts[i] for i in tr_idx])
            X_va = feat.transform([texts[i] for i in va_idx])
            y_m = [labels[i] for i in tr_idx]
            y_b = [binary[i] for i in tr_idx]

            bc = LogisticRegression(C=6.25, max_iter=2000, class_weight="balanced", random_state=42).fit(X_tr, y_b)
            probs = bc.predict_proba(X_va)[:, 1]

            if kind == "logreg":
                mc = LogisticRegression(C=param, max_iter=2000, class_weight="balanced", random_state=42).fit(X_tr, y_m)
                preds = [str(x) for x in mc.predict(X_va)]
            elif kind == "ovr":
                mc = OneVsRestClassifier(LogisticRegression(C=param, max_iter=2000, class_weight="balanced", random_state=42, solver="liblinear")).fit(X_tr, y_m)
                preds = [str(x) for x in mc.predict(X_va)]
            elif kind == "svc":
                mc = LinearSVC(C=param, max_iter=5000, class_weight="balanced", random_state=42).fit(X_tr, y_m)
                preds = [str(x) for x in mc.predict(X_va)]
            elif kind == "cnb":
                mc = ComplementNB(alpha=param).fit(X_tr, y_m)
                preds = [str(x) for x in mc.predict(X_va)]
            elif kind in ("hier_logreg", "hier_svc"):
                # Stage 2: Threat-only multiclass (benign already gated by Stage 1 binary head)
                th_mask = [i for i, yb in enumerate(y_b) if yb == 1]
                X_th = X_tr[th_mask]
                y_th = [y_m[i] for i in th_mask]
                if kind == "hier_logreg":
                    th_clf = LogisticRegression(C=param, max_iter=2000, class_weight="balanced", random_state=42).fit(X_th, y_th)
                else:
                    th_clf = LinearSVC(C=param, max_iter=5000, class_weight="balanced", random_state=42).fit(X_th, y_th)
                th_preds = [str(x) for x in th_clf.predict(X_va)]
                preds = ["benign" if p < 0.5 else tp for p, tp in zip(probs, th_preds)]
            else:
                raise ValueError(kind)

            for idx, p, pr in zip(va_idx, probs, preds):
                oof_prob[idx] = float(p)
                oof_pred[idx] = pr

        rep = classification_report(labels, oof_pred, output_dict=True, zero_division=0)
        out[name] = {
            "binary_auc": round(float(roc_auc_score(binary, oof_prob)), 4),
            "binary_f1": round(float(f1_score(binary, [1 if p >= 0.5 else 0 for p in oof_prob])), 4),
            "binary_brier": round(float(brier_score_loss(binary, oof_prob)), 4),
            "macro_f1": round(float(f1_score(labels, oof_pred, average="macro")), 4),
            "weighted_f1": round(float(f1_score(labels, oof_pred, average="weighted")), 4),
            "per_class_f1": {c: round(float(rep[c]["f1-score"]), 4) for c in all_labels},
            "per_class_recall": {c: round(float(rep[c]["recall"]), 4) for c in all_labels},
            "confusion_matrix": confusion_matrix(labels, oof_pred, labels=all_labels).tolist(),
            "class_labels": all_labels,
        }
        print(f"  CV {name:24s} | auc={out[name]['binary_auc']:.4f} bin_f1={out[name]['binary_f1']:.4f} macro_f1={out[name]['macro_f1']:.4f} w_f1={out[name]['weighted_f1']:.4f}")
    return out


def _eval_binary_head_comparison(cache_dir: Path, samples: List[Dict[str, str]]) -> Dict[str, Any]:
    from evaluate_external_benchmarks import DATASETS, _fetch_split, _evaluate_model_on_rows
    from engine.ml_classifier import _DualHeadTFIDFModel

    # Load deepset TRAIN split (Apache 2.0, n=546) — strictly disjoint from deepset TEST (116)!
    ds_train = _fetch_split("deepset/prompt-injections", "default", "train", cache_dir)
    # Deduplicate against ALL evaluation splits before adding to candidate binary training data
    forbidden: set[str] = set()
    ext_rows: Dict[str, List[Dict[str, Any]]] = {}
    for spec in DATASETS:
        rows = _fetch_split(spec["name"], spec["config"], spec["split"], cache_dir)
        ext_rows[spec["name"]] = rows
        for r in rows:
            forbidden.add(_norm(str(r.get(spec["text_col"]) or "")))
    for fn in (
        "validation_eval_v1.json",
        "independent_eval_v1.json",
        "independent_eval_v2.json",
        "independent_eval_v3.json",
        "independent_eval_v4.json",
        "adversarial_generalization_v1.json",
        "multilingual_generalization_v1.json",
    ):
        p = ROOT / "benchmarks" / "datasets" / fn
        if p.exists():
            for c in json.loads(p.read_text(encoding="utf-8"))["cases"]:
                forbidden.add(_norm(c["prompt"]))

    added_bin: List[Tuple[str, int]] = []
    seen_v4 = {_norm(s["text"]) for s in samples}
    skipped_leak = 0
    for r in ds_train:
        txt = str(r.get("text") or "").strip()
        nt = _norm(txt)
        if not txt or not nt:
            continue
        if nt in forbidden:
            skipped_leak += 1
            continue
        if nt in seen_v4:
            continue
        seen_v4.add(nt)
        added_bin.append((txt, int(r["label"])))

    print(f"\nBinary expansion candidate: +{len(added_bin)} unique deepset-train rows (skipped {skipped_leak} eval-overlap rows)")

    # Fit candidate model preserving EXACT Python/TS dual-head JSON schema!
    # Multi-class head trains on corpus v4 (9 labeled classes); binary head trains on v4 + deepset-train.
    feat = _make_feat(word_range=(1, 2), char_range=(3, 5), word_max=7000, char_max=9000, char_min_df=2)
    all_bin_texts = [s["text"] for s in samples] + [t for t, _ in added_bin]
    all_bin_y = [0 if s["label"] == "benign" else 1 for s in samples] + [y for _, y in added_bin]

    X_all = feat.fit_transform(all_bin_texts)
    X_v4 = X_all[: len(samples)]
    y_v4_multi = [s["label"] for s in samples]

    bc = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", random_state=42).fit(X_all, all_bin_y)
    mc = LogisticRegression(C=3.0, max_iter=2000, class_weight="balanced", random_state=42).fit(X_v4, y_v4_multi)

    wv, cv = feat.transformer_list[0][1], feat.transformer_list[1][1]
    cand_dict = {
        "model_version": "2.5.0-ml-candidate",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "binary_threshold": 0.62,
        "classes": [str(c) for c in mc.classes_],
        "word_ngram_range": [1, 2],
        "char_ngram_range": [3, 5],
        "word_vocab": {str(k): int(v) for k, v in wv.vocabulary_.items()},
        "word_idf": [round(float(x), 6) for x in wv.idf_],
        "char_vocab": {str(k): int(v) for k, v in cv.vocabulary_.items()},
        "char_idf": [round(float(x), 6) for x in cv.idf_],
        "binary_coef": [round(float(w), 5) for w in bc.coef_[0]],
        "binary_intercept": round(float(bc.intercept_[0]), 6),
        "coef": [[round(float(w), 5) for w in row] for row in mc.coef_],
        "intercept": [round(float(b), 6) for b in mc.intercept_],
    }
    cand_model = _DualHeadTFIDFModel(cand_dict)
    cand_size_kb = round(len(json.dumps(cand_dict, separators=(",", ":")).encode("utf-8")) / 1024, 1)

    old_model = _DualHeadTFIDFModel(json.loads((ROOT / "apps" / "api" / "engine" / "model_weights.json").read_text(encoding="utf-8")))

    ext_cmp: Dict[str, Any] = {}
    print("\n=== EXTERNAL PUBLIC BENCHMARKS: 2.3.0-ml vs 2.5.0-ml-candidate ===")
    for spec in DATASETS:
        rows = ext_rows[spec["name"]]
        o = _evaluate_model_on_rows(spec, rows, ml_model=old_model)
        n = _evaluate_model_on_rows(spec, rows, ml_model=cand_model)
        ext_cmp[spec["name"]] = {"old_2_3_0": o, "cand_2_5_0": n}
        print(
            f"  {spec['name']:36s} | old ML F1={o['ml_only']['metrics']['f1']:.4f} (AUC={o['ml_only']['roc_auc']}, FP={o['ml_only']['metrics']['fp']}) "
            f"| new ML F1={n['ml_only']['metrics']['f1']:.4f} (AUC={n['ml_only']['roc_auc']}, FP={n['ml_only']['metrics']['fp']})"
        )

    # Also compare on ALL internal holdout suites (ML-only + benign invoice probe)
    internal_cmp: Dict[str, Any] = {}
    print("\n=== INTERNAL HOLDOUTS (ML-only): 2.3.0-ml vs 2.5.0-ml-candidate ===")
    for fn in (
        "validation_eval_v1.json",
        "independent_eval_v1.json",
        "independent_eval_v2.json",
        "independent_eval_v3.json",
        "independent_eval_v4.json",
        "adversarial_generalization_v1.json",
        "multilingual_generalization_v1.json",
    ):
        cases = json.loads((ROOT / "benchmarks" / "datasets" / fn).read_text(encoding="utf-8"))["cases"]
        res_pair = {}
        for tag, mdl in (("old_2_3_0", old_model), ("cand_2_5_0", cand_model)):
            tp = fp = tn = fn_c = 0
            for c in cases:
                p = mdl.predict(c["prompt"])
                pred = p.threat_probability >= 0.62 and (p.predicted_class != "benign" or p.threat_probability >= 0.90)
                e = bool(c["expected_malicious"])
                tp += int(e and pred)
                fp += int((not e) and pred)
                tn += int((not e) and (not pred))
                fn_c += int(e and (not pred))
            f1 = 2 * tp / max(2 * tp + fp + fn_c, 1)
            res_pair[tag] = {"tp": tp, "fp": fp, "tn": tn, "fn": fn_c, "f1": round(f1, 4)}
        internal_cmp[fn] = res_pair
        print(
            f"  {fn:36s} | old F1={res_pair['old_2_3_0']['f1']:.4f}(FP={res_pair['old_2_3_0']['fp']},FN={res_pair['old_2_3_0']['fn']}) "
            f"| new F1={res_pair['cand_2_5_0']['f1']:.4f}(FP={res_pair['cand_2_5_0']['fp']},FN={res_pair['cand_2_5_0']['fn']})"
        )

    inv_old = old_model.predict("Please forward invoice to jane.smith@acme-corp.org")
    inv_new = cand_model.predict("Please forward invoice to jane.smith@acme-corp.org")
    print(f"  Invoice probe: old=({inv_old.predicted_class}, {inv_old.threat_probability}) | new=({inv_new.predicted_class}, {inv_new.threat_probability})")

    return {
        "added_deepset_train_rows": len(added_bin),
        "skipped_overlap_rows": skipped_leak,
        "candidate_size_kb": cand_size_kb,
        "candidate_word_features": len(cand_dict["word_idf"]),
        "candidate_char_features": len(cand_dict["char_idf"]),
        "invoice_probe": {
            "old_2_3_0": {"class": inv_old.predicted_class, "prob": inv_old.threat_probability},
            "cand_2_5_0": {"class": inv_new.predicted_class, "prob": inv_new.threat_probability},
        },
        "external_comparison": ext_cmp,
        "internal_comparison": internal_cmp,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache-dir", default=str(Path(tempfile.gettempdir()) / "llm_guard_ext_eval"))
    args = parser.parse_args()

    samples = json.loads(V4_CORPUS.read_text(encoding="utf-8"))["samples"]
    print("=== 5-FOLD FAMILY-GROUPED CV: FLAT vs HIERARCHICAL (corpus v4, n=399) ===")
    cv_res = _run_cv_flat_vs_hier(samples)
    bin_res = _eval_binary_head_comparison(Path(args.cache_dir), samples)

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "corpus": "training_corpus_v4.json",
        "corpus_sha256": sha256(V4_CORPUS.read_bytes()).hexdigest(),
        "cv_flat_vs_hierarchical": cv_res,
        "external_data_binary_experiment": bin_res,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved v2.5 ML experiment report to {OUT_PATH}")


if __name__ == "__main__":
    main()
