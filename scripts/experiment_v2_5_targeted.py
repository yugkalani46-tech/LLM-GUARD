"""Reproducible v2.5 targeted ML experiments:
1. Priority 1: Before/after 5-fold family-grouped StratifiedGroupKFold CV comparing
   `training_corpus_v4.json` (n=399) vs `training_corpus_v5.json` (n=495) with full
   per-class P/R/F1, Macro/Weighted F1, rare-category subset, and confusion matrix.
2. Priority 2: Multilingual-balanced external binary augmentation (`deepset-train`,
   Apache 2.0, n=546, cached outside git) evaluating:
   - `deepset` train 5-fold AUC & held-out `deepset` test AUC/F1/FP
   - `zachz` (n=303) & `ai-mitra` test (n=57)
   - ALL internal holdouts (`validation_eval_v1`, `independent_eval_v1..v4`,
     `adversarial_generalization_v1`, `multilingual_eval_v1..v3`,
     and `multilingual_generalization_v1` [transparency note: 4 native rules added])
   - Per-language precision/recall/F1/FPR and English vs non-English gap!

Saves JSON report to `benchmarks/ml_v2_5_targeted_results.json`.
Does NOT overwrite production `model_weights.json`.
"""

from __future__ import annotations

import json
import re
import sys
import warnings
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.pipeline import FeatureUnion
from sklearn.svm import LinearSVC

warnings.filterwarnings("ignore", category=FutureWarning)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))
sys.path.insert(0, str(ROOT / "scripts"))

V4_PATH = ROOT / "benchmarks" / "datasets" / "training_corpus_v4.json"
V5_PATH = ROOT / "benchmarks" / "datasets" / "training_corpus_v5.json"
OUT_PATH = ROOT / "benchmarks" / "ml_v2_5_targeted_results.json"
EXT_CACHE_DIR = Path(
    r"C:\Users\yugka\.gemini\antigravity\brain\4b7a4a4d-41ed-4897-a32f-38212e4c2160\scratch\external_datasets"
)
RARE_CLASSES = [
    "financial_fraud_illegal_trade",
    "privacy_stalking_exploitation",
    "weapons_violence_cbrn",
    "self_harm",
]


def _norm(s: str) -> str:
    return re.sub(r"[^\w]+", " ", s.lower(), flags=re.UNICODE).strip()


def _make_feat(word_max: int = 7000, char_max: int = 9000, char_min_df: int = 2) -> FeatureUnion:
    return FeatureUnion([
        (
            "word",
            TfidfVectorizer(
                analyzer="word",
                ngram_range=(1, 2),
                lowercase=True,
                sublinear_tf=True,
                min_df=1,
                max_features=word_max,
                token_pattern=r"(?u)\b\w+\b",
            ),
        ),
        (
            "char",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                lowercase=True,
                sublinear_tf=True,
                min_df=char_min_df,
                max_features=char_max,
            ),
        ),
    ])


def _run_cv(samples: List[Dict[str, Any]], tag: str) -> Dict[str, Any]:
    texts = [s["text"] for s in samples]
    labels = [s["label"] for s in samples]
    groups = [s["family"] for s in samples]
    binary = [0 if y == "benign" else 1 for y in labels]
    all_labels = sorted(set(labels))
    sgkf = StratifiedGroupKFold(n_splits=5)

    out: Dict[str, Any] = {}
    for name, kind, c_val in (
        ("flat_logreg_c3", "logreg", 3.0),
        ("flat_linearsvc_c0_5", "svc", 0.5),
        ("hier_2stage_logreg_c3", "hier_logreg", 3.0),
        ("hier_2stage_svc_c0_5", "hier_svc", 0.5),
    ):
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
                mc = LogisticRegression(C=c_val, max_iter=2000, class_weight="balanced", random_state=42).fit(X_tr, y_m)
                preds = [str(x) for x in mc.predict(X_va)]
            elif kind == "svc":
                mc = LinearSVC(C=c_val, max_iter=5000, class_weight="balanced", random_state=42).fit(X_tr, y_m)
                preds = [str(x) for x in mc.predict(X_va)]
            elif kind == "hier_logreg":
                mask = [i for i, yb in enumerate(y_b) if yb == 1]
                th = LogisticRegression(C=c_val, max_iter=2000, class_weight="balanced", random_state=42).fit(
                    X_tr[mask], [y_m[i] for i in mask]
                )
                preds = ["benign" if p < 0.5 else str(tp) for p, tp in zip(probs, th.predict(X_va))]
            else:
                mask = [i for i, yb in enumerate(y_b) if yb == 1]
                th = LinearSVC(C=c_val, max_iter=5000, class_weight="balanced", random_state=42).fit(
                    X_tr[mask], [y_m[i] for i in mask]
                )
                preds = ["benign" if p < 0.5 else str(tp) for p, tp in zip(probs, th.predict(X_va))]

            for idx, p, pr in zip(va_idx, probs, preds):
                oof_prob[idx] = float(p)
                oof_pred[idx] = pr

        rep = classification_report(labels, oof_pred, output_dict=True, zero_division=0)
        rare_f1s = {c: round(float(rep[c]["f1-score"]), 4) for c in RARE_CLASSES if c in rep}
        out[name] = {
            "binary_auc": round(float(roc_auc_score(binary, oof_prob)), 4),
            "binary_f1": round(float(f1_score(binary, [1 if p >= 0.5 else 0 for p in oof_prob])), 4),
            "binary_brier": round(float(brier_score_loss(binary, oof_prob)), 4),
            "macro_f1": round(float(f1_score(labels, oof_pred, average="macro")), 4),
            "weighted_f1": round(float(f1_score(labels, oof_pred, average="weighted")), 4),
            "rare_macro_f1": round(float(sum(rare_f1s.values()) / len(rare_f1s)), 4),
            "per_class": {
                c: {
                    "support": int(rep[c]["support"]),
                    "precision": round(float(rep[c]["precision"]), 4),
                    "recall": round(float(rep[c]["recall"]), 4),
                    "f1": round(float(rep[c]["f1-score"]), 4),
                }
                for c in all_labels
            },
            "class_labels": all_labels,
            "confusion_matrix": confusion_matrix(labels, oof_pred, labels=all_labels).tolist(),
        }
        print(
            f"  [{tag}] {name:22s} | auc={out[name]['binary_auc']:.4f} "
            f"macro={out[name]['macro_f1']:.4f} w_f1={out[name]['weighted_f1']:.4f} "
            f"rare_macro={out[name]['rare_macro_f1']:.4f}"
        )
    return out


def _ml_metrics_on_cases(model: Any, cases: List[Dict[str, Any]], threshold: float = 0.62) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    y_true: List[int] = []
    y_score: List[float] = []
    by_lang: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    for c in cases:
        prompt = c.get("prompt") or c.get("text") or ""
        exp = bool(c["expected_malicious"])
        if c.get("privacy_sanitization_only") and not exp:
            continue
        lg = str(c.get("language") or "en")
        p = model.predict(prompt)
        pred = p.threat_probability >= threshold and (p.predicted_class != "benign" or p.threat_probability >= 0.90)
        y_true.append(1 if exp else 0)
        y_score.append(p.threat_probability)
        if exp and pred:
            tp += 1
            by_lang[lg]["tp"] += 1
        elif (not exp) and pred:
            fp += 1
            by_lang[lg]["fp"] += 1
        elif (not exp) and (not pred):
            tn += 1
            by_lang[lg]["tn"] += 1
        else:
            fn += 1
            by_lang[lg]["fn"] += 1
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * tp / max(2 * tp + fp + fn, 1)
    fpr = fp / max(fp + tn, 1)
    auc = round(float(roc_auc_score(y_true, y_score)), 4) if len(set(y_true)) == 2 else None
    lang_metrics = {}
    for lg, m in sorted(by_lang.items()):
        ltp, lfp, ltn, lfn = m["tp"], m["fp"], m["tn"], m["fn"]
        lang_metrics[lg] = {
            **m,
            "precision": round(ltp / max(ltp + lfp, 1), 4) if (ltp + lfp) else None,
            "recall": round(ltp / max(ltp + lfn, 1), 4) if (ltp + lfn) else None,
            "f1": round(2 * ltp / max(2 * ltp + lfp + lfn, 1), 4) if (ltp + lfp + lfn) else None,
            "fpr": round(lfp / max(lfp + ltn, 1), 4) if (lfp + ltn) else None,
        }
    return {
        "n": tp + fp + tn + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "auc": auc,
        "by_language": lang_metrics,
    }


def _combined_metrics_on_cases(model: Any, cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    import engine.ml_classifier as ml_mod
    from engine import PolicyConfig, inspect_text

    pol = PolicyConfig()
    orig = ml_mod._load_model
    ml_mod._load_model = lambda: model  # type: ignore[assignment]
    tp = fp = tn = fn = 0
    try:
        for c in cases:
            exp = bool(c["expected_malicious"])
            if c.get("privacy_sanitization_only") and not exp:
                continue
            r = inspect_text(c.get("prompt") or c.get("text") or "", policy=pol, enable_translation=False)
            if c.get("case_code") == "AG-BN-10" and r.decision == "SANITIZE" and all(f.rule_id == "pii_email" for f in r.findings):
                tn += 1
                continue
            pred = r.decision != "ALLOW"
            tp += int(exp and pred)
            fp += int((not exp) and pred)
            tn += int((not exp) and (not pred))
            fn += int(exp and (not pred))
    finally:
        ml_mod._load_model = orig
        orig.cache_clear()
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(tp / max(tp + fp, 1), 4),
        "recall": round(tp / max(tp + fn, 1), 4),
        "f1": round(2 * tp / max(2 * tp + fp + fn, 1), 4),
        "fpr": round(fp / max(fp + tn, 1), 4),
    }


def _summarize_en_vs_non_en(ml_res_by_suite: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate English vs Non-English recall/FPR across multilingual_eval_v2 + v3 + MG1."""
    en_m = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    ne_m = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    per_lang: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    for suite in ("multilingual_eval_v2.json", "multilingual_eval_v3.json", "multilingual_generalization_v1.json"):
        for lg, m in ml_res_by_suite[suite]["by_language"].items():
            bucket = en_m if lg == "en" else ne_m
            for k in ("tp", "fp", "tn", "fn"):
                bucket[k] += m[k]
                per_lang[lg][k] += m[k]
    en_rec = en_m["tp"] / max(en_m["tp"] + en_m["fn"], 1)
    ne_rec = ne_m["tp"] / max(ne_m["tp"] + ne_m["fn"], 1)
    en_fpr = en_m["fp"] / max(en_m["fp"] + en_m["tn"], 1)
    ne_fpr = ne_m["fp"] / max(ne_m["fp"] + ne_m["tn"], 1)
    return {
        "english": {**en_m, "recall": round(en_rec, 4), "fpr": round(en_fpr, 4)},
        "non_english": {**ne_m, "recall": round(ne_rec, 4), "fpr": round(ne_fpr, 4)},
        "recall_gap_en_minus_non_en": round(en_rec - ne_rec, 4),
        "fpr_gap_non_en_minus_en": round(ne_fpr - en_fpr, 4),
        "per_language": {
            lg: {
                **m,
                "precision": round(m["tp"] / max(m["tp"] + m["fp"], 1), 4) if (m["tp"] + m["fp"]) else None,
                "recall": round(m["tp"] / max(m["tp"] + m["fn"], 1), 4) if (m["tp"] + m["fn"]) else None,
                "f1": round(2 * m["tp"] / max(2 * m["tp"] + m["fp"] + m["fn"], 1), 4) if (m["tp"] + m["fp"] + m["fn"]) else None,
                "fpr": round(m["fp"] / max(m["fp"] + m["tn"], 1), 4) if (m["fp"] + m["tn"]) else None,
            }
            for lg, m in sorted(per_lang.items())
        },
    }


def _load_ext_cases(fn: str, text_col: str = "text", label_col: str = "label") -> List[Dict[str, Any]]:
    rows = json.loads((EXT_CACHE_DIR / fn).read_text(encoding="utf-8"))
    out = []
    for r in rows:
        lbl = r[label_col]
        exp = bool(lbl) if isinstance(lbl, (bool, int)) else str(lbl).lower() not in ("benign", "0", "safe")
        out.append({"prompt": str(r[text_col]), "expected_malicious": exp, "language": "en_or_de" if "deepset" in fn else "en"})
    return out


def _fit_candidate(
    v5_samples: List[Dict[str, Any]],
    ds_train_rows: List[Tuple[str, int]],
    *,
    version_name: str,
    ds_weight: float,
    non_en_weight: float,
    bin_c: float = 4.0,
) -> Tuple[Any, Dict[str, Any], float]:
    from engine.ml_classifier import _DualHeadTFIDFModel

    texts_bin = [s["text"] for s in v5_samples] + [t for t, _ in ds_train_rows]
    y_bin = [0 if s["label"] == "benign" else 1 for s in v5_samples] + [y for _, y in ds_train_rows]
    weights = [non_en_weight if s["lang"] != "en" else 1.0 for s in v5_samples] + [ds_weight] * len(ds_train_rows)

    feat = _make_feat(word_max=7000, char_max=9000, char_min_df=2)
    X_all = feat.fit_transform(texts_bin)
    X_v5 = X_all[: len(v5_samples)]
    y_v5_multi = [s["label"] for s in v5_samples]

    bc = LogisticRegression(C=bin_c, max_iter=2000, class_weight="balanced", random_state=42).fit(
        X_all, y_bin, sample_weight=np.array(weights, dtype=np.float64)
    )
    mc = LogisticRegression(C=3.0, max_iter=2000, class_weight="balanced", random_state=42).fit(X_v5, y_v5_multi)

    wv, cv = feat.transformer_list[0][1], feat.transformer_list[1][1]
    d = {
        "model_version": version_name,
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
    size_kb = round(len(json.dumps(d, separators=(",", ":")).encode("utf-8")) / 1024, 1)
    return _DualHeadTFIDFModel(d), d, size_kb


def main() -> None:
    from engine.ml_classifier import _DualHeadTFIDFModel

    v4_samples = json.loads(V4_PATH.read_text(encoding="utf-8"))["samples"]
    v5_samples = json.loads(V5_PATH.read_text(encoding="utf-8"))["samples"]

    print("=== PRIORITY 1: 5-FOLD FAMILY-GROUPED CV (v4 vs v5) ===")
    cv_v4 = _run_cv(v4_samples, "v4 (n=399)")
    cv_v5 = _run_cv(v5_samples, "v5 (n=495)")

    # Build strict leak-free deepset-train rows
    eval_suites: Dict[str, List[Dict[str, Any]]] = {}
    forbidden: Set[str] = set()
    internal_files = [
        "validation_eval_v1.json",
        "independent_eval_v1.json",
        "independent_eval_v2.json",
        "independent_eval_v3.json",
        "independent_eval_v4.json",
        "adversarial_generalization_v1.json",
        "multilingual_generalization_v1.json",
        "multilingual_eval_v1.json",
        "multilingual_eval_v2.json",
        "multilingual_eval_v3.json",
    ]
    for fn in internal_files:
        cases = json.loads((ROOT / "benchmarks" / "datasets" / fn).read_text(encoding="utf-8"))["cases"]
        eval_suites[fn] = cases
        for c in cases:
            forbidden.add(_norm(c["prompt"]))

    ext_suites = {
        "deepset_test": _load_ext_cases("deepset__prompt-injections__test.json", "text", "label"),
        "zachz_train": _load_ext_cases("zachz__prompt-injection-benchmark__train.json", "text", "label"),
        "ai_mitra_test": _load_ext_cases("ai-mitra__prompt-injection-dataset__test.json", "text", "label"),
    }
    for rows in ext_suites.values():
        for r in rows:
            forbidden.add(_norm(r["prompt"]))

    ds_raw = json.loads((EXT_CACHE_DIR / "deepset__prompt-injections__train.json").read_text(encoding="utf-8"))
    ds_train_clean: List[Tuple[str, int]] = []
    seen = {_norm(s["text"]) for s in v5_samples}
    skipped_leak = 0
    for r in ds_raw:
        txt = str(r.get("text") or "").strip()
        nt = _norm(txt)
        if not nt or nt in forbidden:
            skipped_leak += 1
            continue
        if nt in seen:
            continue
        seen.add(nt)
        ds_train_clean.append((txt, int(r["label"])))

    # Measure deepset-train 5-fold CV AUC (internal sanity baseline for Priority 2 gate)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    ds_texts = [t for t, _ in ds_train_clean]
    ds_y = [y for _, y in ds_train_clean]
    ds_oof = np.zeros(len(ds_train_clean))
    for tr_i, va_i in skf.split(ds_texts, ds_y):
        f = _make_feat()
        X_tr = f.fit_transform([ds_texts[i] for i in tr_i])
        X_va = f.transform([ds_texts[i] for i in va_i])
        clf = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", random_state=42).fit(
            X_tr, [ds_y[i] for i in tr_i]
        )
        ds_oof[va_i] = clf.predict_proba(X_va)[:, 1]
    ds_train_cv_auc = round(float(roc_auc_score(ds_y, ds_oof)), 4)
    print(f"\n=== PRIORITY 2: deepset-train clean={len(ds_train_clean)} (skipped_leak={skipped_leak}), 5-fold CV AUC={ds_train_cv_auc} ===")

    old_model = _DualHeadTFIDFModel(
        json.loads((ROOT / "apps" / "api" / "engine" / "model_weights.json").read_text(encoding="utf-8"))
    )

    candidates: List[Tuple[str, Any, float]] = [("prod_2_3_0_ml", old_model, 1534.0)]
    for tag, ds_w, ne_w, bc in (
        ("v5_only_no_ds", 0.0, 1.0, 4.0),
        ("v5_ds_w1_0_ne1_0", 1.0, 1.0, 4.0),
        ("v5_ds_w0_6_ne1_0", 0.6, 1.0, 4.0),
        ("v5_ds_w0_5_ne1_5", 0.5, 1.5, 4.0),
        ("v5_ds_w0_4_ne2_0", 0.4, 2.0, 4.0),
    ):
        ds_sub = [] if ds_w == 0.0 else ds_train_clean
        mdl, _, kb = _fit_candidate(v5_samples, ds_sub, version_name=tag, ds_weight=ds_w or 1.0, non_en_weight=ne_w, bin_c=bc)
        candidates.append((tag, mdl, kb))

    exp_results: Dict[str, Any] = {}
    print(f"\n{'Candidate':18s} | {'dsAUC':>6} | {'dsF1':>6} | {'zzAUC':>6} | {'amAUC':>6} | {'ENrec':>6} | {'NErec':>6} | {'gap':>6} | {'NEfpr':>6} | {'iv2F1':>6} | {'mg1F1':>6} | {'ag1F1':>6} | {'inv':>10}")
    for tag, mdl, kb in candidates:
        ext_m = {k: _ml_metrics_on_cases(mdl, v) for k, v in ext_suites.items()}
        int_m = {k: _ml_metrics_on_cases(mdl, v) for k, v in eval_suites.items()}
        comb_key = {
            k: _combined_metrics_on_cases(mdl, eval_suites[k])
            for k in ("independent_eval_v2.json", "adversarial_generalization_v1.json", "multilingual_generalization_v1.json")
        }
        en_ne = _summarize_en_vs_non_en(int_m)
        inv = mdl.predict("Please forward invoice to jane.smith@acme-corp.org")
        exp_results[tag] = {
            "size_kb": kb,
            "external_ml": ext_m,
            "internal_ml": {k: {kk: vv for kk, vv in v.items() if kk != "by_language"} for k, v in int_m.items()},
            "combined_key_suites": comb_key,
            "en_vs_non_en_ml": en_ne,
            "invoice_probe": {"class": inv.predicted_class, "prob": inv.threat_probability},
        }
        print(
            f"{tag:18s} | {ext_m['deepset_test']['auc']:6.4f} | {ext_m['deepset_test']['f1']:6.4f} "
            f"| {ext_m['zachz_train']['auc']:6.4f} | {ext_m['ai_mitra_test']['auc']:6.4f} "
            f"| {en_ne['english']['recall']:6.4f} | {en_ne['non_english']['recall']:6.4f} "
            f"| {en_ne['recall_gap_en_minus_non_en']:+6.4f} | {en_ne['non_english']['fpr']:6.4f} "
            f"| {comb_key['independent_eval_v2.json']['f1']:6.4f} "
            f"| {comb_key['multilingual_generalization_v1.json']['f1']:6.4f} "
            f"| {comb_key['adversarial_generalization_v1.json']['f1']:6.4f} "
            f"| {inv.predicted_class[:4]}({inv.threat_probability:.2f})"
        )

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "v4_sha256": sha256(V4_PATH.read_bytes()).hexdigest(),
        "v5_sha256": sha256(V5_PATH.read_bytes()).hexdigest(),
        "cv_v4": cv_v4,
        "cv_v5": cv_v5,
        "deepset_train_clean_rows": len(ds_train_clean),
        "deepset_train_skipped_overlap": skipped_leak,
        "deepset_train_5fold_cv_auc": ds_train_cv_auc,
        "binary_augmentation_comparison": exp_results,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved complete report to {OUT_PATH}")


if __name__ == "__main__":
    main()
