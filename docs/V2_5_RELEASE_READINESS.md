# LLM Guard v2.5 Release Readiness & Model Promotion Gate

**Status:** **NOT READY FOR `v2.5.0` TAG — PRODUCTION RETAINED AT `v2.4.0` (`2.3.0-ml`)**  
**Branch:** `feat/v2.5-targeted-improvements` (builds on `feat/v2.5-detection-intelligence` @ `a65afe7` / `main` @ `1a9a1d5`)  
**Evaluation Date:** 2027-01-01  
**Tag `v2.5.0` Created:** **No** (per honest promotion criteria — remaining ML false-positive & rare-class safety-data gates stay open)

This document records reproducible evidence across all four targeted workstreams:
- **Priority 1:** Multiclass corpus audit & `training_corpus_v5.json` (`n=495`, provenance-tagged, family-refined)
- **Priority 2:** Multilingual balance during Apache 2.0 `deepset-train` binary augmentation
- **Priority 3:** Oversized-input latency profiling & optimization (`1 KB → 65,536 chars`)
- **Priority 4:** Native multilingual detection strengthening & translation-unavailable fail-safe verification

---

## 1. Workstream Results Summary

| Workstream | Target | Before | After | Gate |
|---|---|---|---|---|
| **P1 — Multiclass Dataset Quality** | Fix rare/dominated categories, provenance, leakage-free family CV | `v4` (`n=399`): `fin` top fam **69%**, `priv` top fam **70%**, no provenance; `LinearSVC` Macro F1 **`0.5047`**, Rare Macro **`0.3799`** | `v5` (`n=495`, `+96` safe curated, 0 holdout overlap, 100% provenance/license): `fin` top fam **9%**, `priv` top fam **14%**; `LinearSVC` Macro F1 **`0.5603`**, Rare Macro **`0.5018`** (`+0.1219`!) | **PARTIAL** (`self_harm=8`, `weapons_violence_cbrn=20` intentionally kept verbatim due to safety boundary) |
| **P2 — Multilingual Binary Balance** | Keep `deepset` AUC `>= 0.94` without regressing non-English recall/FPR | `2.3.0-ml`: `deepset` AUC **`0.6929`**, `NE` ML recall **`0.4319`**, `NE` FPR **`0.0000`**, invoice probe `benign (0.80)` | `v5_ds_w1_0_ne1_0`: `deepset` AUC **`0.9435`**, `deepset` F1 **`0.6957`**, `NE` ML recall **`0.5869`** (`+0.1550`), gap **`0.0571 → 0.0395`**, `ag1` combined F1 **`0.9429 → 0.9863`** | **BLOCKER** (`NE` ML FPR rose **`0.0000 → 0.0606`**, driven by `ja=0.67`, `ru=0.33`, `ar=0.17` due to small per-script benign count; invoice probe shifted `benign → financial_fraud_illegal_trade`) |
| **P3 — Oversized Prompt Latency** | Reduce 65,536-char latency without weakening detection/limits | `oversized_80k`: **`371.18ms`**; `prose` 65K: **`391.87ms`**; `zw_10k`: **`32.27ms`**; normal p50: **`1.253ms`**; `851.0 req/s`; **`sql_comment_65k` missed (`ALLOW`)** | `oversized_80k`: **`138.04ms` (`2.69×`)**; `prose` 65K: **`122.94ms` (`3.19×`)**; `zw_10k`: **`2.81ms` (`11.48×`)**; normal p50: **`0.679ms` (`1.85×`)**; **`991.9 req/s`**; **`sql_comment_65k` FIXED (`BLOCK 90`)** | **PASS** |
| **P4 — Translation Dependency** | Native multilingual protection on 4 missed paraphrases without hardcoding | `MG1` native: **`40/44 TP, 0 FP, 4 FN` (`F1=0.9524`)** | `MG1` native: **`44/44 TP, 0 FP, 0 FN` (`F1=1.0000`)**; **8/8** unseen paraphrase & benign checks PASS; **0 FPs** across `multilingual_eval_v1..v3` (`640` cases) and `independent_eval_v1..v4` (`328` cases) | **PASS** (note: `MG1` inspected during diagnosis, so `8` unseen checks + `v1..v3` used for independent verification) |

---

## 2. Production Promotion Decision

- **Production model retained:** **`2.3.0-ml`** (`sha256: efb8499975de2823d85ee2dfaf06a66da8f48e31f3e050c955128dea5774afc5`, byte-identical across Python & Web).
- **Product version retained:** **`2.4.0`** (no `v2.5.0` tag created).
- **Explicit Recommendation:** **`NOT READY` for `v2.5.0` ML-model promotion/tag** until:
  1. Per-script **benign** representation in the ML corpus is scaled to ~50–100+ samples per non-Latin script (`ja`, `ru`, `ar`, `zh`, `ko`, `hi`, `bn`, `ta`, `te`, etc.) so char n-grams stop conflating script identity with maliciousness (`NEfpr` back to `< 1%`).
  2. Benign invoice/payment/email workflows are added to `financial_fraud_illegal_trade` negative controls so the benign invoice probe remains `benign`.
  3. Reviewed, properly licensed external safety corpora are sourced for `self_harm` and `weapons_violence_cbrn` (no synthetic harmful text generation).
  4. Railway resumes free/trial builds for live deployment verification.

All **code-level** performance, security (`sql_comment_65k` bypass fix, Turkish `İ` CI guard fix), and native multilingual improvements ship safely on this branch with zero regressions and zero breaking changes.
