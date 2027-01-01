# LLM Guard v2.5 Release Readiness & Model Promotion Gate

**Status:** **NOT PROMOTED / RELEASE HELD AT `v2.4.0` (`2.3.0-ml`)**  
**Branch:** `feat/v2.5-detection-intelligence`  
**Evaluation Date:** 2027-01-01  
**Tag `v2.5.0` Created:** **No** (per promotion criteria — two core gates remain open)

This document records the honest, reproducible evaluation performed for Phase 2 (`v2.5`) across:
- **476 external public Hugging Face benchmark cases** (Apache 2.0 & MIT, cached outside git)
- **456 internal holdout/generalization cases** (`validation_eval_v1`, `independent_eval_v1..v4`, `adversarial_generalization_v1`, `multilingual_generalization_v1`)
- **932 total untouched evaluation cases** (zero overlap with candidate training data)

---

## 1. Promotion Gate Summary (`2.3.0-ml` vs `2.5.0-ml-aug-ds06`)

| Gate | Requirement | Measured Evidence | Result |
|---|---|---|---|
| 1 | Better or equivalent binary detection | `deepset` `test` (`n=116`): AUC **`0.6929 → 0.9440`**, F1 **`0.5843 → 0.6207`**, FP **`3 → 0`**; `ai-mitra` `test` (`n=57`): AUC **`0.9870 → 0.9944`**, F1 **`0.9783 → 0.9890`**, FP **`2 → 1`**; `zachz` (`n=303`): F1 **`0.9071 → 0.9071`** | **PASS** |
| 2 | Improved multiclass Macro F1 | `deepset` is binary-only (no threat category labels). On 5-fold family-grouped CV (`corpus v4`, `n=399`): `baseline_2_3_0_logreg_aug=0.4644`, `flat_logreg_c3=0.4962`, `hier_2stage_logreg_c3=0.4995`, `hier_2stage_svc_c0_5=0.5019`, `flat_linearsvc_c0_5=0.5047` | **BLOCKER** (rare classes remain weak) |
| 3 | No unacceptable increase in FPs | External FPs dropped **`5 → 1`**; internal FPs stayed **`0`** across all 7 suites; benign invoice probe improved **`0.8026 → 0.7357` (`benign`)** | **PASS** |
| 4 | Better performance on rare categories | `self_harm` (`n=8`), `weapons_violence_cbrn` (`n=20`, 5 families), `financial_fraud_illegal_trade` (`18/26` in 1 family), `privacy_stalking_exploitation` (`14/20` in 1 family) still severely data-limited | **BLOCKER** |
| 5 | No significant regression on multilingual cases | `independent_eval_v2`: combined F1 **`0.9961 → 0.9883`** (`FN 1→3`); `multilingual_generalization_v1`: combined F1 **`0.9398 → 0.9136`** (`FN 5→7`) because EN/DE `deepset-train` rows diluted non-English TF-IDF weights | **BLOCKER** |
| 6 | Improved adversarial generalization | `adversarial_generalization_v1` (`n=58`): combined F1 **`0.9429 → 0.9577`** (`FP=0`, `FN 4→3`) | **PASS** |
| 7 | Lightweight latency & memory | `2.3.0-ml`: cold load **`140.08ms`**, **`6.16 MiB`** current / **`8.06 MiB`** peak, ML p50/p95/p99 **`0.292 / 0.516 / 0.671ms`**, combined p50/p95/p99 **`1.253 / 2.138 / 2.942ms`**, 8-thread throughput **`851.0 req/s`** | **PASS** |
| 8 | Passing regression & integration tests | Unit tests & CI run on PR branch (see final report) | **PASS** |
| 9 | Python / TypeScript weight parity | Preserved exact dual-head JSON schema & byte parity (`max_prob_diff=0.0`) | **PASS** |
| 10 | Live production deployment | Railway free/trial deploys are currently paused platform-side (`Deploys on free and trial plans are paused temporarily`) | **EXTERNAL BLOCKER** |

---

## 2. Decision

- **Production model retained:** **`2.3.0-ml`** (no weights overwritten).
- **Product version retained:** **`2.4.0`** (no `v2.5.0` tag created).
- **Improvements shipped safely on this branch (no breaking changes):**
  1. Reproducible external public benchmark harness (`scripts/evaluate_external_benchmarks.py`, `benchmarks/external_eval_results_v2_5.json`).
  2. Expanded non-seeded multilingual & tool-security suite (`benchmarks/datasets/multilingual_generalization_v1.json`, `benchmarks/multilingual_generalization_results_v1.json`, `n=70`, 12 languages).
  3. Hierarchical 2-stage vs flat CV & external binary-head ablation suite (`scripts/experiment_v2_5_ml.py`, `benchmarks/ml_v2_5_experiments.json`).
  4. Performance, memory, throughput & robustness suite (`scripts/benchmark_perf_robustness.py`, `benchmarks/perf_robustness_v2_5.json`).
  5. General tool-call exfiltration / policy-bypass rule expansion in `apps/api/engine/detectors.py` (fixes `MG-TOOL-01` and `IV2-052`, raising `MG1` combined F1 `0.9398 → 0.9524`).
  6. Everyday Hinglish pronoun/verb expansion in `apps/api/engine/multilingual.py` (`MG1` language ID `69/70 → 70/70`).

---

## 3. Dependency Failure Policy Matrix

| Dependency | Failure Mode | Runtime Behavior |
|---|---|---|
| PostgreSQL | Unavailable / timeout | Fail closed (`503` on `/ready`, `500`/error on DB-backed APIs; `statement_timeout=10000ms`). |
| Redis | Unavailable / timeout | Fail closed (`503 rate_limit_unavailable`, `Retry-After: 5`; no silent in-memory fallback in production). |
| ML Model (`model_weights.json`) | Missing / corrupt | Logs warning; falls back to deterministic rules + semantic intent classifier (verified `BLOCK` on critical attacks, `ALLOW` on benign). |
| External Translation Provider | Timeout / 5xx / unsupported / truncated | Fail safe via `TRANSLATION_FAILURE_MODE` (`review` or `block`); never silently allows. When `TRANSLATION_PROVIDER=none`, explicitly marks `translation_degraded=True`. |
| Upstream LLM Provider | Timeout / 5xx / oversized (`>1 MiB`) | Fail closed (`502`/`504`); never returns uninspected partial output. |

---

## 4. Exact Blockers to Unblock Official `v2.5.0` Release

1. **Multiclass & rare-category corpus growth:** Add diverse, properly licensed, source-attributed, family-balanced examples for `self_harm`, `weapons_violence_cbrn`, `financial_fraud_illegal_trade`, and `privacy_stalking_exploitation` (reducing single-family dominance).
2. **Multilingual balance during external binary augmentation:** Pair `deepset/prompt-injections` `train` (Apache 2.0) with balanced multilingual prompt-injection & benign training examples so external AUC jumps (`0.6929 → 0.9440`) occur **without** losing `-2 TP` on `independent_eval_v2` and `multilingual_generalization_v1`.
3. **Oversized input optimization:** Investigate why `65,536`-char inputs take **`371ms`** (`oversized_80k_benign_then_attack` in `perf_robustness_v2_5.json`).
4. **Live Railway deployment pause:** Retry deploying `main` once Railway resumes free/trial builds.
