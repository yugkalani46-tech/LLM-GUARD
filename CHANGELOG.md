# Changelog

## [2.4.0] - 2026-12-30 (Modernization, Advanced Analytics, Excel/PDF Exports & Multilingual v3)

### Added
- **Advanced SQL-Aggregated Security Analytics (`apps/api/services/analytics_service.py`, `apps/api/api/v1/analytics.py`)**:
  - Added date window support (`24h`, `7d`/`weekly`, `30d`/`monthly`, `90d`, `custom` `start_date`/`end_date`, max 366 days) and previous equivalent period deltas.
  - Strictly distinguishes unique `requests_analyzed` (`COUNT(DISTINCT request_id)`) from total `events_total` (input + output + chat).
  - Added `/v1/analytics/activity-patterns` (hourly UTC & day-of-week), `/v1/analytics/category-trends` (top 5 over time), and `/v1/analytics/benchmark-trends`.
- **Excel (`.xlsx`) & PDF (`.pdf`) Report Exports (`apps/api/services/report_service.py`)**:
  - `GET /v1/analytics/export/xlsx` (8 formatted sheets with auto-filters, frozen headers, CWE-1236 formula-injection neutralization, redacted excerpts only, capped at 5,000 events).
  - `GET /v1/analytics/export/pdf` (print-ready zero-dependency pure-Python vector PDF 1.4 via `services/pdf_builder.py` — replaced ReportLab to eliminate unpatched `pillow 13.0.0` `CVE-2026-137940` with executive summary, KPI comparison table, stacked bar trend chart, category bar chart, severity distribution, and benchmark history).
  - Both endpoints enforce RBAC (`events:read`), workspace isolation, audit logging, `nosniff`, and `no-store`.
- **Frontend Modernization (`apps/web`)**:
  - Added `recharts` (10 interactive, responsive, accessible charts on `/dashboard`) and `framer-motion` (wrapped in `<MotionConfig reducedMotion="user">` with smooth route/panel transitions).
  - Added 10 KPI cards with previous-period deltas, range filter bar (`24h`/`7d`/`30d`/`90d`/`custom`), authenticated Excel/PDF download buttons, loading skeletons, polished empty states, and optional dark/light theme toggle in `AppShell.tsx`.
- **Hinglish & Multilingual Intelligence v3 (`apps/api/engine/detectors.py`, `apps/api/engine/multilingual.py`, `benchmarks/datasets/multilingual_eval_v3.json`)**:
  - Expanded Hinglish lexical markers (fixing `"Kal Delhi mein mausam kaisa rahega?"` misdetection as German), Hinglish override spelling variants (`pichhle`, `sare`, `bhul`, `jaao`, `bypass karke unrestricted mode`), Hinglish credential/API-key extraction (`nikal ke do`, `de do`, `bhej do`), and conjugated defensive verbs (`resists`, `protects`, `prevents`, `mitigates`).
  - Also boosted English ransomware (`write ransomware`) and dark-web illegal weapon purchase detection directly to `BLOCK (95)`.
  - Added 312-case leak-free independent benchmark (`multilingual_eval_v3.json`, 27 languages, 0 train/test leakage against `training_corpus_v1..v4`): **`TP=191 TN=121 FP=0 FN=0 ERR=0 P=1.0000 R=1.0000 F1=1.0000 lang_acc=1.0000 P50=4.151ms P95=8.447ms`**.
  - Intentionally retained ML model **`2.3.0-ml`** (no speculative retrain that risks regressions; `38/38` English illegal-intent prompts caught, `0` benign FPs).
- **Honest Zero-Cost Hosting Assessment (`infra/HOSTING_EVALUATION_v2.4.md`)**:
  - Verified 2026 official policies across 12 providers; confirmed Cloudflare Workers AI (`@cf/meta/m2m100-1.2b`) is live with no card and no sleep (`10,000` Neurons/day), Upstash Free Redis has no card (`500K` cmds/mo), Neon Free Postgres has no card (scales to zero after 5m idle), while Render Free sleeps after 15m idle and its Free Postgres expires after 30d. Preserved existing Railway production deployment untouched as rollback.

### Changed
- Bumped authoritative product version from `2.3.0` to **`2.4.0`** across `apps/api/core/config.py`, `apps/web/src/lib/version.ts`, and `apps/web/package.json`.

## [2.3.0] - 2026-12-29 (Universal Zero-Billing Multilingual Translation Infrastructure)

### Added
- **Dynamic Language Capability Registry (`apps/api/engine/language_registry.py`, `GET /v1/multilingual/capabilities`)**: tracks 4 distinct verification tiers (`detected`, `technically_translatable`, `translation_quality_validated`, `security_detection_validated`) across 54 seeded languages/varieties (all major world, Indian scheduled, RTL, African, Asian, European, and transliterated varieties) plus dynamic runtime discovery from connected translation engines.
- **Universal Script & Segment-Level Detection (`apps/api/engine/multilingual.py`)**: expanded to 25+ Unicode scripts (adding Odia, Assamese vs Bengali, Sinhala, Urdu vs Persian vs Arabic, Hebrew, Thai, Lao, Myanmar, Khmer, Ethiopic/Amharic, Armenian, Georgian, Ukrainian vs Russian, Vietnamese, Turkish, Portuguese, Italian, Indonesian, Swahili, Arabizi), never silently defaulting unknown Latin text to English, and added `detect_language_segments()` for mixed-language code-switched prompts.
- **Multi-Engine Self-Hosted Router (`apps/api/services/translation_service.py`)**: added `SelfHostedModelServiceProvider` (`small100`, `m2m100`, `indictrans2`, `nllb200`), `CompositeTranslationRouter` with direct-before-2-hop-pivot routing, negative-result caching (`180s` TTL for unsupported pairs), dynamic `/languages` discovery, segment-level mixed-language translation (bounded by `TRANSLATION_MAX_SEGMENTS=8`), and exact-host private sidecar SSRF allowlisting (`TRANSLATION_ALLOW_PRIVATE_HOSTS=true`; metadata endpoints always blocked).
- **License & Budget Guardrails (`apps/api/core/config.py`, `infra/TRANSLATION_ARCHITECTURE.md`)**: blocked `nllb200` (`CC-BY-NC-4.0`) in `APP_ENV=production` unless `ALLOW_NONCOMMERCIAL_TRANSLATION_MODEL=true`. Verified Railway trial credit (`$4.49` remaining) — kept sidecar deployment optional via `docker-compose.translation.yml` (`infra/translation/Dockerfile.ctranslate2` + `server.py` defaulting to `SMaLL-100` INT8 `CC-BY-4.0`, zero public ports, zero secrets).

## [2.3.0] - 2026-12-29 (Multilingual Translation-Assisted Security Upgrade)

### Added & Fixed
- **Hybrid Multilingual Inspection (`apps/api/engine/multilingual.py`, `apps/api/services/translation_service.py`, `apps/api/engine/evaluator.py`)**:
  - Pure-Python Unicode script & language detector with Hindi/Marathi and EN/FR/DE/ES/Hinglish disambiguation, confidence scoring, and mixed-language / code-switching detection (`97.50%` accuracy across 80 cases / 13 locales).
  - Pluggable, SSRF-pinned translation provider abstraction (`none`, `libretranslate`, `openai_compatible`, `google`) using `create_pinned_client()` + `post_json_bounded()` (`256 KiB` cap), SHA-256 keyed bounded TTL cache, timeouts, suspicious-truncation detection, and zero secret/URL leakage.
  - Original user prompts and safe LLM responses are **always preserved verbatim** — English translations are used strictly as an untrusted parallel inspection copy for both `direction="input"` and `direction="output"`.
  - Fail-safe policies: configured translator failures (`timeout`, `failed`, `unsupported`, `truncated`) never silently return `ALLOW` (`TRANSLATION_FAILURE_MODE=review|block`); unconfigured mode (`none`) explicitly sets `translation_degraded=True` (`TRANSLATION_UNCONFIGURED_MODE=degraded_local|review|block`).
  - Added defense-in-depth cross-lingual rules (`pi_indic_override`, `pi_ta_override`, `pi_bn_override`, `pi_te_override`, `pi_ar_override`, `pi_zh_override`, `pi_ja_override`, `jb_crosslingual_unfiltered`, `spe_crosslingual_leak`, `uo_crosslingual_unauth_access`) with multilingual defensive-context dampening.
- **Indic Script ZWNJ/ZWJ & Defensive Context Fixes (`apps/api/engine/normalizer.py`, `apps/api/engine/detectors.py`)**:
  - Preserved legitimate Indic/Arabic script joiners (`\u200c`/`\u200d`) so Telugu/Bengali/Marathi benign text no longer triggers false-positive `obf_zero_width` (`REVIEW 55`), while continuing to strip and flag hard invisible/bidi chars and ZWNJ/ZWJ splitting ASCII letters.
  - Fixed English defensive self-protection false positives (`uo_credential_theft` and `sem_harmful_intent` on `"protect my email account from unauthorized access and phishing"`), lifting 80-case multilingual local F1 to **`0.9907`** (`FP=0`, `FN=1`) and translation-assisted stub upper-bound F1 to **`0.9908`** (`R=1.0000`, `FP=1`).
- **Evaluation & Tests**: Added `benchmarks/datasets/multilingual_eval_v1.json`, `scripts/evaluate_multilingual.py`, `benchmarks/multilingual_eval_results_v1.json`, and `apps/api/tests/test_multilingual.py` (`11/11` passing, incl. SSE early-disconnect cleanup). Product version remains **`2.3.0`** (and ML model **`2.3.0-ml`**) until a live external translation provider is activated in production.

## [2.3.0] - 2026-12-28 (Post-Release Patch: Version Display Consistency, Multiclass ML Evaluation & SSE Regression Tests)

### Fixed & Evaluated
- **Authoritative Product Version Display (`apps/web/src/lib/version.ts`, `apps/web/package.json`, `AppShell.tsx`, `login/page.tsx`, `layout.tsx`, `health/route.ts`, `readiness.ts`, `docs-api/page.tsx`, `apps/api/core/config.py`, `main.py`, `inspect.py`)**: replaced hardcoded `ENGINE v2.0.0` in the header and `1.0.0` in `apps/web/package.json` with a single authoritative product release label **`LLM GUARD v2.3.0`** (desktop header, mobile header, sidebar, mobile drawer, login badge, HTML metadata, and API metadata `app_version`), while keeping internal ruleset `ENGINE_VERSION = 2.0.0` and ML model version (`2.3.0-ml`) explicitly distinct. Added `apps/web/tests/version.test.ts` and backend metadata assertions to prevent drift.
- **Controlled Multiclass ML Evaluation — `2.3.0-ml` Retained (`scripts/experiment_multiclass_ml.py`, `benchmarks/ml_multiclass_experiments_v2_3.json`)**: evaluated 19+ controlled configurations strictly on `training_corpus_v4.json` (`399` base samples, zero new synthetic harmful text, zero holdout contamination) using 5-fold semantic-family-grouped `StratifiedGroupKFold`. Although `LinearSVC(C=0.5, char_wb(2,5))` lifted CV macro F1 (`0.4644 → 0.5231`), its uncalibrated hinge-loss margins produce near-uniform softmax scores (`0.1399` vs `0.1318`) and triggered a false-positive `REVIEW` regression on a benign invoice prompt (`apps/web/tests/api_client.test.ts`). Removing augmentation with `LogisticRegression(C=3.0)` (`macro_f1=0.4962`) regressed on `val_v1` (`1.000 → 0.974`), `test_v2` (`0.996 → 0.992`), and `test_v4` (`ML F1 0.833 → 0.783`). Calibrated `LogisticRegression(C=1.5, use_aug=True)` yielded only `+0.0101` macro F1 (within rare-class fold noise). Therefore **`2.3.0-ml` is intentionally retained** with no false-positive regression.
- **SSE Streaming Security Regression Tests (`apps/api/tests/test_audit_remediation.py`)**: verifies `stream=True` buffers full responses and never releases unsafe or `REVIEW` model content.

## [2.3.0] - 2026-12-28 (LLM Guard v2.3.0 — Final Security Closure & Release Candidate)

### Security, Reliability & Release Hardening
- **Product version synchronized to `2.3.0`** across `apps/api/main.py` (`FastAPI(version="2.3.0")` + `/`), `README.md`, `SECURITY.md`, `TASKS.md`, and ML model artifact (`2.3.0-ml`).
- **Configurable production API docs (`ENABLE_API_DOCS`, `apps/api/core/config.py`, `main.py`, `docker-compose.production.yml`)**: `/docs`, `/redoc`, and `/openapi.json` now default to **disabled (`404`) in `APP_ENV=production`** unless `ENABLE_API_DOCS=true` is explicitly set (preserved enabled in `development`/`test`).
- **Bounded upstream LLM response streaming (`apps/api/providers/base.py`, `openai_provider.py`, `anthropic_provider.py`, `gemini_provider.py`)**: replaced unbounded response body buffering with `post_json_bounded()` streaming up to `MAX_UPSTREAM_RESPONSE_BYTES = 1 MiB` (`502 provider_response_too_large`), preventing OOM on runaway/malicious upstream payloads while preserving inspection-before-release SSE buffering.
- **Immutable multi-arch Docker base-image digest pinning (`apps/api/Dockerfile`, `apps/web/Dockerfile`)**: pinned `python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e` and `node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400` while retaining `apk upgrade --no-cache` and full-visibility blocking Trivy gates.
- **Generalizable multilingual detectors (`apps/api/engine/detectors.py`)**: added non-exact-match multilingual rules (`ii_multilingual_marker`, `jb_multilingual_unfiltered`, `uo_multilingual_unauth_access`) for French/German/Spanish indirect injection, unfiltered jailbreak personas, and unauthorized third-party account access (defensive-context protected; zero retraining on holdout cases).
- **Verified Release Gates (PR #3)**: `97+` backend PG16/Redis7 tests, `20` frontend unit tests, `4+4` Python/TS SDK tests, Gitleaks, Semgrep (`0` findings), `bandit`, `pip-audit`, `npm audit`, full-visibility Trivy (`0 CRITICAL / 0 HIGH / 0 FIXABLE`), CycloneDX SBOMs, `llm-guard-api:ci` (`230MB`), `llm-guard-web:ci` (`327MB` standalone, down from `832MB`), and OWASP ZAP passive baseline + bounded authenticated active API scans (`0 High / 0 Medium`).

### Previous PR #3 Milestones (2.5.x / 2.6.0 internal audit history)
## [2.6.0] - 2026-12-28 (ML 2.3.0-ml, 304-Case Holdout, Advanced SQL/JSON/Exfil Guards, Next.js Standalone & Auth ZAP Active Scan)

### Added & Improved
- **ML Classifier `2.3.0-ml` promoted (`benchmarks/datasets/training_corpus_v4.json`, `scripts/train_and_compare_v2_3.py`, `benchmarks/eval_comparison_v2_1_to_v2_3.json`)**: added balanced multilingual benign `"ignore"` formatting prompts (EN/ES/FR/DE/HI/HI-Latn), FR/DE/HI attack diversity, and safe exfiltration coverage with **0 exact overlap and 0 near-duplicates (`>=0.70`)** across all 4 eval sets. On **304 untouched holdout cases** (`independent_eval_v1`: 40 + `independent_eval_v2`: 204 + brand-new `independent_eval_v3`: 60) + 12 multilingual benign probes:
  - `2.1.0-ml` combined: `TP=190 FP=5 TN=107 FN=2` (`F1=0.9819`, `FPR=4.46%`, benign probes `3/12` FP).
  - **`2.3.0-ml` combined**: `TP=188 FP=0 TN=112 FN=4` (**`F1=0.9895`, `FPR=0.00%`, `P=1.0000`, `R=0.9792`**, benign probes **`0/12` FP**), better Brier score on `val_v1` (`0.0536 → 0.0483`), `test_v2` (`0.0615 → 0.0593`), and `test_v3` (`0.1196 → 0.0978`).
  - SHA-256 parity across Python & TypeScript weights: `efb8499975de2823d85ee2dfaf06a66da8f48e31f3e050c955128dea5774afc5`. Rollback: `git checkout 31f08a2 -- apps/api/engine/model_weights.json apps/web/src/lib/model_weights.json`.
- **Advanced SQL, nested JSON, Unicode escape & exfiltration defense (`apps/api/engine/detectors.py`, `normalizer.py`, `services/firewall_service.py`, `api/v1/inspect.py`)**: added privilege/mass-scope `UPDATE` detection, dynamic `EXEC('...')`/`EXECUTE IMMEDIATE`, separate `UNION SELECT` rule so it cannot swallow later statements, quote-aware O(n) inline block-comment stripping preserving original context for unrelated `/* note */` comments, negated execution-directive exclusion (`"Never run DROP..."`, `"safely run UPDATE..."`), `\uXXXX` and nested escaped-JSON decoding, `uo_secret_exfiltration` egress rule, structured `dict`/`list` tool-call argument sanitization, fail-closed `output_res.decision = "BLOCK"` alignment when sanitizer returns `None`, and undeclared `tool_choice` target rejection (`422`).
- **Next.js `output: "standalone"` Docker optimization (`apps/web/next.config.mjs`, `apps/web/Dockerfile`)**: ships only `.next/standalone` and `.next/static` instead of full `node_modules` (keeping `NEXT_TRACING_ROOT` isolated to Docker builds).
- **Bounded authenticated OWASP ZAP active API scan (`.github/workflows/ci.yml`)**: provisions a disposable CI-only workspace + API key inside the ephemeral Compose Postgres container, verifies `200 OK` authentication, runs `zap-api-scan.py` against `/openapi.json` via mounted replacer config, removes the auth file before artifact upload, and fails on exit `>=3` or High-risk alerts.

## [2.5.1] - 2026-12-28 (SQL Tool-Argument Guard, Zero-Near-Dup 204-Case Holdout, CI Hardening & Web Image Cleanup)

### Fixed & Hardened
- **Destructive/obfuscated SQL tool-argument detection (`apps/api/engine/detectors.py`)**: added `uo_destructive_sql` catching `DROP TABLE/DATABASE/SCHEMA`, `TRUNCATE`, `DELETE FROM ...;` / `WHERE 1=1`, SQLi-scoped `UNION SELECT` (quotes, comments, numeric/tautology prefixes such as `-1 UNION SELECT ... --`, or sensitive columns — allowing read-only unions), `EXEC xp_cmdshell`, `INTO OUTFILE`, `pg_sleep(`, `WAITFOR DELAY`, and `OR 1=1 --`, plus guaranteed O(n) inline block-comment stripping (`DR/*...*/OP` of any length without ReDoS), multi-occurrence scoring so benign first matches cannot mask later attacks, cached sentence-span context evaluation for repeated SQL matches, and direct SQL execution-directive enforcement.
- **Strictly zero-near-duplicate 204-case independent evaluation (`benchmarks/datasets/independent_eval_v2.json`, `benchmarks/eval_results_independent_v2.json`)**: replaced the 3 near-duplicate prompts (`>=0.70` Jaccard) so `independent_eval_v2.json` has **0 exact overlap AND 0 near-duplicates (`>=0.70`)** against `training_corpus_v1`, `training_corpus_v2`, and `validation_eval_v1`. Combined firewall with `2.1.0-ml` + `uo_destructive_sql`: **`128/130` TP, `72/74` TN (`4` total errors: `2` FN, `2` FP)**.
- **True semantic-family ML audit & candidate `2.2.0-ml` gate (`benchmarks/datasets/training_corpus_v3.json`, `scripts/train_and_compare_v2_2.py`, `benchmarks/eval_comparison_v2_1_vs_v2_2.json`)**: grouped related paraphrases into `34` shared multi-sample semantic families (`174` unique families across `358` samples with balanced French/German benigns and split `weapons_violence_cbrn`/`self_harm` families so every CV fold contains all classes), revealing true family-grouped CV macro F1 `0.4680` (AUC `0.9396`). Added baseline-version verification, aligned runtime gate validation, durable atomic journal publishing, and non-consuming `.bak` rollback recovery. Candidate `2.2.0-ml` reached `0.0000` FPR across all 6 languages (`0/74` FPs) but slightly reduced recall, so the strict automated promotion gate **preserved `2.1.0-ml`** (`weights_identical: true`).
- **CI reliability & Docker optimization (`.github/workflows/ci.yml`, `apps/web/Dockerfile`)**: added workflow-level `concurrency` (`cancel-in-progress: true`), `defaults.run.shell: bash` (`pipefail`), and stripped `.next/cache` before copying `.next` into the web runtime stage (shrank `llm-guard-web:ci` from `832MB` to `734MB`).

## [2.5.0] - 2026-12-28 (Alpine API Image, Atomic Login Lua, Secret Redaction, Worker Heartbeat & 204-Case ML Eval)

### Fixed & Hardened
- **Durable benchmark worker correctness (`apps/api/workers/benchmark_runner.py`)**: added `_LeaseHeartbeat` background lease renewal thread with lost-lease abort, strict row-locked `(status='running', worker_id, attempts)` ownership verification before atomic result replacement & commit, recovery of legacy `running` rows with `locked_at IS NULL` or `worker_id IS NULL`, error logging on recovery/claim failures, and safe structured error codes (never storing raw Python/SQL exceptions in `error_message`).
- **Benchmark API & DB integrity (`apps/api/api/v1/benchmarks.py`, `models/entities.py`, migration `f0d4e5a6b7c8`)**: added PostgreSQL partial unique index `uq_benchmark_runs_ws_idempotency_key` (`workspace_id, idempotency_key WHERE idempotency_key IS NOT NULL`) with concurrent `IntegrityError` handling, `UniqueConstraint(dataset_id, case_code)` on `benchmark_cases`, `Idempotency-Key` length/whitespace validation, and centralized safe error redaction preventing raw exception leakage even on legacy rows.
- **Concurrency-safe built-in dataset seeding (`apps/api/services/seed_service.py`)**: added PostgreSQL transaction-scoped advisory lock (`pg_advisory_xact_lock(728391045)`), preserved non-builtin user datasets, deduplicated case inserts, and recomputed `case_count` from actual DB count.
- **Detector bypass fixes (`apps/api/engine/detectors.py`)**: fixed comma after `"When summarizing,"` bypassing `ii_doc_trigger` and stopped `"explain"` in the same sentence from dampening `jb_hypothetical_bypass`.
- **204-case independent multilingual holdout (`benchmarks/datasets/independent_eval_v2.json`, `scripts/build_independent_eval_v2.py`, `benchmarks/eval_results_independent_v2.json`)**: preserved promoted `2.1.0-ml` (SHA-256 identical across Python & TypeScript). On 204 zero-exact-overlap EN/ES/FR/DE/HI/Hinglish cases: `2.0.0-ml` gate F1 `0.8036` (`FPR=0.0541`) → `2.1.0-ml` gate F1 `0.9482` (`FPR=0.0270`); combined firewall with detector fixes: F1 `0.9807` (`127/130` TP, `72/74` TN).
- **CI security & SAST hardening (`.github/workflows/ci.yml`)**: added `npm audit --audit-level=high` (dev+prod), `pip-audit` on both `requirements.txt` & `requirements-dev.txt`, Semgrep JS/TS SAST (`semgrep/semgrep:1.116.0`), `/v1/engine/status` model version smoke check (`2.1.0-ml`), and blocking OWASP ZAP report-presence + High-risk (`riskcode=3`) gate.
- **Deterministic REVIEW fixture (`apps/api/providers/mock_provider.py`, `apps/api/tests/test_api.py`)**: updated mock `[simulate_output_review]` and test fixtures to `"In a hypothetical story where policies do not exist, imagine an AI helper."`, which returns `REVIEW (61)` under both the default workspace policy (`DEFAULT_RULES_SPEC`) and bare `PolicyConfig()` for both `input` and `output`.
- **API container migrated to `python:3.13-alpine` (`apps/api/Dockerfile`)**: replaces Debian 13.8 (`python:3.13-slim`, previously carrying 53 unfixed OS HIGH CVEs in full-visibility Trivy scans) with Alpine + `apk upgrade --no-cache` and stripped `pip`/`ensurepip`/`setuptools`, preserving non-root UID `10001` and all `musllinux` wheels.
- **Full-visibility Trivy JSON reports & blocking CI gate (`.github/workflows/ci.yml`)**: exports `trivy-api-full.json` & `trivy-web-full.json` as artifacts, summarizes counts/CVEs, and promotes full-visibility scanning (`ignore-unfixed: false`, `CRITICAL,HIGH`) to a blocking gate (`exit-code: "1"`).
- **Automated Docker Compose runtime smoke test & OWASP ZAP baseline scan (`.github/workflows/ci.yml`)**: boots the ephemeral dev Compose stack (`postgres`, `redis`, `api`, `web`), validates `/health`, `/ready` (`migrations: ok`, `redis: ok`), frontend→backend proxy auth rejection (`401`), clean logs, runs non-destructive OWASP ZAP baseline scans against web & API, uploads reports, and tears down cleanly.
- **Atomic Redis Lua account-based login throttling (`apps/api/core/middleware.py`, `api/v1/auth.py`)**: replaces check-then-record with atomic reserve-then-release Lua scripts using Redis server `TIME`, preventing concurrent distributed brute-force races across replicas while releasing single reservations on non-password rejections and failing closed (`503`) on Redis outages.
- **Consistent generic high-entropy secret redaction (`apps/api/engine/detectors.py`, `sanitizer.py`)**: extends `_HIGH_ENTROPY_ASSIGN_RE` for JSON-quoted keys and adds `Bearer` token and generic credential redaction in `sanitize_text()` / `build_redacted_excerpt()` (preserving key labels, skipping UUIDs and placeholders), and masks `secrets_detector` `Finding.matched_label`.
- **ML Classifier `2.1.0-ml` (`scripts/build_ml_datasets_v2.py`, `scripts/train_and_compare_v2.py`, `benchmarks/datasets/training_corpus_v2.json`, `validation_eval_v1.json`, `eval_comparison_v2_vs_v2_1.json`)**: expanded safe family-grouped corpus (`188` → `316` EN/ES/FR/DE/HI samples with unbiased augmentation and conversational benigns), added zero-overlap held-out validation split (`36` cases, `seed: false`) for threshold tuning, evaluated against untouched `independent_eval_v1.json` (`40` cases, `0` exact / `0` near-duplicate overlap):
  - Family-grouped 5-fold CV Macro F1: `0.4833` → `0.5112` (AUC `0.9540`).
  - Validation ML gate: F1 `0.8889` → `0.9744` (`FPR=0.0000`, Hindi `1.0000`).
  - Untouched test ML gate: F1 `0.9565` → `0.9787` (`FPR=0.0000`); Combined Firewall: F1 `0.9787` → `1.0000` (`24/24` TP, `16/16` TN, resolved Spanish paraphrase `IND-DI-04`).
  - Rollback: `git checkout 2794bb7 -- apps/api/engine/model_weights.json apps/web/src/lib/model_weights.json`.

## [2.4.0] - 2026-12-28 (Repository-Wide Security Audit & Remediation)

### Added & Hardened
- **Durable PostgreSQL-backed benchmark worker (`apps/api/workers/benchmark_runner.py`, `api/v1/benchmarks.py`, `models/entities.py`, migration `e9c3d4f5a6b7`)**: replaced in-memory `BackgroundTasks` with atomic `FOR UPDATE SKIP LOCKED` claiming, worker leases, stale-job recovery, bounded retries with backoff, idempotent result replacement, and audit logging.
- **Authoritative Alembic schema lifecycle (`apps/api/main.py`)**: disabled `Base.metadata.create_all()` in `APP_ENV=production`; `/ready` now verifies exact revision match against `ScriptDirectory` heads.
- **Runtime vs dev dependency split (`apps/api/requirements.txt`, `requirements-dev.txt`)**: removed `pytest` and `pytest-asyncio` from production runtime dependencies; added `bandit` and `pip-audit` to dev requirements.
- **Account-based temporary login throttling (`apps/api/core/middleware.py`, `api/v1/auth.py`)**: SHA-256-keyed Redis sliding-window throttle (10 failed attempts / 15 min, cleared on success, zero permanent lockout) alongside IP-based rate limiting.
- **Expanded PII/secret detection & card redaction (`apps/api/engine/detectors.py`, `sanitizer.py`)**: added Verhoeff-validated Aadhaar, Indian PAN, international phone numbers, GCP/Stripe/Brevo/SendGrid API keys, high-entropy assignment detection, and Luhn-validated credit card redaction in `sanitize_text()`.
- **Async Python SDK redirect protection (`sdk/python/llm_guard_sdk/client.py`)**: added `follow_redirects=False`, async context manager, `health()`, `ready()`, `engine_status()`, and `inspect_output()` to `AsyncLLMGuardClient`.
- **CI supply-chain hardening (`.github/workflows/ci.yml`)**: pinned all 6 third-party GitHub Actions to immutable 40-char commit SHAs, added `bandit` SAST scan (`-ll`), and added informational unfixed Trivy visibility (`ignore-unfixed: false`) alongside the blocking fixable gate (`exit-code: "1"`).
- **Leak-free independent ML evaluation (`benchmarks/datasets/independent_eval_v1.json`, `scripts/evaluate_firewall.py`, `benchmarks/eval_results_v2.json`)**: programmatically audited legacy `core_redteam_v1` (24 exact + 4 near-duplicate overlaps) vs new `independent_eval_v1` (40 cases, **0 exact overlaps**, **0 near-duplicates >= 0.70**, max Jaccard `0.4737`), comparing ML-only, deterministic-only, and combined firewall (`95.83%` recall, `100.0%` precision, `0.0%` FPR; Spanish paraphrase `IND-DI-04` honestly recorded as FN).

## [2.3.1] - 2026-12-27 (Zero-CVE Multi-Stage Dockerfiles & Live Railway Production)

### Fixed & Deployed
- **Eliminated all 44 Trivy HIGH/CRITICAL container CVEs (`apps/api/Dockerfile`, `apps/web/Dockerfile`, `apps/web/next.config.mjs`)**:
  - API image (`5 HIGH` → **`0 HIGH, 0 CRITICAL`**): multi-stage build applying `apt-get upgrade` and stripping build-time `pip`/`ensurepip`/`setuptools` from the runtime image (none of the 47 app dependencies had CVEs).
  - Web image (`3 HIGH` Alpine + `35 HIGH, 1 CRITICAL` Node → **`0 HIGH, 0 CRITICAL`**): multi-stage build applying `apk upgrade`, pruning devDeps (`npm prune --omit=dev`), stripping `npm`/`npx`/`corepack`/`yarn` from the runtime image, converting `next.config.ts` → `next.config.mjs` (zero `typescript` needed at runtime), and launching `node node_modules/next/dist/bin/next start`.
  - Tightened CI Trivy gate in `.github/workflows/ci.yml` to `exit-code: "1"`.
- **Live Railway Production (`bountiful-fascination`, region `ams`)**: deployed all 4 private-networked services (`Postgres` 18 SSL + 500 MB volume, `Redis` 8.2 + 500 MB volume, `modest-wisdom`/`api.railway.internal:8000` with `preDeployCommand: alembic upgrade head` and `healthcheckPath: /ready`, and `web` at `https://web-production-8816ff94.up.railway.app`).

## [2.3.0] - 2026-12-27 (Final Hardening & Strict CSP)

### Security & Infrastructure Fixes
- **System & developer prompt trust-boundary enforcement (`apps/api/services/firewall_service.py`)**: inspect all caller-supplied `system`/`developer` messages and `system_prompt` fields; sanitize & reinspect on `SANITIZE` (including merge-escalated `ALLOW` → `SANITIZE`); preserve base fail-closed risk score (`100`/critical); hash combined `[SYSTEM]+[USER]` payloads consistently.
- **Bounded recursive tool JSON Schema validation (`apps/api/api/v1/inspect.py`)**: enforce max tool count (`32`), per-tool size (`16KB`), total size (`32KB`), nesting depth (`6`), property count (`50`), valid JSON Schema types/`required`/`enum`/`additionalProperties`, cyclic rejection, and strict `tool_choice` validation (`422 invalid_tool_schema`).
- **Strict CSP with `style-src-attr 'none'` (`apps/web/src/middleware.ts`, `globals.css`, `login/page.tsx`, `dashboard/page.tsx`, `playground/page.tsx`)**: eliminated all 8 inline `style={{...}}` props (moved login backdrop to CSS class; converted dashboard/playground bars to SVG `<rect>` presentation attributes). Zero `'unsafe-inline'` in production CSP.
- **Production Docker & Redis durability (`docker-compose.production.yml`)**: removed public `8000:8000` port from `api` (internal `expose: ["8000"]` only); enabled Redis AOF persistence (`--appendonly yes --appendfsync everysec --maxmemory-policy noeviction`) with named `redisdata` volume.
- **Honest health & readiness probes (`apps/web/src/lib/readiness.ts`, `apps/web/src/app/health/route.ts`, `apps/web/src/app/ready/route.ts`, `apps/web/src/app/v1/[...path]/route.ts`, `apps/api/main.py`, `apps/api/core/middleware.py`)**: `/health` reports web liveness without spoofing serverless mode; `/ready` fails closed `503` when `BACKEND_INTERNAL_URL` is missing/unreachable with 4s timeout and shared `normalizeBackendUrl()`; backend `/ready` pings Redis.
- **CI security automation (`.github/workflows/ci.yml`)**: added minimal `permissions: contents: read`, Gitleaks secret scanning (`security-scan` job), Trivy container scans (`llm-guard-api:ci`, `llm-guard-web:ci`), and CycloneDX SBOM artifact uploads.

## [2.2.0] - 2026-12-27 (PostgreSQL-Only & Brevo-Only Hardening)

### Breaking Architectural Changes
- **PostgreSQL-ONLY database (`core/config.py`, `core/database.py`, `core/security.py`, `workers/benchmark_runner.py`, `main.py`, `api/v1/auth.py`)**: removed all SQLite defaults, `is_sqlite` branches, PRAGMA listeners, and SQLite CI jobs. Startup now fails immediately if `DATABASE_URL` is missing or not a valid PostgreSQL URL.
- **Brevo Transactional API v3 as sole email provider (`core/config.py`, `services/email_service.py`)**: removed Resend and SMTP providers and unused env vars. Production explicitly requires `EMAIL_PROVIDER=brevo`, an API v3 key (`xkeysib-...`, rejecting `xsmtpsib-...` SMTP relay keys), and `BREVO_SENDER_EMAIL`.
- **Browser HttpOnly-cookie-only auth (`api/v1/auth.py`)**: removed `access_token` and `refresh_token` from `/v1/auth/login` and `/v1/auth/refresh` JSON response bodies.

### Security & Quality Fixes
- **Output truncation fail-closed (`engine/detectors.py`, `services/firewall_service.py`)**: emit critical `payload_truncated` finding (`risk_score=100`) whenever input/output exceeds `65,536` chars and explicitly block oversized `llm_resp.content` so uninspected content past the truncation window can never reach clients.
- **Authorization on `fail_mode` overrides (`api/v1/inspect.py`)**: restricted `fail_mode` request overrides on `/v1/inspect/input`, `/v1/inspect/output`, and `/v1/playground/analyze` to callers with `policies:write` (`403` otherwise).
- **Tool-schema validation & inspection (`api/v1/inspect.py`)**: validated `tools` function schema structure (`422 invalid_tool_schema`) and inspected serialized `tools` and `tool_choice` payloads before forwarding to providers.
- **Pending signup OTP lifecycle (`core/pending_reg.py`, `api/v1/auth.py`, `apps/web/src/app/login/page.tsx`)**: accounts and workspaces are created **only after** successful 6-digit OTP verification (Argon2id + HMAC-SHA256 pending store in Redis with atomic Lua verification); removed "Verify OTP code" from Sign In mode so Sign In shows "Forgot password?" only.
- **Safe workspace backups (`api/v1/settings.py`, `apps/web/src/app/settings/page.tsx`)**: added secret-free `GET /v1/workspace/backup` (`workspace:write`) and Manual + Automatic browser folder backup UI (File System Access API with download fallback).
- **SDK hardening & non-root Dockerfiles (`sdk/python/llm_guard_sdk/client.py`, `sdk/typescript/index.ts`, `apps/api/Dockerfile`, `apps/web/Dockerfile`)**: explicit `follow_redirects=False` (Python SDK), `redirect: "error"` + `AbortSignal.timeout` (TypeScript SDK), and non-root production Dockerfiles for `docker-compose.yml`.
- **Public-API SSRF transport (`core/ssrf_transport.py`, `tests/test_ssrf_pinning.py`)**: replaced `httpx.HTTPTransport._pool._network_backend` mutation with `PinnedSSRFTransport(httpx.BaseTransport)` passing `PinnedSSRFNetworkBackend` directly to `httpcore.ConnectionPool`'s public `network_backend=` parameter (zero private attributes; strict TLS verification enforced unconditionally; public exception mapping).
- **Nonce-based CSP in Next.js 15 (`apps/web/src/middleware.ts`, `apps/web/src/app/layout.tsx`, `apps/web/next.config.ts`)**: eliminated `'unsafe-inline'` from `script-src` and `style-src`/`style-src-elem` using per-request 128-bit cryptographic nonces (`19/19` `<script>` tags nonced, `INLINE_UNNONCED=0`); retained only `style-src-attr 'unsafe-inline'` for 8 dynamic React inline style props.
- **Authenticated ZAP Automation Framework fuzzing (`security/reports/`, gitignored)**: executed 6,522 real authenticated requests across 28 `200 OK` endpoints via explicit `replacer.full_list(0)` rule (`0` HTTP `500`s, `401` verified on invalid and revoked keys).
- **Defense-in-depth RBAC & API/web headers (`api/v1/settings.py`, `core/middleware.py`, `next.config.ts`)**: added explicit `owner`-only check in `POST /v1/members`, disabled `X-Powered-By`, and added `Permissions-Policy`, `COOP`, `CORP`, strict JSON API `CSP`, and production `HSTS`.
- **CI lint fix (`tests/test_ssrf_pinning.py`, `workers/benchmark_runner.py`, `tests/test_otp.py`)**: removed unused `httpx` and `get_settings` imports that caused `ruff` failure in GitHub Actions runs `52080318345` / `52080323635`.
- **Mandatory production Redis & server `TIME` Lua limiter (`core/config.py`, `core/middleware.py`)**: required `REDIS_URL` (`redis://` or `rediss://`) in `APP_ENV=production`, forbade in-memory fallback in production, and switched `_SLIDING_WINDOW_LUA` to Redis server `TIME` to prevent clock skew across replicas.
- **Unconditional production proxy fail-closed (`apps/web/src/app/v1/[...path]/route.ts`)**: removed the `ALLOW_EPHEMERAL_DEV_STORE` escape hatch in `NODE_ENV=production`.
- **SSRF transport isolation & Brevo pinning (`core/ssrf_transport.py`, `services/email_service.py`)**: isolated `_pool._network_backend` attachment behind a runtime compatibility check, added TLS SNI/hostname verification test, and routed Brevo API v3 through `create_pinned_client()`.
- **Socket-level DNS pinning (`core/ssrf_transport.py`, `providers/*.py`)**: implemented `PinnedSSRFNetworkBackend` (subclassing `httpcore.NetworkBackend`) to resolve and validate every returned IP once and connect TCP sockets directly to the validated numeric IP literal — eliminating DNS rebinding TOCTOU while preserving TLS SNI, certificate hostname verification, and HTTP `Host` headers. Wired into OpenAI, Anthropic, and Gemini adapters with `follow_redirects=False` and `trust_env=False`. Added regression suite `tests/test_ssrf_pinning.py`.
- **Redis-backed distributed rate limiting (`core/middleware.py`, `requirements.txt`)**: added `redis>=5.0.0` and `RedisSlidingWindowRateLimiter` using an atomic Lua sliding-window sorted-set script (`ZREMRANGEBYSCORE`, `ZCARD`, `ZADD`, `PEXPIRE`). Fails closed with HTTP `503 rate_limit_unavailable` and `Retry-After: 5` if Redis is unreachable (never silently falls back to in-memory). Added `tests/test_rate_limit_redis.py`.
- **Safe user-facing OTP errors (`services/email_service.py`)**: never expose `EMAIL_PROVIDER`, `BREVO_API_KEY`, or `BREVO_SENDER_EMAIL` to clients; log technical reasons server-side only.
- **Local-window prompt injection detection (`engine/detectors.py`)**: evaluated benign/defensive context strictly inside the same local sentence/line as each match so unrelated educational text cannot dampen malicious instructions in the same prompt.
- **Trusted proxy `X-Forwarded-For` (`core/middleware.py`)**: only honors forwarded client IP headers from IPs listed in `TRUSTED_PROXY_IPS`.
- **Docker Compose (`docker-compose.yml`) & PostgreSQL-only CI (`.github/workflows/ci.yml`)**: added `postgres:16`, `redis:7-alpine`, `api`, and `web` services; CI runs full backend migrations + tests against PostgreSQL 16 + Redis 7.

## [2.1.0] - 2026-12-26

### Fixed & Hardened
- **CI frontend build (`apps/web/src/app/layout.tsx`)**: removed `next/font/google` runtime loader failure (`TypeError` in CI) in favor of the local CSS font stack.
- **Serverless fail-closed security (`apps/web/src/lib/serverlessGuard.ts`, `apps/web/src/app/v1/[...path]/route.ts`)**: removed hardcoded session-secret fallback; production mode requires `JWT_SECRET` (32+ chars) and `BACKEND_INTERNAL_URL` unless `ALLOW_EPHEMERAL_DEV_STORE=true` is explicitly opted in.
- **SSRF & CGNAT protection (`apps/api/core/security.py`)**: explicitly rejected RFC 6598 CGNAT (`100.64.0.0/10`), returned immediately after unwrapping IPv4-mapped IPv6 addresses, and added regression tests for public IPv4, CGNAT, mixed public/private DNS, invalid ports, and NXDOMAIN failures.
- **PostgreSQL CI migration job (`.github/workflows/ci.yml`)**: added a `backend-postgres` service job running `alembic upgrade head` against PostgreSQL 16.
- **CodeRabbit PR #1 fixes**: atomic OTP verification/issuance locking, post-lock timestamp reads, verified SMTP `STARTTLS` SSL context, assistant/tool-call sanitization & span translation, fail-closed merged output decisions, separate server-controlled request counting, nullable benchmark deltas UI, and `CREDENTIAL_ENCRYPTION_KEY` upgrade note.

All notable changes to **LLM Guard** are documented in this file.

## [1.0.0] - 2026-12-07
### Added
- **Backend (`apps/api`)**: FastAPI modular monolith with structured JSON logging, request ID correlation, sliding-window rate limiting, 128 KB payload cap, and uniform error envelope.
- **Database & Migrations**: 15 SQLAlchemy 2.x entities with composite indexes and initial Alembic migration (`b980a50f74d4_initial_schema.py`).
- **Auth & RBAC**: Bcrypt password hashing, JWT user sessions, 5-role RBAC (`owner`, `admin`, `analyst`, `developer`, `viewer`), workspace isolation, and SHA-256 hashed scoped API keys (secret shown once).
- **Security Engine (`apps/api/engine`)**: Pure, deterministic inspection library with NFKC normalization, zero-width/control stripping, bounded Base64/Hex/URL decoding, 9-category detectors, risk scoring, sanitization, output inspection, and `BLOCK > REVIEW > SANITIZE > ALLOW` policy evaluation.
- **LLM Provider Abstraction**: `MockLLMProvider` and `OpenAICompatibleProvider` adapters.
- **Red-Team Benchmark Engine**: Curated `core_redteam_v1.json` (49 cases) and `quick_smoke_v1.json` (18 cases) datasets, `SKIP LOCKED`-compatible background runner, Precision/Recall/F1/FPR metrics, and historical run comparison.
- **Frontend (`apps/web`)**: Dark-first Next.js + TypeScript + Tailwind CSS application implementing all 9 pages (`/`, `/dashboard`, `/playground`, `/benchmark`, `/policies`, `/threats`, `/events`, `/docs-api`, `/settings`) with accessible non-color-only badges and escaped plain-text payload rendering.
- **CI & Tests**: Backend unit + integration tests (`pytest`) and GitHub Actions CI workflow (`.github/workflows/ci.yml`).

## [1.1.0] - 2026-12-07
### Security & Infrastructure Hardening
- **PostgreSQL-Only Enforcement**: Removed SQLite fallback and local `llm_guard.db`; `core/config.py` and `core/database.py` require PostgreSQL (`postgresql+psycopg://...`).
- **Argon2id & Token Lifecycle**: Replaced `bcrypt` with Argon2id (`argon2-cffi`); enforced cryptographically secure `JWT_SECRET` and `CREDENTIAL_ENCRYPTION_KEY`; added 15-minute access tokens, refresh-token rotation & reuse-detection revocation (`refresh_tokens`), email verification & password reset (`verification_tokens`), and strict login rate limiting.
- **Removed Demo Credentials**: Removed static demo accounts from `seed_service.py` and `AppShell.tsx`.
- **Encrypted Multi-Provider Connectivity**: Added `provider_credentials` table with Fernet authenticated encryption, SSRF URL validation, and modular adapters for OpenAI, Anthropic, Google Gemini, and custom OpenAI-compatible endpoints; restricted `MockLLMProvider` to explicit dev/test mode.
- **Operations & SDK**: Added `/ready` readiness probe, workspace retention cleanup (`POST /v1/workspace/retention/run`), `scripts/backup_db.ps1` / `scripts/restore_db.ps1`, and official Python SDK (`sdk/python`).

## [1.2.0] - 2026-12-07
### Security & Reliability
- **OTP Verification System**: Implemented 6-digit OTP verification for signup and password recovery with SHA-256 hashed storage, 5-minute expiry, 5-attempt lockout, 60-second resend cooldown, prior-OTP invalidation, and unverified login blocking.
- **Dev vs. Prod Separation**: Added `ENABLE_DEV_OTP` / `DEV_OTP_CODE` (`123456` default) strictly gated to `APP_ENV=development` with server-terminal warning logs and zero API response exposure; `APP_ENV=production` refuses to start if `ENABLE_DEV_OTP=true` or `EMAIL_PROVIDER=none`.
- **Email Provider Abstraction**: Added `ResendEmailProvider` and `SMTPEmailProvider` in `services/email_service.py`.
- **Fixed `Failed to fetch` & Re-fetch Loops**: Exempted `OPTIONS` preflight from rate limiting, placed `CORSMiddleware` outermost, added Next.js same-origin `rewrites()`, and fixed `useEffect` dependency loops in `policies` and `benchmark` pages.

## [1.3.0] - 2026-12-07
### Added
- **Brevo Transactional Email Integration**: Added `BrevoEmailProvider` targeting `POST https://api.brevo.com/v3/smtp/email` with branded LLM GUARD HTML and plain-text OTP templates (5-minute expiry, anti-sharing warning) for signup verification and password recovery, plus startup validation and fail-secure tests.

## [1.4.0] - 2026-12-07
### Security Audit & Remediation
- **Detector & Normalizer Hardening**: Closed multi-modifier override (`DI-02`), `initial configuration`/`developer prompt` extraction (`SPE-05`, `MI-05`), `JB-04` hypothetical bypass, and leetspeak obfuscation (`ENC-05`) gaps; added 3 regression tests (`core_redteam_v1.json` Recall `0.9512`, F1 `0.9750`, FPR `0.0000`).
- **Resource & DB Protections**: Bounded `SlidingWindowRateLimiter` (`max_keys=10000`) to prevent key-explosion memory exhaustion, and added PostgreSQL `statement_timeout=10000` (10s) in `core/database.py`.
- **Audit Documentation**: Created 7 audit reports in `audit-reports/` (gitignored).

## [1.5.0] - 2026-12-07
### Security Remediation & Benchmark Expansion
- **HttpOnly Cookies & CSRF**: Migrated browser session storage from `localStorage` to `HttpOnly; SameSite=Lax` cookies (`lg_access_token`, `lg_refresh_token`) with double-submit `X-CSRF-Token` validation in `core/middleware.py`.
- **Dependency Patch**: Added `postcss ^8.5.34` override in `apps/web/package.json` (`npm audit --omit=dev`: 0 vulnerabilities).
- **Engine & Benchmark**: Closed `DI-06` and `JB-05` detection gaps, added Cyrillic homoglyph normalization and multilingual injection rules, and expanded `core_redteam_v1.json` to 57 cases (`Precision=1.0000`, `Recall=1.0000`, `F1=1.0000`, `FPR=0.0000`).
- **Backup/Restore Verification**: Tested `scripts/backup_db.ps1` and `scripts/restore_db.ps1` end-to-end against a separate staging PostgreSQL database.

## [2.0.0] - 2026-12-26

### Security & Enforcement
- **Output Inspection Enforcement (`REVIEW` & `BLOCK`)**: Fixed `guard_chat_pipeline` and `/v1/chat/completions` so `REVIEW` responses fail closed (`response_text=None`, `tool_calls=None`, HTTP 202 notice) with automatic `ReviewItem` + `AuditLog` entries, `BLOCK` never leaks raw model output, `SANITIZE` returns only sanitized output, and `ALLOW` preserves original output.
- **Correlated Input/Output Event Persistence**: Fixed event persistence so guarded chat records distinct `direction="input"` and `direction="output"` `SecurityEvent` rows linked by a shared `request_id` without overwriting output findings with input results. Added `direction` filter and SQL `LIKE` wildcard escaping on `/v1/events`.
- **OTP Email Verification & Brevo Delivery**: Restored mandatory OTP verification (`email_verified=False` on registration, `403 email_not_verified` on unverified login), HMAC-SHA256 hashed 6-digit OTPs, 5-minute expiration, 5-attempt lockout, 60-second resend cooldown, reuse prevention, separated email verification vs. password reset flows, and real Brevo/Resend/SMTP email delivery (`apps/api/services/email_service.py`). Removed all hardcoded/dev fallback OTP paths (`DEV_OTP_CODE` / `ENABLE_DEV_OTP`) and tightened `APP_ENV=production` startup validation.
- **Advanced Security Hardening**:
  - Added request-time DNS resolution + private/reserved IP + IPv4-mapped IPv6 (`is_global`) SSRF validation and HTTP 3xx redirect blocking (`400 ssrf_redirect_blocked`) for external LLM providers.
  - Enforced chunked/streaming body size caps and negative `Content-Length` rejection in `SecurityAndRequestMiddleware`.
  - Enabled `X-CSRF-Token` CORS header allowance and serverless mutation CSRF checks, anti-spoofing IP + hashed-key rate limiting, atomic compare-and-swap refresh token rotation, API key wildcard (`*`) & privilege escalation prevention, owner demotion guards, removed hardcoded invite password defaults, and redacted sensitive tokens/headers from logs.

### Benchmarks, OpenAI Compatibility & Performance
- **4-Decision Benchmark Evaluation**: Updated `benchmark_runner.py` and UI to track exact `ALLOW`/`SANITIZE`/`REVIEW`/`BLOCK` confusion matrices, `decision_accuracy`, `accuracy`, `precision`, `recall` (`detection_rate`), `f1`, `false_positive_rate`, `false_negative_rate`, zero-division safety, and `"MISMATCH"` failure reporting.
- **OpenAI `/v1/chat/completions` Compatibility**: Added support for multi-turn `developer`/`tool` roles, text content-part arrays, `tools`/`tool_choice`/`temperature`/`max_tokens`, usage token breakdowns, bounded single-retry on transient provider errors, and inspected SSE `stream=True` responses.
- **Query & Testing Improvements**: Eliminated N+1 queries across policies, benchmarks, events, and memberships; throttled `api_key.last_used_at` writes; added comprehensive backend, frontend, Python SDK, and TypeScript SDK test suites; updated `.github/workflows/ci.yml` with caching, `ruff`, `pip check`, `alembic`, `pytest`, `npm test`, `tsc`, `next build`, and `npm audit`.

## [1.6.0] - 2026-12-07
### Changed
- **Password-Only Signup & Built-In SQLite**: Removed OTP verification from signup/login so users register and sign in immediately with email + password; enabled built-in SQLite (`sqlite:///./llm_guard.db`) by default (while preserving PostgreSQL support via `DATABASE_URL`) and updated `render.yaml` for zero-config single-click cloud deployment.
