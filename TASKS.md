# LLM Guard v2.4.0 — Implementation Audit & Tasks

> **2027-01-01 Update (v2.5 Targeted Detection Gaps & Performance, branch `feat/v2.5-targeted-improvements`):** Optimized 65K latency **`391.87 → 122.94ms`** (`3.19×`; `oversized_80k` **`371.18 → 138.04ms`**; `zw_10k` **`32.27 → 2.81ms`**; `991.9 req/s`), fixed `sql_comment_65k` `ALLOW` bypass & Turkish `İ` casefold guard, strengthened native multilingual detection (`MG1` native `40/44 → 44/44`, `0 FP`, `8/8` unseen controls), built provenance-tracked `training_corpus_v5.json` (`n=495`, `LinearSVC` Rare Macro F1 `0.3799 → 0.5018`), ran multilingual binary-augmentation ablations (`deepset` AUC `0.9435`, `NE` recall `0.4319 → 0.5869`), and **kept `v2.5.0` held (`2.3.0-ml` retained)** due to `NEfpr=0.0606` (script conflation on `ja/ru/ar`) and benign invoice probe shift. See [`docs/V2_5_RELEASE_READINESS.md`](./docs/V2_5_RELEASE_READINESS.md).

> **2027-01-01 Update (Phase 2 — v2.5 Preparation, branch `feat/v2.5-detection-intelligence`):** Benchmarked 476 external public Hugging Face cases (`deepset/prompt-injections` Apache 2.0, `zachz/prompt-injection-benchmark` MIT, `ai-mitra/prompt-injection-dataset` MIT), built 70-case `multilingual_generalization_v1.json`, compared flat vs 2-stage hierarchical CV and Apache 2.0 `deepset-train` binary augmentation (`deepset` AUC `0.6929 → 0.9440`), measured perf/memory/throughput (`851 req/s`, `6.16 MiB`, `p50=1.253ms`), fixed tool-exfiltration (`MG-TOOL-01`/`IV2-052`) and Hinglish markers (`70/70` lang ID), and **intentionally held `v2.5.0` / retained `2.3.0-ml`** per promotion gates documented in [`docs/V2_5_RELEASE_READINESS.md`](./docs/V2_5_RELEASE_READINESS.md).

> **2027-01-01 Update (Quality, Security & Reliability Phase — branch `chore/quality-security-reliability-phase`):** Fixed CI Ruff `E402` imports in `apps/api/core/middleware.py`, switched `POST /v1/events/{event_id}/report` to `require_any_permission(["reviews:resolve", "playground:run"])`, fixed false leetspeak decoding on technical identifiers (`LLM01`, `S3`, `EC2`, `Base64`, `SHA256`), fixed multi-match `local_ctx` caching and `"summarize"` dampening bypass in `detectors.py`, added `ii_html_comment` verb coverage, sanitized `X-Client-Request-ID`, logged corrupt ML weight loads, replaced cURL snippet key literal with `$LLM_GUARD_API_KEY`, verified Python↔TS ML parity (`max_prob_diff=0.0`), ran ML multiclass diagnostics (`benchmarks/ml_diagnostics_v2_4.json`, retained `2.3.0-ml`), evaluated non-seeded `adversarial_generalization_v1.json` (`F1=0.9296` combined / `98.28%` lang ID), and added 10 regression tests in `apps/api/tests/test_quality_security_phase.py`.

> **2026-12-31 Update (Security Remediation, Aegis Graphite UI Redesign & Performance):** Fixed NAT64/transition IPv6 SSRF bypass (`64:ff9b::/96`), moved production `503` guard above `engine/status`, added proxy traversal/header hardening, unconditionally disabled serverless store in production, locked `resolve_review` against concurrent double-resolve (`409`), added single-flight refresh lock in `api.ts`, eliminated policy N+1 and threat-aggregation full-table scans, redesigned all 10 frontend routes under the new **Aegis Graphite** (Dark) + **Porcelain Frost** (Light) Cobalt/Iris/Amber identity with self-hosted `@fontsource-variable/plus-jakarta-sans` and CSP-safe animations (zero emerald branding, zero `style-src-attr 'none'` violations, especially `/events` with debounced search, AbortController, accessible detail drawer, and two-step review confirmation), lazy-loaded Recharts (`271 kB` → `181 kB` `/dashboard`, `143 kB` `/`, `113 kB` `/login`, `8` → `3` initial Dashboard API calls), verified across 13 viewports (`320–1920px`), and resolved all CodeRabbit review rounds.

> **v2.4.0 Update (2026-12-30):** Implemented SQL-aggregated advanced analytics (10 KPIs, period deltas, 10 Recharts charts, date filters), Excel (8-sheet `.xlsx`) & print-ready PDF exports with CWE-1236 neutralization, Framer Motion transitions & dark/light theme toggle, expanded Hinglish & multilingual defense-in-depth (`312`-case leak-free `multilingual_eval_v3.json`), and documented the 2026 no-card hosting evaluation (`infra/HOSTING_EVALUATION_v2.4.md`). Existing Railway production remains live and untouched as rollback.

> **Historical Note:** Sections 1–2 below record the original pre-remediation audit snapshot (including resolved SQLite, Resend, and SMTP items that have since been completely removed). For the current v2.4.0 release posture, see [`README.md`](./README.md), [`SECURITY.md`](./SECURITY.md), and [`CHANGELOG.md`](./CHANGELOG.md).

## 1. Historical Initial Project Audit (Archived Snapshot)

### Completed and Verified
- FastAPI modular monolith structure (`apps/api`: `core`, `api/v1`, `schemas`, `models`, `services`, `engine`, `providers`, `workers`, `migrations`, `tests`).
- Security Engine (`apps/api/engine`): Pure, deterministic, zero-I/O library with NFKC normalization, zero-width/control stripping, bounded Base64/Hex/URL decoding, 9-category detectors, risk scoring, sanitization, output inspection, and `BLOCK > REVIEW > SANITIZE > ALLOW` evaluation.
- 15 SQLAlchemy models (`users`, `workspaces`, `memberships`, `api_keys`, `policies`, `policy_versions`, `policy_rules`, `security_events`, `event_findings`, `review_items`, `benchmark_datasets`, `benchmark_cases`, `benchmark_runs`, `benchmark_results`, `audit_logs`) and initial Alembic migration.
- Curated benchmark datasets (`benchmarks/datasets/core_redteam_v1.json`, `quick_smoke_v1.json`) and benchmark runner (`apps/api/workers/benchmark_runner.py`).
- All 9 Next.js App Router pages (`/`, `/dashboard`, `/playground`, `/benchmark`, `/policies`, `/threats`, `/events`, `/docs-api`, `/settings`) with TypeScript and Tailwind CSS dark-first UI, verified via `tsc --noEmit` and `next build`.
- Scoped API keys hashed with SHA-256 and secret shown once on creation.

### Partially Implemented
- **PostgreSQL Persistence**: Models and Alembic exist, but `core/config.py` and `core/database.py` defaulted to SQLite and allowed a silent SQLite fallback.
- **Health & Readiness**: `/health` and `/status` exist; dedicated `/ready` readiness probe checking DB + migrations + engine is missing.
- **LLM Provider Connectivity**: `OpenAICompatibleProvider` only read a global `.env` key; per-workspace encrypted provider credentials, multi-provider support (OpenAI, Anthropic, Gemini, custom OpenAI-compatible), and SSRF validation are missing.
- **Rate Limiting**: General sliding-window limiter exists, but dedicated strict login/auth rate limiting is missing.

### Not Implemented
- Refresh-token rotation and revocation (short-lived access tokens + hashed refresh tokens in DB).
- Email verification and password reset flows.
- Authenticated encryption (AES-256-GCM / Fernet) for stored LLM provider credentials.
- Database backup & restoration scripts/procedures and configurable data retention/deletion.
- Python SDK (`sdk/python`) for external applications.
- Git repository initialization and connection to `yugkalani46-tech/LLM-GUARD`.

### Insecure or Using Demo Functionality (To Fix)
- `core/security.py` uses `bcrypt` instead of **Argon2id**.
- `core/config.py` has a hardcoded fallback `JWT_SECRET` and 24-hour (`1440` min) access token TTL.
- `services/seed_service.py` seeds 4 demo users with static passwords (`OwnerPass123!`, etc.).
- `apps/web/src/components/AppShell.tsx` exposes hardcoded demo credentials in the Sign In modal.
- `apps/api/llm_guard.db` (local SQLite file) exists on disk.

### Requires External Configuration
- Live PostgreSQL `DATABASE_URL` credentials (PostgreSQL 18 is running on `localhost:5432` and requires user-supplied credentials).
- External LLM provider API keys (OpenAI / Anthropic / Gemini) for live provider calls.
- SMTP credentials if sending real verification/reset emails externally (local/dev token delivery or webhook can be configured).

---

## 2. Hardening & Integration Execution Checklist

- [x] Complete project audit and document findings in `TASKS.md`
- [x] Enforce PostgreSQL-only in `core/database.py` & `core/config.py` (remove SQLite fallback and `llm_guard.db`)
- [x] Switch password hashing to **Argon2id** (`argon2-cffi`)
- [x] Require cryptographically secure `JWT_SECRET` and `CREDENTIAL_ENCRYPTION_KEY` (no hardcoded production defaults)
- [x] Implement short-lived access tokens (15 min) + refresh-token rotation & revocation (`refresh_tokens` table)
- [x] Implement email verification & password reset (`verification_tokens` table + `/v1/auth/*` endpoints)
- [x] Implement strict login/auth rate limiting
- [x] Remove hardcoded demo credentials from `AppShell.tsx` and auto-seeding in `seed_service.py`
- [x] Implement per-workspace encrypted `ProviderCredential` storage (Fernet authenticated encryption) + SSRF URL validation
- [x] Implement modular LLM providers (OpenAI, Anthropic, Gemini, OpenAI-compatible) + restrict `MockLLMProvider` to explicit dev/test mode
- [x] Implement `/health` (liveness) and `/ready` (readiness) endpoints
- [x] Implement data retention & deletion service + workspace endpoint
- [x] Add PostgreSQL backup & restore scripts (`scripts/backup_db.ps1`, `scripts/restore_db.ps1`)
- [x] Build Python SDK (`sdk/python`) with tests & documentation
- [x] Update Frontend (`/settings`, `/docs-api`, `AppShell.tsx`) for provider credentials, token refresh, and password reset/verification
- [ ] Run live PostgreSQL integration tests (awaiting user-supplied `DATABASE_URL` password)
- [ ] Connect and push safely to `https://github.com/yugkalani46-tech/LLM-GUARD`

## OTP Verification & Proxy Stability Upgrade
- [x] Fix `OPTIONS` preflight rate-limiting and `CORSMiddleware` ordering causing `Failed to fetch`
- [x] Add Next.js same-origin `rewrites()` proxy and fix `useEffect` fetch loops in `policies` / `benchmark`
- [x] Add `attempts` & `max_attempts` to `verification_tokens` + Alembic migration `d8b2c3e4f5a6`
- [x] Implement `EmailProvider` abstraction (`ResendEmailProvider`, `SMTPEmailProvider`)
- [x] Implement 6-digit OTP lifecycle (5-min expiry, 5 max attempts, 60s cooldown, prior-OTP invalidation, reuse prevention)
- [x] Enforce startup validation refusing `APP_ENV=production` with `ENABLE_DEV_OTP=true` or `EMAIL_PROVIDER=none`
- [x] Block login for unverified accounts (`403 email_not_verified`) and update frontend OTP signup/recovery UI
- [x] Add automated OTP security tests (`tests/test_otp.py`)

## Brevo Transactional Email Integration
- [x] Add `BrevoEmailProvider` (`POST https://api.brevo.com/v3/smtp/email`) with HTML + plain-text OTP templates
- [x] Add `BREVO_API_KEY`, `BREVO_SENDER_EMAIL`, `BREVO_SENDER_NAME` config & production validation
- [x] Add unit tests verifying fail-secure behavior on missing/unauthorized Brevo credentials
- [x] Live Brevo API authentication & email delivery (verified 200 OK on `/v3/account` and `/v3/smtp/email` with `messageId`)

## Final Hardening & Merge-Ready Validation (Branch: `fix/comprehensive-security-remediation`)
- [x] **Completed and verified**: Removed hardcoded serverless fallback secret (`serverlessGuard.ts`) and added fail-closed `503` when `BACKEND_INTERNAL_URL` is missing in production (`route.ts`)
- [x] **Completed and verified**: Fixed CI `frontend` build crash by replacing `next/font/google` with local system font stack (`layout.tsx`)
- [x] **Completed and verified**: Added explicit RFC 6598 CGNAT (`100.64.0.0/10`) SSRF rejection and regression tests (`security.py`, `test_final_hardening.py`)
- [x] **Completed and verified**: Resolved all CodeRabbit PR #1 security/concurrency/review findings (OTP row locking & post-lock clock reads, SMTP TLS context, assistant/tool-call sanitization & span translation, fail-closed merged output decisions, distinct server-controlled request counting, nullable benchmark deltas)
- [x] **Completed and verified**: Added `backend-postgres` PostgreSQL 16 migration validation job in `.github/workflows/ci.yml`
- [x] **Completed and verified**: Enforced PostgreSQL-ONLY database (`apps/api/core/config.py`, `core/database.py`, removed all SQLite fallbacks/branches) and ran `alembic upgrade head` + full `pytest` suite against local PostgreSQL 18 (`llm_guard_test`)
- [x] **Completed and verified**: Consolidated email delivery on Brevo Transactional API v3 (`xkeysib-...` only), removed Resend/SMTP, and sanitized user-facing OTP errors
- [x] **Completed and verified**: Removed `access_token` / `refresh_token` from `/v1/auth/login` and `/v1/auth/refresh` JSON bodies (HttpOnly cookies only)
- [x] **Completed and verified**: Implemented HTTPX socket-level DNS pinning (`apps/api/core/ssrf_transport.py`) across OpenAI, Anthropic, and Gemini providers with regression tests (`tests/test_ssrf_pinning.py`)
- [x] **Completed and verified**: Implemented Redis Lua-scripted distributed sliding-window rate limiting (`apps/api/core/middleware.py`, `redis>=5.0.0`) with Redis server `TIME`, mandatory `REDIS_URL` in production, forbidden production in-memory fallback, fail-closed HTTP `503`, and unit/concurrency/multi-app tests (`tests/test_rate_limit_redis.py`)
- [x] **Completed and verified**: Fixed `ruff` lint errors (`test_ssrf_pinning.py`, `benchmark_runner.py`), isolated HTTPX `_pool._network_backend` with compatibility guard + TLS SNI verification test, routed Brevo API v3 through `create_pinned_client()`, and removed `ALLOW_EPHEMERAL_DEV_STORE` escape hatch from production serverless route
- [ ] **Implemented, pending CI verification**: Live Redis integration test (`test_live_redis_multi_instance_sharing` skipped locally because `redis-server` is not installed; configured to run in CI `redis:7-alpine`)
- [ ] **Blocked by external configuration**: Live Brevo API v3 check returned HTTP `403` on `GET /v3/account` (verify API key IP allowlist / permissions and rotate any keys pasted in chat); live OpenAI / Anthropic / Gemini end-to-end tests require real provider credentials

## Comprehensive Security Audit & Remediation
- [x] Run static vulnerability scan, `npm audit`, and `pip list --outdated`
- [x] Fix multi-modifier injection, extraction, and leetspeak detector bypasses (`Recall` 0.8293 → 0.9512, `F1` 0.9067 → 0.9750)
- [x] Bound in-memory `SlidingWindowRateLimiter` (`max_keys=10000`) and add PostgreSQL `statement_timeout=10000`
- [x] Run 18/18 backend tests + 2/2 SDK tests + live security probes + concurrency/performance checks
- [x] Generate all 7 audit reports in `audit-reports/` (excluded from Git)
- [ ] Interactive Chrome DevTools browser DOM test (blocked: Chrome remote debugging port not enabled)

## Post-Audit Remediation & Hardening
- [x] Migrate JWT and refresh tokens from `localStorage` to `HttpOnly; SameSite=Lax` cookies with double-submit `X-CSRF-Token` protection
- [x] Resolve `postcss <=8.5.22` advisory via `overrides` (`npm audit --omit=dev`: 0 vulnerabilities)
- [x] Fix `DI-06` and `JB-05` detector gaps and expand `core_redteam_v1.json` to 57 cases (homoglyphs, multilingual, semantic paraphrases; F1 `1.0000`, FPR `0.0000`)
- [x] Verify `scripts/backup_db.ps1` and `scripts/restore_db.ps1` against separate staging PostgreSQL database (`llm_guard_staging_restore`)
- [x] Run full 20-test `pytest` suite + 2-test Python SDK suite + `tsc --noEmit` + `next build`


---

## Comprehensive Security & Engineering Remediation (v2.0.0)

- [x] **Phase 1 — Output Security Enforcement**: Enforce `BLOCK`, fail-closed `REVIEW` (HTTP 202 + `ReviewItem` + `AuditLog`), `SANITIZE`, and `ALLOW` consistently across `guard_chat_pipeline` and `/v1/chat/completions`.
- [x] **Phase 2 — Correlated Security Event Persistence**: Persist distinct `direction="input"` and `direction="output"` `SecurityEvent` rows linked by `request_id` with accurate categories, severity, risk scores, explanations, and `/v1/events?direction=...` filtering.
- [x] **Phase 3 — Email OTP Verification & Auth Lifecycle**: Restore unverified registration (`email_verified=False`), HMAC-hashed 6-digit OTPs, 5-min expiry, 5-attempt lockout, 60s cooldown, single-use enforcement, separated password reset, unverified login blocking, and Brevo/Resend/SMTP delivery (zero hardcoded OTPs or fake fallbacks).
- [x] **Phase 4 — Benchmark Accuracy & 4x4 Confusion Matrix**: Evaluate all 4 decisions (`ALLOW`, `SANITIZE`, `REVIEW`, `BLOCK`), add `decision_accuracy`, `accuracy`, `precision`, `recall` (`detection_rate`), `f1`, `false_positive_rate`, `false_negative_rate`, and zero-division guards.
- [x] **Phase 5 — Automated Testing**: Rewrite `apps/api/tests/test_api.py` and add unit/SDK tests in `test_otp.py`, `test_security_unit.py`, `apps/web/tests/api_client.test.ts`, `sdk/python/tests/test_sdk.py`, and `sdk/typescript/tests/sdk.test.ts`.
- [x] **Phase 6 — CI/CD Hardening**: Update `.github/workflows/ci.yml` with dependency caching, `pip check`, `ruff` lint, `alembic upgrade head`, backend + SDK `pytest`, `npm audit`, frontend `npm test`, `tsc`, `next build`, and TypeScript SDK tests.
- [x] **Phase 7 — OpenAI Compatibility**: Support multi-turn `developer`/`tool` roles, content parts, `tools`/`tool_choice`/`temperature`/`max_tokens`, `usage`, inspected SSE `stream=True`, and proper HTTP 200/202/403/413/422/502/504 semantics.
- [x] **Phase 8 — Advanced Security Hardening**: DNS-rebinding & IPv4-mapped IPv6 SSRF checks, redirect blocking, chunked body size cap, CSRF CORS header + serverless CSRF validation, atomic CAS refresh token rotation, API key scope escalation checks, owner guard, LIKE escaping, and log redaction.
- [x] **Phase 9 — Performance & Reliability**: Eliminate N+1 queries, add column projections in analytics, throttle `api_key.last_used_at` writes, and add provider timeouts + bounded transient retry.
