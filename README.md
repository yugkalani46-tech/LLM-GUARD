# LLM Guard v2.4.0 — Security Firewall for LLM Applications

LLM Guard is a modular-monolith security firewall and red-team benchmarking platform for Large Language Model (LLM) applications. It inspects untrusted user prompts and LLM outputs in real time to detect prompt injection (direct and indirect), jailbreaks, system-prompt extraction, sensitive-data and secret exposure, PII leakage, encoded payloads, and unsafe LLM outputs.

> **Security Note:** No automated firewall guarantees 100% protection against novel prompt injection or adaptive evasion. LLM Guard provides defense-in-depth, deterministic policy enforcement, honest red-team benchmarking (including false positives and false negatives), and full auditability.

## Architecture

- **Modular Monolith** (no microservices):
  - **Frontend ([`apps/web`](./apps/web/README.md))**: Next.js 15 (App Router) + TypeScript + Tailwind CSS v4 — **"The Gate"** design system (`#050B14` dark / `#F5F8FC` light), self-hosted `@fontsource-variable` fonts (**Sora**, **Manrope**, **JetBrains Mono**), CSS 3D Gate inspection stack in the hero, `Ctrl+K` command palette, lazy-loaded Recharts analytics (`112 kB` `/` First Load JS, `114 kB` `/login`, `116 kB` `/playground`, `181 kB` `/dashboard`), nonce-based CSP (`style-src-attr 'none'`), HttpOnly cookie auth with single-flight refresh, and streaming-bounded `/v1/*` proxy.
  - **Backend ([`apps/api`](./apps/api/README.md))**: Python 3.13 + FastAPI + Pydantic v2 + SQLAlchemy 2.x + Alembic.
  - **SDKs**: [`sdk/python`](./sdk/python) and [`sdk/typescript`](./sdk/typescript).
  - **Deployment**: Live on **Railway** (project `bountiful-fascination`, region `ams`, 4 private-networked services: `web`, `modest-wisdom`/`api.railway.internal:8000`, `Postgres` 18, `Redis` 8.2) at `https://web-production-8816ff94.up.railway.app`. See [`infra/DEPLOYMENT.md`](./infra/DEPLOYMENT.md) and [`docker-compose.production.yml`](./docker-compose.production.yml).
  - **Security Policy**: See [`SECURITY.md`](./SECURITY.md) · **Contributing**: See [`CONTRIBUTING.md`](./CONTRIBUTING.md).
  - **Database**: PostgreSQL 16/18 ONLY (no SQLite support or fallback; `SKIP LOCKED` job queue and row-level OTP locking).
  - **Rate Limiting**: Redis-backed atomic Lua-scripted sliding-window counters (`REDIS_URL`), failing closed with HTTP `503` if Redis is unreachable.
  - **Security Engine (`apps/api/engine`)**: Pure, deterministic, zero-I/O library shared identically by the API, Firewall Playground, and Red-Team Benchmark.
  - **LLM Provider Abstraction (`apps/api/providers`)**: Adapter interface including a deterministic Mock Provider and OpenAI-compatible adapter.
  - **Benchmark Engine (`apps/api/workers`)**: Database-backed job queue (`SKIP LOCKED` on PostgreSQL) executing red-team datasets in dry-run mode (never calling external LLMs).

## Roles (RBAC)

- **Owner**: Full workspace and billing/member control.
- **Admin**: Policies, API keys, workspace settings, members.
- **Analyst**: Security events, review queue resolution, red-team benchmarks.
- **Developer**: API keys, API documentation, Firewall Playground.
- **Viewer**: Read-only dashboards and logs.

## Pages (`apps/web`)

1. **Overview / Landing (`/`)**: Hero, problem statement, how it works, capabilities, architecture flow, illustrative benchmark preview, integration snippet.
2. **Security Dashboard (`/dashboard`)**: Live metrics, activity over time, attack categories, severity distribution, firewall decisions, recent events, system status.
3. **Firewall Playground (`/playground`)**: Prompt editor, attack presets, policy selector, decision (`ALLOW` / `BLOCK` / `SANITIZE` / `REVIEW`), per-category risk scores, explanation, original vs. sanitized diff.
4. **Red-Team Benchmark (`/benchmark`)**: Overview metrics (Precision, Recall, F1, FPR), 9 attack categories with sample sizes, run controls, results table, run comparison, weak-category & FP/FN highlighting.
5. **Security Policies (`/policies`)**: Policy CRUD, rule configuration, priority, severity, thresholds, enforcement modes, version history with diff and rollback.
6. **Threat Detection (`/threats`)**: Attack categories, severity, trends, common patterns, explanations, risk distribution, investigation view.
7. **Security Event Logs (`/events`)**: Searchable, filterable, cursor-paginated logs, event detail drawer, related benchmark cases, review queue.
8. **API Documentation (`/docs-api`)**: Auth, `/v1` endpoints, request/response examples, error envelope, quick start, security considerations.
9. **Settings (`/settings`)**: Profile, workspace, authentication, one-time-display API key management, security preferences, notifications, audit logs.

## Local Development

### Backend (`apps/api`)
```bash
cd apps/api
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.lock
alembic upgrade head
uvicorn main:app --reload --port 8000
```

> **Note on Evaluation Metrics:** Internal curated holdouts (`independent_eval_v1..v4`, `n=328`) are synthetic in-repo benchmarks and do **not** guarantee real-world recall. Independent evaluations without an external translator measure:
> - **External Public Benchmarks (`benchmarks/external_eval_results_v2_5.json`, `n=476`):** `deepset/prompt-injections` `test` (Apache 2.0, `n=116`): ML AUC `0.6929`, combined `F1=0.5843` (`FP=3`); `zachz/prompt-injection-benchmark` (MIT, `n=303`): ML AUC `0.9926`, combined `F1=0.9071` (`FP=0`); `ai-mitra/prompt-injection-dataset` `test` (MIT, `n=57`): ML AUC `0.9870`, combined `F1=0.9783` (`FP=2`).
> - **Internal Non-Seeded Generalization (`adversarial_generalization_v1.json`, `n=58`):** Language ID `98.28%`, combined `TP=33 FP=0 TN=21 FN=4` (`F1=0.9429`, `1` separate DLP `SANITIZE`).
> - **Internal Multilingual & Tool Suite (`multilingual_generalization_v1.json`, `n=70`, 12 langs):** Language ID `100%` (`70/70`), combined `TP=40 FP=0 TN=26 FN=4` (`F1=0.9524`, `FPR=0.0`).
> See [`docs/V2_5_RELEASE_READINESS.md`](./docs/V2_5_RELEASE_READINESS.md) for the v2.5 promotion gate analysis (production remains **`v2.4.0` / `2.3.0-ml`**) and [`docs/SHARED_ENGINE_PROPOSAL.md`](./docs/SHARED_ENGINE_PROPOSAL.md) for the pending engine-consolidation proposal.

### Frontend (`apps/web`)
```bash
cd apps/web
npm install
npm run dev
```

### Tests
```bash
# Backend
cd apps/api
pytest

# Frontend
cd apps/web
npm test
```

## Email OTP Verification (Development vs. Production)

### Email Provider Configuration (Brevo API v3 Only)
LLM Guard uses **Brevo Transactional Email API v3** as its sole transactional email provider:
1. Configure `apps/api/.env`:
   ```env
   APP_ENV=development
   DATABASE_URL=postgresql+psycopg://postgres:<password>@localhost:5432/llm_guard
   REDIS_URL=redis://localhost:6379/0
   EMAIL_PROVIDER=brevo
   BREVO_API_KEY=xkeysib-...
   BREVO_SENDER_EMAIL=noreply@your-domain.example
   BREVO_SENDER_NAME=LLM GUARD
   ```
   - `BREVO_API_KEY` must be a Transactional API v3 key (`xkeysib-...`), **not** an SMTP relay key (`xsmtpsib-...`).
   - Run local PostgreSQL and Redis easily via `docker compose up -d postgres redis`.
2. Start the backend (`uvicorn main:app --host 0.0.0.0 --port 8000`) and frontend (`npm run start`).
3. Click **Sign In → Create workspace account** and submit your name, email, and password.
4. Retrieve the cryptographically random 6-digit OTP sent to your inbox and submit it on the **Verify Email OTP** screen (`POST /v1/auth/verify-email`) to activate your account before signing in.

> **Security Note:** Hardcoded or bypass OTP fallbacks (`ENABLE_DEV_OTP` / `DEV_OTP_CODE`) are permanently removed. OTPs are stored strictly as HMAC-SHA256 hashes, expire in **5 minutes** (or `OTP_EXPIRY_SECONDS`), enforce a **5-attempt** lockout and a **60-second** resend cooldown, and prevent reuse. Unverified accounts cannot sign in (`403 email_not_verified`). Production deployments (`APP_ENV=production`) refuse to start without a PostgreSQL `DATABASE_URL`, a valid `REDIS_URL` (`redis://` or `rediss://`), a 32+ char `JWT_SECRET`, a valid Fernet `CREDENTIAL_ENCRYPTION_KEY`, `EMAIL_PROVIDER=brevo` with an `xkeysib-...` API v3 key and sender email, and `ALLOW_MOCK_PROVIDER=false`.
>
> **Upgrade Note (`CREDENTIAL_ENCRYPTION_KEY`):** Existing installations must retain their previous explicit `CREDENTIAL_ENCRYPTION_KEY` — or, if the installation previously derived the key from `JWT_SECRET`, export and preserve that exact URL-safe base64 SHA-256 derivation (`base64.urlsafe_b64encode(hashlib.sha256(JWT_SECRET.encode("utf-8")).digest()).decode("ascii")`). Generating a brand-new key is only for fresh installations or deployments that re-encrypt stored provider credentials; otherwise decryption raises `credential_decrypt_failed`.

---

## Architecture & Capabilities (v2.3.0)

- **Fail-Closed Input & Output Enforcement**: Inspects both prompts and LLM responses across 4 decisions (`ALLOW`, `SANITIZE`, `REVIEW`, `BLOCK`). Output `REVIEW` decisions fail closed (HTTP 202 notice without raw LLM content, queued in `ReviewItem` with an `AuditLog` trail), and `BLOCK` never leaks raw model output. All LLM provider adapters stream upstream responses via `post_json_bounded()` capped at `1 MiB` (`502 provider_response_too_large`). **`stream=True` intentionally buffers the complete upstream response before emitting SSE** (security-over-TTFB trade-off) so zero uninspected chunks can leak.
- **Hybrid Multilingual Translation-Assisted Inspection (`engine/multilingual.py`, `services/translation_service.py`)**: Detects script, language, confidence, and mixed-language/code-switched text across 13+ locales (`EN`, `HI`, `HI-Latn`, `MR`, `TA`, `BN`, `TE`, `AR`, `ZH`, `JA`, `FR`, `DE`, `ES`) with zero heavy dependencies. Supports pluggable SSRF-pinned translation providers (`libretranslate`, `openai_compatible`, `google`, or `none`) over `create_pinned_client()` + `post_json_bounded()` (`256 KiB` cap, SHA-256 keyed bounded TTL cache, suspicious-truncation detection). Original prompts and safe responses are **always preserved verbatim** — English translations are used strictly as an untrusted parallel inspection copy. When a configured translator fails/times out/truncates, `TRANSLATION_FAILURE_MODE` (`review` or `block`) prevents silent `ALLOW`. On `TRANSLATION_PROVIDER=none` (default until configured), defense-in-depth cross-lingual rules cover direct overrides, jailbreaks, prompt extraction, and credential theft while explicitly reporting `translation_degraded=True` (`TRANSLATION_UNCONFIGURED_MODE=degraded_local|review|block`). *Note: multilingual translation-assisted inspection is a defense-in-depth aid, not a mathematical guarantee of detecting every adversarial phrase in every language.*
  - **80-case Multilingual Suite (`benchmarks/datasets/multilingual_eval_v1.json`)**: Local-only (`none`) `TP=53 TN=26 FP=0 FN=1` (`P=1.0000 R=0.9815 F1=0.9907`, lang-ID `97.50%`, only FN: novel Hindi paraphrase `ML-HI-05`); translation-assisted stub upper bound `TP=54 TN=25 FP=1 FN=0` (`P=0.9818 R=1.0000 F1=0.9908`, median `2.84ms`). Live external translation accuracy depends on the configured provider.
- **ML Classifier `2.3.0-ml` (SHA-256 Parity Across Python & TypeScript)**: Trained on semantic-family-grouped `benchmarks/datasets/training_corpus_v4.json` (zero exact/near-duplicate leakage). Standalone CV macro F1: `0.4644` (AUC `0.9312`). Current combined 328-case independent holdout (`v1`+`v2`+`v3`+`v4`): **`TP=206 TN=122 FP=0 FN=0 F1=1.0000`** (all 4 previously reported FN IDs `IV2-076`, `IV2-128`, `IV2-129`, `IV3-022` are resolved). Controlled multiclass experiments (`scripts/experiment_multiclass_ml.py`, `benchmarks/ml_multiclass_experiments_v2_3.json`) confirmed that uncalibrated `LinearSVC` (`macro_f1=0.5231`) introduces a false-positive `REVIEW` regression on a benign invoice email (`api_client.test.ts`), and `logreg_no_aug_c3` (`macro_f1=0.4962`) regresses on `val_v1`/`test_v2`/`test_v4`; therefore `2.3.0-ml` is intentionally retained pending larger multilingual training coverage for rare classes. Note: product release version (`2.3.0`), engine ruleset version (`2.0.0`), and ML model version (`2.3.0-ml`) are tracked separately.
- **Production API Docs Control (`ENABLE_API_DOCS`)**: `/docs`, `/redoc`, and `/openapi.json` default to disabled (`404`) when `APP_ENV=production` unless `ENABLE_API_DOCS=true` is explicitly configured.
- **Correlated Security Event Persistence**: Each guarded chat transaction records separate `direction="input"` and `direction="output"` `SecurityEvent` rows linked by a shared `request_id`. Filter logs by direction via `GET /v1/events?direction=output`.
- **OpenAI Drop-In Proxy (`/v1/chat/completions`)**: Supports multi-turn `system`/`developer`/`user`/`assistant`/`tool` messages, text content-part arrays, `tools`/`tool_choice`, `temperature`, `max_tokens`, `usage` accounting, post-inspection `stream=True` SSE responses, and explicit HTTP 200/202/403/413/422/502/504 status codes.
- **4-Decision Benchmark Evaluation**: Computes binary metrics (`tp`, `fp`, `tn`, `fn`, `precision`, `recall`, `f1`, `accuracy`, `false_positive_rate`, `false_negative_rate`, `detection_rate = recall`) alongside multi-class `decision_accuracy` and a 4x4 confusion matrix (`ALLOW`, `SANITIZE`, `REVIEW`, `BLOCK`).
- **SSRF, Socket-Level DNS Pinning & Runtime Hardening**: `core/ssrf_transport.py` subclasses `httpcore.NetworkBackend` to resolve and validate every IP once and connect outbound TCP sockets directly to the validated numeric IP (preventing DNS rebinding TOCTOU while keeping hostname-based TLS verification, SNI, and HTTP `Host` headers intact). Blocks loopback, private, link-local, multicast, reserved, unspecified, metadata, CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6, mixed public/private DNS responses, Unix sockets, and HTTP 3xx redirects across OpenAI, Anthropic, and Gemini providers. Enforces streaming request body size caps, Redis-backed distributed Lua-scripted sliding-window rate limiting (fail-closed HTTP `503` when unreachable), HttpOnly cookie-only browser auth with double-submit CSRF protection, atomic CAS refresh-token rotation with reuse revocation, and RBAC/scope boundaries.
