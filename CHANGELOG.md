# Changelog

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

## [1.6.0] - 2026-12-07
### Changed
- **Password-Only Signup & Built-In SQLite**: Removed OTP verification from signup/login so users register and sign in immediately with email + password; enabled built-in SQLite (`sqlite:///./llm_guard.db`) by default (while preserving PostgreSQL support via `DATABASE_URL`) and updated `render.yaml` for zero-config single-click cloud deployment.
