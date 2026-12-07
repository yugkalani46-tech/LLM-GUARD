# LLM Guard — Security Firewall for LLM Applications

LLM Guard is a modular-monolith security firewall and red-team benchmarking platform for Large Language Model (LLM) applications. It inspects untrusted user prompts and LLM outputs in real time to detect prompt injection (direct and indirect), jailbreaks, system-prompt extraction, sensitive-data and secret exposure, PII leakage, encoded payloads, and unsafe LLM outputs.

> **Security Note:** No automated firewall guarantees 100% protection against novel prompt injection or adaptive evasion. LLM Guard provides defense-in-depth, deterministic policy enforcement, honest red-team benchmarking (including false positives and false negatives), and full auditability.

## Architecture

- **Modular Monolith** (no microservices):
  - **Frontend (`apps/web`)**: Next.js (App Router) + TypeScript + Tailwind CSS — dark-first cybersecurity SaaS UI across 9 pages.
  - **Backend (`apps/api`)**: Python + FastAPI + Pydantic v2 + SQLAlchemy 2.x + Alembic.
  - **Database**: PostgreSQL (primary, with `SKIP LOCKED` job queue) and SQLite support for zero-config local development and testing.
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
pip install -r requirements.txt
alembic upgrade head
uvicorn main:app --reload --port 8000
```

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

### 1. Local Development Mode (No Email API Key Required)
For local testing before configuring an email provider:
1. Ensure `apps/api/.env` has:
   ```env
   APP_ENV=development
   ENABLE_DEV_OTP=true
   DEV_OTP_CODE=123456
   EMAIL_PROVIDER=none
   ```
2. Start the backend (`uvicorn main:app --host 0.0.0.0 --port 8000`) and frontend (`npm run start`).
3. Click **Sign In → Create workspace account** and submit your name, email, and password.
4. The backend logs a `WARNING` in the server terminal (`DEV OTP MODE ACTIVE...`) and never exposes the OTP in any API response.
5. Enter `123456` on the **Verify Email OTP** screen to activate your account and sign in.

### 2. Switching to Production Mode (Real Email Provider)
1. Choose an email provider (`EMAIL_PROVIDER=brevo`, `resend`, or `smtp`) in `apps/api/.env`:
   - **Brevo (Transactional API v3)**: set `EMAIL_PROVIDER=brevo`, `BREVO_API_KEY=xkeysib-...` (API v3 key, not `xsmtpsib-...` SMTP relay key), `BREVO_SENDER_EMAIL=your_verified_sender@example.com`, `BREVO_SENDER_NAME=LLM GUARD`.
   - **Resend**: set `EMAIL_PROVIDER=resend`, `EMAIL_API_KEY=re_...`, `EMAIL_FROM=noreply@yourdomain.com`.
   - **SMTP**: set `EMAIL_PROVIDER=smtp`, `SMTP_HOST=...`, `SMTP_PORT=587`, `SMTP_USER=...`, `SMTP_PASSWORD=...`, `EMAIL_FROM=noreply@yourdomain.com`.
2. Set `APP_ENV=production` and `ENABLE_DEV_OTP=false` (and `ALLOW_MOCK_PROVIDER=false`).
3. Startup validation **refuses to start** in production if `ENABLE_DEV_OTP=true` or if `EMAIL_PROVIDER=none`.
4. Production OTPs are cryptographically random 6-digit codes, hashed at rest, expire in **5 minutes**, allow max **5 attempts**, and enforce a **60-second** resend cooldown.
