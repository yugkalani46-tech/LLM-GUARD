# LLM Guard — Backend API (`apps/api`)

FastAPI modular monolith providing input/output prompt-injection inspection, policy enforcement, encrypted provider management, OTP authentication, and red-team benchmarking.

## Stack
- **Python 3.13**, **FastAPI**, **SQLAlchemy 2.x**, **Alembic**
- **PostgreSQL 16+** (only supported database; SQLite is unsupported)
- **Redis 7+** (mandatory in production for atomic Lua sliding-window rate limiting & pending signup OTPs)
- **Brevo Transactional Email API v3** (`xkeysib-...` key only)

## Local Setup
```bash
cd apps/api
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env  # fill in local PostgreSQL, Redis, secrets, and Brevo values
alembic upgrade head
uvicorn main:app --reload --port 8000
```

## Tests & Lint
```bash
export DATABASE_URL=postgresql+psycopg://postgres:<password>@localhost:5432/llm_guard_test
export REDIS_URL=redis://localhost:6379/0
export APP_ENV=test EMAIL_PROVIDER=none ALLOW_MOCK_PROVIDER=true
pytest -v
ruff check --select E4,E7,E9,F .
pip-audit -r requirements.txt
```

## Key Environment Variables
See [`.env.example`](./.env.example). Production (`APP_ENV=production`) refuses to start without:
- `DATABASE_URL` (`postgresql+psycopg://...`)
- `REDIS_URL` (`redis://...` or `rediss://...`)
- `JWT_SECRET` (32+ chars)
- `CREDENTIAL_ENCRYPTION_KEY` (valid Fernet key — preserve existing key on upgrade)
- `EMAIL_PROVIDER=brevo`, `BREVO_API_KEY` (`xkeysib-...`), `BREVO_SENDER_EMAIL`
- `ALLOW_MOCK_PROVIDER=false`

## Health & Readiness
- `GET /health` — liveness probe
- `GET /ready` — checks PostgreSQL, Alembic migration state, and security engine
- `GET /v1/engine/status` — engine version, active layers, and ML model metadata
