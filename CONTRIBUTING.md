# Contributing to LLM Guard

## Local Setup
1. Start PostgreSQL 16+ and Redis 7+ (e.g., `docker compose up -d postgres redis`).
2. Follow [`apps/api/README.md`](./apps/api/README.md) and [`apps/web/README.md`](./apps/web/README.md).
3. Never commit `.env` files, secrets, local backups, or `security/reports/`.

## Required Checks Before Opening a PR
- Backend: `ruff check --select E4,E7,E9,F apps/api sdk/python` and `pytest -v` against PostgreSQL + Redis.
- SDKs: `pytest` in `sdk/python` and `npm test` in `sdk/typescript`.
- Frontend: `npm test`, `npm run typecheck`, `npm audit --omit=dev`, and `npm run build` in `apps/web`.
- Keep changes minimal and preserve PostgreSQL-only and Brevo-only architectural invariants.
