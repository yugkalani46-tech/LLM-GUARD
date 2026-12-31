# LLM Guard — Production Deployment Architecture & Guide

## 1. Hosting Platform Evaluation

LLM Guard requires **4 services**: **Next.js 15 frontend (`apps/web`)**, **FastAPI backend (`apps/api`)**, **PostgreSQL 16+**, and **Redis 7+**, connected over private networking.

| Criterion | **Railway (Recommended)** | Render | Cloudflare (Workers/Pages/D1) |
|---|---|---|---|
| Next.js 15 SSR + middleware | Native Dockerfile | Native Dockerfile / Node | Requires OpenNext adapter |
| FastAPI + Python 3.13 + Argon2/cryptography | Native Dockerfile | Native Dockerfile | **Incompatible** (Workers lack native C extensions / ASGI server) |
| PostgreSQL 16+ | First-class managed template + persistent volume + PgBouncer option | Managed Render Postgres + PITR on paid tiers | **No managed Postgres** (D1 is SQLite — incompatible; Hyperdrive is a pooler only) |
| Redis 7+ | First-class managed template | Render Key Value (Redis-compatible) | External Redis required |
| Private networking | Automatic internal DNS (`api.railway.internal`, `postgres.railway.internal`, `redis.railway.internal`) | Internal hostnames within same region | N/A without external hosting |
| Pricing model | Usage-based (per-second CPU/RAM) | Flat monthly per instance | Usage-based edge |
| Code changes required | **Zero** | **Zero** | Full backend rewrite |

### Selected Architecture: **Railway** (with optional Cloudflare DNS/WAF/CDN edge)
- **Why Railway:** Hosts all 4 services in a single project directly from `apps/api/Dockerfile` and `apps/web/Dockerfile` with automatic private networking, controlled pre-deploy migration commands, zero code rewrites, and easy vertical/horizontal scaling.
- **Alternative:** **Render** works cleanly with zero code changes if fixed flat-rate monthly billing is preferred.
- **Cloudflare role:** Use **only** for DNS, CDN, WAF, and TLS termination in front of Railway/Render if desired. Do **not** use Cloudflare D1 (SQLite).
- **Self-hosted option:** Retained via [`docker-compose.production.yml`](../docker-compose.production.yml).
- **v2.4.0 free/no-card hosting evaluation:** See [`HOSTING_EVALUATION_v2.4.md`](./HOSTING_EVALUATION_v2.4.md) for the verified 12-provider matrix (including Cloudflare Workers AI zero-cost M2M-100 translator details and honest no-sleep caveats).

## 2. Live Railway Project Topology (`bountiful-fascination`, region `ams`)

All 4 services run in the same Railway project (`bountiful-fascination`) and region (`ams`) over private networking:
1. **`Postgres`** — Managed PostgreSQL 18 SSL (`postgres.railway.internal`, persistent 500 MB volume at `/var/lib/postgresql/data`).
2. **`Redis`** — Managed Redis 8.2 (`redis.railway.internal`, persistent 500 MB volume at `/data`, official `--save 60 1` template command preserved for Railway support; self-hosted Compose uses AOF `--appendonly yes --maxmemory-policy noeviction`).
3. **`modest-wisdom` (API)** — Private-only (no public domain), `api.railway.internal:8000`, root directory `apps/api`, `preDeployCommand: alembic upgrade head`, healthcheck `/ready`.
4. **`web` (Frontend)** — Public URL `https://web-production-8816ff94.up.railway.app`, root directory `apps/web`, healthcheck `/health`, `BACKEND_INTERNAL_URL=http://api.railway.internal:8000`.

## 3. Required Production Environment Variables

### `api` Service
| Variable | Notes |
|---|---|
| `APP_ENV` | `production` |
| `DATABASE_URL` | Railway `${{postgres.DATABASE_URL}}` (`postgresql://...`, auto-converted to `postgresql+psycopg://`) |
| `REDIS_URL` | Railway `${{redis.REDIS_URL}}` (mandatory in production) |
| `JWT_SECRET` | Generate with `python -c "import secrets; print(secrets.token_urlsafe(48))"` (32+ chars) |
| `CREDENTIAL_ENCRYPTION_KEY` | Generate with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` (preserve existing key on upgrade!) |
| `EMAIL_PROVIDER` | `brevo` |
| `BREVO_API_KEY` | Transactional API v3 key (`xkeysib-...`, **not** `xsmtpsib-...`) |
| `BREVO_SENDER_EMAIL` | Verified sender email in Brevo |
| `BREVO_SENDER_NAME` | `LLM GUARD` |
| `CORS_ORIGINS` | Exact HTTPS frontend origin (e.g., `https://guard.yourdomain.com`) |
| `TRUSTED_PROXY_IPS` | Reverse proxy IP(s) allowed to supply `X-Forwarded-For` |
| `ALLOW_MOCK_PROVIDER` | `false` |

### `web` Service
| Variable | Notes |
|---|---|
| `NODE_ENV` | `production` |
| `BACKEND_INTERNAL_URL` | `http://api.railway.internal:8000` (server-only, never exposed to browser) |

## 4. Cookies, HTTPS, Backup & Rollback
- **Cookies:** `APP_ENV=production` enforces `HttpOnly`, `Secure`, `SameSite=Lax`, plus double-submit `X-CSRF-Token`. Because `web` proxies `/v1/*` same-origin to `api`, cookies and CSRF work cleanly on a single HTTPS domain.
- **Database Backups:** Enable Railway scheduled PostgreSQL snapshots, or run `pg_dump` / `scripts/backup_db.ps1` and verify restores with `scripts/restore_db.ps1`. Workspace admins can also export secret-free JSON config backups via **Settings → Workspace Backups**.
- **Rollback:** Revert to the previous deployment in Railway dashboard. Keep Alembic migrations backward-compatible where possible.
