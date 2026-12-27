# LLM Guard — Web Console (`apps/web`)

Next.js 15 (App Router) + TypeScript + Tailwind CSS v4 frontend and same-origin API proxy (`/v1/[...path]`).

## Features
- Per-request cryptographic nonce **Content-Security-Policy** (`src/middleware.ts`) — zero `'unsafe-inline'` in `script-src` and `style-src-elem`
- HttpOnly cookie authentication + double-submit `X-CSRF-Token`
- Pending signup OTP verification (accounts created only after successful 6-digit OTP verification)
- Production `/v1/[...path]` proxy unconditionally fails closed (`503 backend_not_configured`) when `BACKEND_INTERNAL_URL` is unset
- Manual & automatic secret-free workspace backups to a user-selected local folder (File System Access API with download fallback)

## Local Setup
```bash
cd apps/web
npm ci
cp .env.example .env.local
npm run dev
```

## Tests, Typecheck, Audit & Build
```bash
npm test
npm run typecheck
npm audit --omit=dev
npm run build
```

## Environment Variables
See [`.env.example`](./.env.example):
- `BACKEND_INTERNAL_URL` (server-only, required in production): internal FastAPI URL (e.g., `http://api:8000` in Docker Compose or `http://api.railway.internal:8000` on Railway)
- `NEXT_PUBLIC_API_URL` (optional browser override for local dev when bypassing the proxy)
