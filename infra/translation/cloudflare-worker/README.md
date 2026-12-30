# Cloudflare Workers AI Translator (`@cf/meta/m2m100-1.2b`)

Always-on, **$0/month permanently** translation endpoint for LLM Guard (no credit card required, no Railway extra service, no PC needed to stay on).

## Free Tier Limits (Cloudflare Workers AI)
- **Daily quota:** `10,000` Neurons/day (resets daily at `00:00 UTC`).
- **Billing protection:** On the free plan, requests stop cleanly with HTTP `503 translation_quota_exceeded` once the daily quota is hit (so LLM Guard fails safe to `REVIEW`, never surprise-bills or silently returns `ALLOW`).
- **Privacy:** `@cf/meta/m2m100-1.2b` has **Zero data retention** on Cloudflare Workers AI; this Worker never logs raw user prompts or translated outputs.

## Endpoints (matches `SelfHostedModelServiceProvider`)
- `GET  /health` — liveness (public)
- `GET  /ready` — readiness (checks `AI` binding + `TRANSLATION_AUTH_TOKEN` >= 16 chars)
- `GET  /languages` — 100 Meta M2M-100 languages (Bearer / `X-Translation-Token` required)
- `POST /translate` — `{"q":"...","source":"hi","target":"en"}` → `{"translatedText":"...","finish_reason":"stop"}` (Bearer / `X-Translation-Token` required)

## Secret Management
Set/rotate the shared auth secret via Wrangler (never commit it):
```bash
npx wrangler secret put TRANSLATION_AUTH_TOKEN
```

## Connect Railway LLM Guard API (`modest-wisdom`)
```env
TRANSLATION_PROVIDER=m2m100
TRANSLATION_API_URL=https://llm-guard-translator.<your-subdomain>.workers.dev
TRANSLATION_API_KEY=<exact-TRANSLATION_AUTH_TOKEN>
TRANSLATION_ALLOW_PRIVATE_HOSTS=false
TRANSLATION_FAILURE_MODE=review
TRANSLATION_TIMEOUT_SECONDS=8.0
```
