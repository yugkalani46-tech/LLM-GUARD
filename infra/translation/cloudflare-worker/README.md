# Cloudflare Workers AI Translator (`@cf/meta/m2m100-1.2b`)

Always-on, **$0/month permanently** translation endpoint for LLM Guard (no credit card required, no Railway extra service, no PC needed to stay on).

## Free Tier Limits & Safe Chunking
- **Daily quota:** `10,000` Neurons/day (resets daily at `00:00 UTC`).
- **Billing protection:** On the free plan, quota/capacity errors (`3036`/`3040`/`429`) return HTTP `503 translation_quota_exceeded` (so LLM Guard fails safe to `REVIEW`, never surprise-bills or silently returns `ALLOW`).
- **Anti-truncation protection:** Hosted `@cf/meta/m2m100-1.2b` was empirically measured to silently truncate single inputs around `~740` output chars (dropping a final sentinel injection in a 948-char Hindi prompt). This Worker splits inputs into `<= 320`-char chunks (max `4` chunks = **`1,280` chars**), runs them in parallel under a `6.8s` timeout, rejects empty outputs with `502`, and rejects inputs `> 1,280` chars with `422 text_too_long` so LLM Guard always fails safe instead of missing tail payloads.
- **Strict language allowlist:** Only exact M2M-100 codes and explicit regional aliases are accepted (never blind `split("-")[0]`, preventing `hi-latn`→`hi` or `en-invalid`→`en` bypasses).
- **Privacy:** `@cf/meta/m2m100-1.2b` has **Zero data retention** on Cloudflare Workers AI; this Worker never logs raw user prompts or translated outputs.

## Endpoints (matches `SelfHostedModelServiceProvider`)
- `GET  /health` — liveness (public)
- `GET  /ready` — readiness (minimal `{status:"ready"|"not_ready"}`)
- `GET  /languages` — 100 Meta M2M-100 languages (many-to-many; Bearer / `X-Translation-Token` required)
- `POST /translate` — `{"q":"...","source":"hi","target":"en"}` → `{"translatedText":"...","chunks":N,"finish_reason":"stop"}` (Bearer / `X-Translation-Token` required)

## Secret Management
Set/rotate the shared auth secret via Wrangler (never commit it):
```bash
npx wrangler secret put TRANSLATION_AUTH_TOKEN
```

## Connect Railway LLM Guard API (`modest-wisdom`)
```env
TRANSLATION_PROVIDER=m2m100
TRANSLATION_API_URL=https://llm-guard-translator.yugkalani46-llmguard.workers.dev
TRANSLATION_API_KEY=<exact-TRANSLATION_AUTH_TOKEN>
TRANSLATION_ALLOW_PRIVATE_HOSTS=false
TRANSLATION_FAILURE_MODE=review
TRANSLATION_TIMEOUT_SECONDS=8.0
```
