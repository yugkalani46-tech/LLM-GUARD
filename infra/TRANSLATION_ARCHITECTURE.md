# Universal Self-Hosted Multilingual Translation Architecture (Zero Paid API Billing)

## 1. Open-Source Engine Comparison

All figures below reflect public model specifications (NOT fabricated runtime benchmarks):

| Engine | Languages | License | Commercial OK? | Approx. Disk (Min/Quant) | Active RAM | Typical CPU Latency | Role in LLM Guard |
|---|---|---|---|---:|---:|---:|---|
| **SMaLL-100 (`ctranslate2-int8`)** | **100** direct many-to-many | **CC-BY-4.0** | **Yes** (attribution) | ~340 MB | ~600–900 MB | sub-second | **Recommended lightweight universal sidecar** |
| **Meta M2M100 (418M)** | **100** direct many-to-many | **MIT** | **Yes** | ~1.2 GB | ~1.6 GB | ~150–400 ms | Permissive MIT fallback |
| **AI4Bharat IndicTrans2 (`dist-200M`)** | **22** scheduled Indian langs + EN | **MIT** | **Yes** | ~1.7 GB | ~1.7–2.0 GB | ~100–300 ms | Optional high-accuracy Indian-language worker |
| **LibreTranslate + Argos Translate** | **~30–40+** core (pivots via EN) | **AGPL-3.0 / MIT** | **Yes** (AGPL-3.0) | 2–14 GB | 2–4+ GB | fast CPU | Great with `--load-only`; full bundle RAM-heavy |
| **Meta NLLB-200 (`dist-600M` CT2 INT8)** | **200** (FLORES-200, low-resource) | **CC-BY-NC-4.0** | **NO (non-commercial only)** | ~620 MB | ~1.2–1.5 GB | ~50–150 ms | **Research/eval only** (blocked in prod unless overridden) |
| **Google MADLAD-400 (3B)** | **400+** (419 audited) | **Apache-2.0** | **Yes** | ~3–12 GB | ~6–16+ GB | heavy CPU | Dedicated high-RAM host / GPU only |

> **License Guardrail:** Setting `TRANSLATION_PROVIDER=nllb200` with `APP_ENV=production` **refuses to start** unless `ALLOW_NONCOMMERCIAL_TRANSLATION_MODEL=true` is explicitly configured, protecting commercial deployments from accidental CC-BY-NC-4.0 violations.

## 2. Railway Trial / Free vs Hobby Budget Reality Check (Verified 2026-12-29)

Live read-only inspection on workspace `yugkalani46-tech's Projects` (`bountiful-fascination`, `ams`):
- **Current Plan:** Railway **Trial** (`$4.49` credits remaining, `$0.02` used this billing period, no card attached).
- **Hard Trial Resource Caps:** **1 GB (1,000,000,000 bytes) RAM ceiling per service**, shared vCPU, **5 services max per project** (`Postgres`, `Redis`, `modest-wisdom`, `web` = 4/5 used).
- **Post-Trial Free Fallback:** Drops to **0.5 GB RAM, 1 vCPU, 0.5 GB volume, 3 services max**, and **auto-sleeps after 5–10 min idle** (cannot host an always-on 600–900 MB SMaLL-100 service reliably).
- **Current Production Baseline:** `modest-wisdom` ~160 MB RAM, `web` ~93 MB RAM, `Postgres` ~55 MB RAM, `Redis` ~13 MB RAM; `TRANSLATION_PROVIDER=none`, `TRANSLATION_UNCONFIGURED_MODE=degraded_local`.
- **Reliable Deployment Estimate:** SMaLL-100 CT2 INT8 requires ~340 MB read-only model storage and ~600–900 MB active RAM (near the 1 GB Trial ceiling under concurrent load). Reliable 24/7 operation requires upgrading to **Railway Hobby** (`$5/month` minimum + usage, estimated `~$10–$13/month` for API + Web + DB + Redis + 1 vCPU / ~1 GB translation worker) or deploying `docker-compose.translation.yml` on an existing private Docker host.
- **Decision (No Unapproved Spend):** Keep `TRANSLATION_PROVIDER=none` on Railway Trial until the owner explicitly approves a Hobby upgrade or external Docker host. When authorized, deploy `docker-compose.translation.yml` privately and set:
  ```env
  TRANSLATION_PROVIDER=small100
  TRANSLATION_API_URL=http://small100.railway.internal:5001
  TRANSLATION_API_KEY=<shared-secret-matching-TRANSLATION_AUTH_TOKEN>
  TRANSLATION_ALLOW_PRIVATE_HOSTS=true
  TRANSLATION_FAILURE_MODE=review
  ```

## 3. Private Networking, Sidecar Hardening & SSRF Boundary

- **Service Endpoints & Attribution:** `infra/translation/server.py` exposes `GET /health` (liveness), `GET /ready` (503 until model + SentencePiece tokenizer finish loading), `GET /metrics` (latency p50/p95 histograms, RSS MB, concurrency counters, zero prompt text logged), `GET /languages` (verified vocabulary language list), `POST /translate`, and ships `/app/NOTICE` for CC-BY-4.0 attribution.
- **Hardening Controls:** Constant-time `TRANSLATION_AUTH_TOKEN` verification (`Authorization: Bearer` / `X-Translation-Token`), body-size cap (`413`), token-count cap (`413`), `BoundedSemaphore` concurrency cap (`429`), per-request execution timeout (`504`), and graceful `lifespan` drain (`10s`).
- `TRANSLATION_ALLOW_PRIVATE_HOSTS=true` permits **ONLY the single exact hostname** configured in server-side `TRANSLATION_API_URL` (e.g., `small100`, `libretranslate`, or `small100.railway.internal`) to resolve to RFC1918 / `.internal` addresses.
- Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) remain **ALWAYS blocked**.
- **All LLM provider URLs** (OpenAI, Anthropic, Gemini, custom) and all user-supplied URLs remain strictly public-IP SSRF-pinned.
- The translation sidecar holds **zero** LLM Guard secrets, **zero** database/Redis credentials, **zero** LLM API keys, and **zero** executable tools.

## 4. Dynamic Language Capability Tiers

LLM Guard exposes `GET /v1/multilingual/capabilities` separating **four distinct tiers** (never conflating them):
1. **`detected`**: Local Unicode script / lexical ID implemented (42+ languages across 25+ scripts).
2. **`technically_translatable`**: Live engine advertised a direct or 2-hop pivot route to English.
3. **`translation_quality_validated`**: Live translation fidelity benchmarked empirically.
4. **`security_detection_validated`**: Measured in an independent multilingual security evaluation suite.

## 5. Failure Policy & Original-Text Guarantee

- **Original prompts & safe LLM responses are NEVER replaced** with translated English text.
- **Mixed-language prompts** are split via `detect_language_segments()` (capped at `TRANSLATION_MAX_SEGMENTS=8`) so each non-English segment is translated independently into the untrusted English inspection copy.
- **Negative-result caching:** Unsupported language pairs are cached briefly (`180s`) so engines are never repeatedly hammered.
- **Fail-safe:** Any configured engine failure (`timeout`, `failed`, `unsupported`, `truncated`, `finish_reason="length"`, unexpected exception) **never silently returns `ALLOW`** — `TRANSLATION_FAILURE_MODE=review|block` always takes precedence over workspace `fail_mode="open"`.

## 6. Free Hosting Comparison (Verified 2026 Official Docs)

| Provider | Free permanently? | RAM / Quota | CPU / Model | Always-on? | Docker support | Card required? | Suitable for LLM Guard? |
|---|---|---|---|---|---|---|---|
| **Cloudflare Workers AI (`@cf/meta/m2m100-1.2b`)** | **Yes** | **10,000 Neurons/day** *(hard cap, resets 00:00 UTC)* | Meta M2M-100 1.2B (edge GPU) | **Yes** (24×7 global edge) | N/A (Worker) | **No** | **LIVE DEPLOYED** — zero card, zero data retention, 100 langs |
| **Oracle Cloud Always Free (`VM.Standard.A1.Flex`)** | **Yes** | **12 GB** | **2 OCPU (ARM64)** | **Yes** *(idle `<20%`/7d reclaim rule)* | **Yes** (prebuilt `aarch64` wheels) | Yes (`~$1–$5` temp hold) | **Best self-hosted VM** — 10× RAM headroom, 200 GB pool |
| **Local PC + Cloudflare Tunnel** | **Yes** | Host RAM | Host CPU | **No** (PC must stay on) | **Yes** | **No** | **#2 Best zero-card fallback** (dev/personal) |
| **Google Cloud Always Free (`e2-micro`)** | **Yes** | 1 GB | 2 shared vCPU | Yes (US regions only) | Yes | Yes | Borderline (swap required; tight for 600–900 MB) |
| **Render (Free Web Service)** | Yes (750 hrs/mo) | 512 MB | 0.1 CPU | **No** (sleeps 15m idle) | Yes | No | **No** (512 MB OOMs SMaLL-100) |
| **Koyeb (Free)** | Limited | 512 MB | 0.1 vCPU | **No** (sleeps 1h idle) | Yes | Yes | **No** (512 MB OOMs SMaLL-100) |
| **AWS Free Tier** | **No** (6 mo credits) | Varies | Varies | 6 mo / credits only *(new accounts since Jul 15, 2025; legacy 12-mo `t2/t3.micro` deprecated)* | Yes | Yes | **No** (expires + credits capped) |
| **Azure Free (`B1s`)** | **No** (12 mo) | 1 GB | 1 vCPU | 12 mo only | Yes | Yes | **No** (expires + tight RAM) |
| **Hugging Face Spaces (Docker/CPU Basic)** | **No** (PRO `$9/mo`) | 16 GB | 2 vCPU | Paid plan req | PRO req | Yes | **No** (ZeroGPU free only for Gradio, not private FastAPI) |
| **Fly.io** | **No** (`~$6.70/mo` 1 GB) | Paid | Paid | Paid | Yes | Yes | **No** (paid for always-on 1 GB) |

**Official Sources:**
- Oracle Cloud Always Free: https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm
- Hugging Face Spaces & Pricing: https://huggingface.co/docs/hub/spaces-overview · https://huggingface.co/pricing
- Google Cloud Free Tier: https://cloud.google.com/free/docs/free-cloud-features
- AWS Free Tier: https://aws.amazon.com/free/
- Azure Free Services: https://azure.microsoft.com/en-us/pricing/free-services/
- Render Pricing: https://render.com/pricing
- Koyeb Pricing: https://www.koyeb.com/pricing
- Fly.io Pricing: https://fly.io/pricing/

See [infra/translation/ORACLE_FREE_DEPLOY.md](./translation/ORACLE_FREE_DEPLOY.md) for the ready-to-run ARM64 + Caddy / Cloudflare Tunnel deployment guide.
