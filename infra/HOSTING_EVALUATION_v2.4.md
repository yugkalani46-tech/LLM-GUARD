# LLM GUARD v2.4 — Honest Zero-Cost Hosting Evaluation (2026 Official Docs)

## Hard Requirements Checked
- `$0/month` permanently (no paid trial credits counted)
- **No credit/debit card required**
- **Backend always active (no sleep / no cold starts)**
- Persistent **PostgreSQL** + **Redis** (or compatible)
- HTTPS, sufficient RAM/CPU, long-term usability

## Honest Verdict

**No single public cloud PaaS satisfies ALL hard requirements simultaneously in 2026** (specifically, **no credit card** AND **never-sleeping FastAPI compute** AND **non-expiring persistent PostgreSQL**). Every free no-card compute provider sleeps after inactivity, and every always-on free VM requires a credit card verification hold.

## Verified Provider Matrix (2026 Official Policies)

| Component / Provider | `$0` Forever? | Card Required? | Always-On (No Sleep)? | Limits | Official Verdict |
|---|---|---|---|---|---|
| **Cloudflare Workers AI (`@cf/meta/m2m100-1.2b`)** | **Yes** | **No** | **Yes** (global edge) | `10,000` Neurons/day (resets 00:00 UTC) | **LIVE & VERIFIED** (`llm-guard-translator`) |
| **Upstash Redis Free** | **Yes** *(inactive deletion caveat)* | **No** | **Yes** (serverless) | `500,000` commands/mo, `250 MB` *(free DBs deleted after ~30d idle; terms allow deletion after 1 wk)* | **Best free Redis** (no card; keep active) |
| **Neon PostgreSQL Free** | **Yes** | **No** | **No** (scales to 0 after 5m idle; ~0.5–1s wake) | `1 GB` storage, `100` CU-hrs/mo | **Best free Postgres** (no card, non-expiring) |
| **Render Free Web Service** | Yes | **No** | **No** (sleeps after 15m idle; ~30–60s cold start) | `750` hrs/mo, `512 MB` RAM, `0.1` CPU | Fails "no sleep" requirement |
| **Render Free PostgreSQL** | **No** (expires 30d) | No | N/A | `1 GB` — deleted after 30d + 14d grace | **Not suitable** for persistent prod DB |
| **Vercel Hobby** | Yes | **No** | Serverless | Frontend only (no persistent FastAPI/Docker) | Frontend only |
| **Oracle Cloud Always Free (`VM.Standard.A1.Flex`)** | **Yes** | **Yes** (`~$1–$5` temp hold) | **Yes** *(idle `<20%`/7d reclaim rule)* | `2` OCPU, `12 GB` RAM, `200 GB` pool | Fails "no card" requirement (owner opted out) |
| **AWS Free Tier** | **No** (6-mo credits since Jul 15, 2025) | Yes | Temporary | Credits expire in 6 months | Fails permanent free + no-card |
| **Azure Free (`B1s`)** | **No** (12 mo) | Yes | 12 mo only | `1 GB` RAM | Fails permanent free + no-card |
| **Hugging Face Spaces (Docker/CPU Basic)** | **No** (PRO `$9/mo`) | Yes | Paid only | ZeroGPU free only for Gradio | Fails free FastAPI requirement |
| **Fly.io** | **No** (`~$6.70/mo` 1 GB) | Yes | Paid only | No permanent free container | Fails free requirement |
| **Local PC + Cloudflare Tunnel** | **Yes** | **No** | Only while PC is on | Host RAM/CPU | Best zero-card self-hosted option |

## Existing Railway Production Status (PRESERVED — NOT CANCELLED)
Per the mandatory Railway safety rule, the existing Railway production deployment (`bountiful-fascination` / `modest-wisdom` + `web` + `Postgres` + `Redis`) **remains live, healthy, and untouched as rollback**. It is already integrated with the live no-card Cloudflare Workers AI translation Worker (`https://llm-guard-translator.yugkalani46-llmguard.workers.dev`).

## Closest No-Card Modular Alternative (If Moving Off Railway Later)
- **Translation:** Cloudflare Workers AI (`@cf/meta/m2m100-1.2b`) — **already live**, no card, no sleep.
- **Redis:** Upstash Free (`500K` commands/mo, `250 MB`) — no card, no sleep.
- **PostgreSQL:** Neon Free (`1 GB`, `100` CU-hrs/mo) — no card, non-expiring, scales to zero after 5m idle.
- **Backend FastAPI:** Render Free — no card, **caveat: spins down after 15m idle** (we do **not** bypass provider spin-down policies with synthetic keepalive pings).
- **Frontend Next.js:** Vercel Hobby or Render Free.

See [infra/DEPLOYMENT.md](./DEPLOYMENT.md) for deployment and rollback instructions.
