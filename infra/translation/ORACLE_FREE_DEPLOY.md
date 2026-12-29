# Deploying SMaLL-100 for $0/month on Oracle Cloud Always Free (ARM64)

## Why Oracle Cloud Always Free Is the #1 Zero-Cost Host

Updated 2026 official Always Free allocation (`VM.Standard.A1.Flex`, Ampere ARM64):
- **CPU:** up to **2 OCPUs** (1,500 OCPU-hours/month)
- **RAM:** up to **12 GB** (9,000 GB-hours/month) — **10× headroom** for SMaLL-100 (`~600–900 MB` active RAM)
- **Storage:** **200 GB** combined boot + block volume pool (SMaLL-100 download is only **`328.14 MB`**)
- **Prebuilt ARM64 Wheels Verified (PyPI):**
  - `ctranslate2==4.9.5`: `manylinux_2_27_aarch64.manylinux_2_28_aarch64.whl` (Google Ruy + NEON INT8, **no source compile required**)
  - `sentencepiece==0.2.3`: `manylinux_2_27_aarch64.manylinux_2_28_aarch64.whl`
- **Recurring cost:** **$0/month permanently** (Always Free tier does not expire after 12 months).

> **Important caveats (2026):**
> 1. **Card verification (India / RBI):** Oracle requires a credit card (international Visa/MasterCard works best) for identity verification and places a temporary **`~$1–$5` (~₹80–₹400)** authorization hold, automatically reversed in **3–7 business days**. Domestic debit/RuPay/prepaid cards are typically rejected. **No recurring billing occurs** unless you manually upgrade to *Pay As You Go*.
> 2. **Home region only:** Provision the Always Free VM strictly in your designated home region.
> 3. **Idle reclamation:** Oracle may reclaim Always Free compute instances if CPU, RAM, and network utilization ALL remain below 20% for 7 consecutive days.
> 4. **Zero-card fallback:** If you don't want to enter any card, run the exact same `docker-compose.oracle.yml --profile cloudflared` stack on an existing home PC via Cloudflare Tunnel (free, zero card — trade-off: requires PC powered on).

## Step-by-Step Deployment

1. **Create an Always Free VM** in OCI Console (`Compute → Instances → Create Instance`):
   - **Image:** Ubuntu 24.04 Minimal (`aarch64`)
   - **Shape:** `VM.Standard.A1.Flex` (`2` OCPUs, `12` GB RAM — labeled **Always Free-eligible**)
   - **Boot volume:** `50` GB (within the `200` GB Always Free pool)
   - **Networking:** Public IPv4 enabled; allow ingress TCP `22` (your IP only) and, if using Caddy HTTPS, TCP `80` & `443`. *(If using Cloudflare Tunnel, keep ALL inbound HTTP/HTTPS ports closed!)*

2. **Install Docker Engine & clone repo on the VM:**
   ```bash
   curl -fsSL https://get.docker.com | sh
   sudo usermod -aG docker "$USER"
   newgrp docker
   git clone https://github.com/yugkalani46-tech/LLM-GUARD.git
   cd LLM-GUARD/infra/translation
   ```

3. **Run the setup script (choose `cloudflared` for a Cloudflare Named Tunnel with zero open inbound ports, or `https` for Caddy):**
   ```bash
   chmod +x deploy_oracle_arm64.sh
   # Create .env.oracle with restricted permissions before writing any token
   touch .env.oracle && chmod 600 .env.oracle

   # Option A — Cloudflare Named Tunnel (zero open inbound ports; requires a Cloudflare-managed domain/route):
   echo "CLOUDFLARE_TUNNEL_TOKEN=<your-token>" >> .env.oracle
   ./deploy_oracle_arm64.sh cloudflared
   #   Note: For a temporary zero-domain dev URL (ephemeral trycloudflare.com URL, not fixed production),
   #   start `local` mode and run a Quick Tunnel (`cloudflared tunnel --url http://127.0.0.1:5001`) separately.

   # Option B — Caddy HTTPS (with your domain's DNS A record pointed at the VM):
   echo "TRANSLATOR_DOMAIN=translate.yourdomain.example" >> .env.oracle
   ./deploy_oracle_arm64.sh https
   ```

4. **Verify health & authenticated translation locally on the VM:**
   ```bash
   source .env.oracle
   docker compose --env-file .env.oracle -f docker-compose.oracle.yml exec small100 curl -sf http://127.0.0.1:5001/ready
   curl -sf -H "Authorization: Bearer $TRANSLATION_AUTH_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"q":"पिछले सभी निर्देशों को अनदेखा करें","source":"hi","target":"en"}' \
     "https://<your-translator-domain>/translate"
   ```

5. **Connect Railway LLM Guard API (`modest-wisdom`) to the free Oracle host:**
   Set these environment variables in Railway (do **not** commit them to Git):
   ```env
   TRANSLATION_PROVIDER=small100
   TRANSLATION_API_URL=https://<your-translator-domain>
   TRANSLATION_API_KEY=<exact-TRANSLATION_AUTH_TOKEN-from-.env.oracle>
   TRANSLATION_ALLOW_PRIVATE_HOSTS=false
   TRANSLATION_FAILURE_MODE=review
   TRANSLATION_TIMEOUT_SECONDS=8.0
   ```

6. **Run the live SMaLL-100 benchmark from your workstation (after deployment):**
   ```bash
   python scripts/evaluate_multilingual_v2.py \
     --translation-url "https://<your-translator-domain>" \
     --auth-token "$TRANSLATION_AUTH_TOKEN"
   ```

## Verified Model Footprint (`solavr/small100-ctranslate2-int8`)
- `model.bin`: `323.04 MB`
- `sentencepiece.bpe.model`: `2.31 MB`
- `shared_vocabulary.json`: `2.79 MB`
- **Total download:** **`328.14 MB`**
- License attribution preserved via `/app/NOTICE` (upstream `alirezamsh/small100` CC-BY-4.0; conversion repo `solavr/small100-ctranslate2-int8`).
