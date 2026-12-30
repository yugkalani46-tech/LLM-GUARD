#!/usr/bin/env bash
# Safe, zero-billing setup script for Oracle Cloud Always Free (Ubuntu 24.04 ARM64 VM.Standard.A1.Flex)
# or any Linux Docker host running SMaLL-100 CT2 INT8 (~328 MB model, ~600-900 MB active RAM).
# Does NOT print secrets, modify databases, or touch Railway billing.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ARCH="$(uname -m)"
echo "[1/5] Host architecture: $ARCH"
case "$ARCH" in
  aarch64|arm64|x86_64|amd64) ;;
  *) echo "Unsupported CPU architecture: $ARCH" >&2; exit 1 ;;
esac

if command -v free >/dev/null 2>&1; then
  MEM_MB="$(free -m | awk '/^Mem:/ {print $2}')"
  echo "      Total RAM: ${MEM_MB} MB"
  if [ "$MEM_MB" -lt 1800 ]; then
    echo "WARNING: Less than 1800 MB RAM detected. Configure >=1 GB swap before starting SMaLL-100." >&2
  fi
fi

AVAIL_GB="$(df -BG "$SCRIPT_DIR" | awk 'NR==2 {gsub(/G/,"",$4); print $4}')"
echo "      Free disk: ${AVAIL_GB} GB"
if [ "$AVAIL_GB" -lt 4 ]; then
  echo "ERROR: Need at least 4 GB free disk for Docker image + 328 MB model volume." >&2
  exit 1
fi

echo "[2/5] Checking Docker & Compose plugin..."
if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is not installed. Install Docker Engine from https://docs.docker.com/engine/install/ubuntu/" >&2
  exit 1
fi
docker compose version >/dev/null

ENV_FILE="$SCRIPT_DIR/.env.oracle"
MODE="${1:-local}"
case "$MODE" in
  local|https|cloudflared) ;;
  *)
    echo "Usage: $0 [local|https|cloudflared]" >&2
    exit 1
    ;;
esac

echo "[3/5] Ensuring .env.oracle with strong random TRANSLATION_AUTH_TOKEN..."
if [ ! -f "$ENV_FILE" ]; then
  TOKEN="$(openssl rand -hex 24)"
  umask 077
  printf "TRANSLATION_AUTH_TOKEN=%s\n" "$TOKEN" > "$ENV_FILE"
  echo "      Created $ENV_FILE (mode 600). Copy TRANSLATION_AUTH_TOKEN into Railway TRANSLATION_API_KEY manually."
elif ! grep -q '^TRANSLATION_AUTH_TOKEN=.\{16,\}' "$ENV_FILE"; then
  TOKEN="$(openssl rand -hex 24)"
  chmod 600 "$ENV_FILE"
  TMP_ENV="$(mktemp "$SCRIPT_DIR/.env.oracle.tmp.XXXXXX")"
  grep -v '^TRANSLATION_AUTH_TOKEN=' "$ENV_FILE" > "$TMP_ENV" || true
  printf "TRANSLATION_AUTH_TOKEN=%s\n" "$TOKEN" >> "$TMP_ENV"
  mv "$TMP_ENV" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "      Set TRANSLATION_AUTH_TOKEN in $ENV_FILE (mode 600). Copy it into Railway TRANSLATION_API_KEY manually."
else
  chmod 600 "$ENV_FILE"
  echo "      Reusing existing $ENV_FILE (token not displayed)."
fi

if [ "$MODE" = "https" ]; then
  if [ -z "${TRANSLATOR_DOMAIN:-}" ] && ! grep -q '^TRANSLATOR_DOMAIN=.\+' "$ENV_FILE"; then
    echo "ERROR: TRANSLATOR_DOMAIN must be set in environment or $ENV_FILE for 'https' mode." >&2
    exit 1
  fi
elif [ "$MODE" = "cloudflared" ]; then
  if [ -z "${CLOUDFLARE_TUNNEL_TOKEN:-}" ] && ! grep -q '^CLOUDFLARE_TUNNEL_TOKEN=.\+' "$ENV_FILE"; then
    echo "ERROR: CLOUDFLARE_TUNNEL_TOKEN must be set in environment or $ENV_FILE for 'cloudflared' mode." >&2
    exit 1
  fi
fi

echo "[4/5] Downloading SMaLL-100 CT2 INT8 (328.14 MB) and verifying SHA256SUMS..."
docker compose --env-file "$ENV_FILE" -f docker-compose.oracle.yml --profile download-small100 run --rm download-small100

echo "[5/5] Building image and starting small100..."
case "$MODE" in
  https)
    docker compose --env-file "$ENV_FILE" -f docker-compose.oracle.yml --profile https up -d --build small100 caddy
    ;;
  cloudflared)
    docker compose --env-file "$ENV_FILE" -f docker-compose.oracle.yml --profile cloudflared up -d --build small100 cloudflared
    ;;
  local)
    docker compose --env-file "$ENV_FILE" -f docker-compose.oracle.yml up -d --build small100
    ;;
esac

echo "Done. Check readiness with:"
echo "  docker compose --env-file \"$ENV_FILE\" -f docker-compose.oracle.yml ps"
