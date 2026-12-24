#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/check-kvm.sh

echo "Updating HelioScan..."
docker compose up -d --build "$@"
./scripts/wait-for-web.sh

WEB_PORT="$(grep -E '^WEB_HTTPS_PORT=' .env 2>/dev/null | tail -1 | cut -d= -f2- || true)"
WEB_PORT="${WEB_PORT:-18444}"
echo "HelioScan is ready at https://127.0.0.1:${WEB_PORT}"
