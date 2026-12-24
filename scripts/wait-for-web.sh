#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

dotenv_value() {
  local key="$1"
  local default="$2"
  if [ ! -f .env ]; then
    printf '%s' "$default"
    return
  fi
  local line
  line="$(grep -E "^${key}=" .env | tail -1 || true)"
  if [ -z "$line" ]; then
    printf '%s' "$default"
    return
  fi
  printf '%s' "${line#*=}"
}

WEB_PORT="$(dotenv_value WEB_HTTPS_PORT 18444)"
HEALTH_URL="https://127.0.0.1:${WEB_PORT}/api/health"

# Docker Desktop occasionally leaves the published web port without a working
# proxy after a container is recreated: TCP connects, then the TLS handshake is
# reset. Restarting the web container reattaches the proxy. Verify the public
# endpoint and repair it automatically instead of leaving the site dark.
wait_for_web() {
  local attempts="${1:-90}"
  for _ in $(seq 1 "$attempts"); do
    if curl -kfsS --max-time 2 "${HEALTH_URL}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  return 1
}

if wait_for_web 90; then
  exit 0
fi

echo "The web endpoint is not reachable after startup. Restarting the web container to refresh the Docker port proxy..."
docker compose restart web

if wait_for_web 60; then
  exit 0
fi

echo "The stack did not become healthy. Run 'docker compose logs api web' for details." >&2
exit 1
