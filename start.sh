#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required. Install Docker Desktop or Docker Engine and try again." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start Docker and try again." >&2
  exit 1
fi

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

if [ ! -s .env ]; then
  cp .env.example .env
  python3 - <<'PY'
from pathlib import Path
import secrets
path = Path(".env")
text = path.read_text()
text = text.replace("POSTGRES_PASSWORD=", f"POSTGRES_PASSWORD={secrets.token_urlsafe(24)}", 1)
text = text.replace("ANDROID_RUNNER_TOKEN=", f"ANDROID_RUNNER_TOKEN={secrets.token_urlsafe(24)}", 1)
text = text.replace("BROWSER_RUNNER_TOKEN=", f"BROWSER_RUNNER_TOKEN={secrets.token_urlsafe(24)}", 1)
text = text.replace("WEB_RUNNER_TOKEN=", f"WEB_RUNNER_TOKEN={secrets.token_urlsafe(24)}", 1)
text = text.replace("VAULT_MASTER_KEY=", f"VAULT_MASTER_KEY={secrets.token_urlsafe(32)}", 1)
path.write_text(text)
PY
  echo "Created .env with generated secrets."
fi

if [ ! -s opencode-auth.json ]; then
  printf '{}\n' > opencode-auth.json
  echo "Created a placeholder opencode-auth.json. Deterministic reviews work now; add OpenCode credentials in Settings for AI review."
fi

# Native Docker exposes /var/run/docker.sock through the docker group, whose
# GID is not always 0. The generated .env defaults to 0 (correct for Docker
# Desktop), so derive the real GID from the socket before Compose starts.
if [ -S /var/run/docker.sock ]; then
  DOCKER_SOCKET_GID="$(stat -Lc '%g' /var/run/docker.sock 2>/dev/null || true)"
  if [ -n "${DOCKER_SOCKET_GID:-}" ]; then
    CURRENT_DOCKER_GID="$(sed -n 's/^DOCKER_GID=//p' .env | tail -1)"
    if [ "$CURRENT_DOCKER_GID" != "$DOCKER_SOCKET_GID" ]; then
      if grep -q '^DOCKER_GID=' .env; then
        sed -i "s/^DOCKER_GID=.*/DOCKER_GID=$DOCKER_SOCKET_GID/" .env
      else
        printf '\nDOCKER_GID=%s\n' "$DOCKER_SOCKET_GID" >> .env
      fi
      echo "Set DOCKER_GID=$DOCKER_SOCKET_GID from /var/run/docker.sock."
    fi
  fi
fi

sh ./scripts/generate-certs.sh

SKIP_ANDROID="${HELIOSCAN_SKIP_ANDROID:-$(dotenv_value HELIOSCAN_SKIP_ANDROID 0)}"
export HELIOSCAN_SKIP_ANDROID="$SKIP_ANDROID"
case "$SKIP_ANDROID" in
  1|true|TRUE|yes|YES)
    echo "HELIOSCAN_SKIP_ANDROID=$SKIP_ANDROID: starting the core stack without the Android runner."
    ;;
  *)
    bash ./scripts/check-kvm.sh
    ;;
esac

WEB_PORT="$(dotenv_value WEB_HTTPS_PORT 8443)"
WEB_URL="https://127.0.0.1:${WEB_PORT}"

echo "Starting HelioScan (project helio-scan). The first build can take a while..."
case "$SKIP_ANDROID" in
  1|true|TRUE|yes|YES)
    docker compose up -d --build
    ;;
  *)
    docker compose --profile android up -d --build
    ;;
esac

ready=0
for _ in $(seq 1 180); do
  if curl -kfsS --max-time 2 "${WEB_URL}/api/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done

if [ "$ready" -ne 1 ]; then
  echo "The stack did not become healthy. Run 'docker compose logs api web' for details." >&2
  exit 1
fi

setup_line="$(docker compose logs api 2>/dev/null | grep -m1 'First-run setup token:' || true)"
if [ -n "$setup_line" ]; then
  echo
  echo "$setup_line"
  echo "Enter this token on the first-run setup page."
fi

echo "HelioScan is ready at ${WEB_URL}"
echo "The certificate is self-signed. Accept the browser warning once for ${WEB_PORT}."
if command -v open >/dev/null 2>&1; then
  open "${WEB_URL}"
elif command -v xdg-open >/dev/null 2>&1; then
  xdg-open "${WEB_URL}" >/dev/null 2>&1 || true
fi
