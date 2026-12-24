#!/usr/bin/env bash
# Run the browser acceptance checks inside the web-runner image. Requires the
# API and web services to be running and an operator account in UI_EMAIL /
# UI_PASSWORD. UI_REVIEW_ID optionally points at a review with a validation
# plan section.
set -euo pipefail
cd "$(dirname "$0")/.."

DOCKER_BIN="${DOCKER_BIN:-docker}"
if ! "$DOCKER_BIN" info >/dev/null 2>&1; then
  DOCKER_BIN="/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe"
fi
WEB_RUNNER="${UI_WEB_RUNNER:-helio-scan-web-runner-1}"

if [ -z "${UI_EMAIL:-}" ] || [ -z "${UI_PASSWORD:-}" ]; then
  echo "UI_EMAIL and UI_PASSWORD are required." >&2
  exit 2
fi

"$DOCKER_BIN" exec -i "$WEB_RUNNER" sh -c 'cat > /app/ui-acceptance.mjs' < scripts/ui-acceptance.mjs
"$DOCKER_BIN" exec -e UI_BASE_URL="${UI_BASE_URL:-https://web}" \
  -e UI_EMAIL="$UI_EMAIL" \
  -e UI_PASSWORD="$UI_PASSWORD" \
  -e UI_REVIEW_ID="${UI_REVIEW_ID:-}" \
  -e UI_EXPECT_EXTERNAL_SERIAL="${UI_EXPECT_EXTERNAL_SERIAL:-}" \
  -e UI_HEADLESS="${UI_HEADLESS:-1}" \
  "$WEB_RUNNER" node /app/ui-acceptance.mjs
