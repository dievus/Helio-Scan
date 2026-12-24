#!/usr/bin/env bash
# Host-side orchestrator for the Android dynamic fixture gate.
# Requires the running api and android-runner compose services.
set -euo pipefail
cd "$(dirname "$0")/.."

DOCKER_BIN="${DOCKER_BIN:-docker}"
if ! "$DOCKER_BIN" info >/dev/null 2>&1; then
  DOCKER_BIN="/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe"
fi
RUNNER="${FIXTURE_RUNNER:-helio-scan-android-runner-1}"
API="${FIXTURE_API:-helio-scan-api-1}"
REVIEW_ID="${FIXTURE_REVIEW_ID:-helio-fixture-gate}"
MODULES="${FIXTURE_MODULES:-}"
RUNNER_URL="${FIXTURE_RUNNER_URL:-}"

echo "== copy fixture sources =="
tar -cf - -C fixtures android-fixture | "$DOCKER_BIN" exec -i "$RUNNER" sh -c 'rm -rf /tmp/fixture && mkdir -p /tmp/fixture && tar -xf - -C /tmp/fixture && chmod +x /tmp/fixture/android-fixture/build.sh'

echo "== build fixture apk =="
"$DOCKER_BIN" exec "$RUNNER" /tmp/fixture/android-fixture/build.sh /tmp/fixture/out >/tmp/helio-fixture-build.log
"$DOCKER_BIN" exec "$RUNNER" sh -c "mkdir -p /data/reviews/$REVIEW_ID && cp /tmp/fixture/out/helio-fixture.apk /data/reviews/$REVIEW_ID/upload.zip && chown -R 1000:1000 /data/reviews/$REVIEW_ID && ls -l /data/reviews/$REVIEW_ID/upload.zip"

echo "== start fixture endpoint =="
"$DOCKER_BIN" exec "$RUNNER" sh -c 'for pid in $(pgrep -f "^node /tmp/fixture/android-fixture/server.mjs$" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done; sleep 1; nohup node /tmp/fixture/android-fixture/server.mjs >/tmp/fixture-server.log 2>&1 & echo $! >/tmp/fixture-server.pid; sleep 1; curl -sf http://127.0.0.1:18080/api/health >/dev/null'

cleanup() {
  "$DOCKER_BIN" exec "$RUNNER" sh -c 'if [ -f /tmp/fixture-server.pid ]; then kill "$(cat /tmp/fixture-server.pid)" 2>/dev/null || true; fi' || true
}
trap cleanup EXIT

echo "== copy gate =="
tar -cf - -C fixtures android-fixture/expected.json android-fixture/gate.mjs | "$DOCKER_BIN" exec -i "$API" sh -c 'rm -rf /tmp/android-fixture && mkdir -p /tmp/android-fixture && tar -xf - -C /tmp/android-fixture --strip-components=1'

echo "== run gate =="
"$DOCKER_BIN" exec -e FIXTURE_REVIEW_ID="$REVIEW_ID" -e FIXTURE_MODULES="$MODULES" -e FIXTURE_DEVICE_MODE="${FIXTURE_DEVICE_MODE:-emulator}" -e FIXTURE_API_LEVEL="${FIXTURE_API_LEVEL:-34}" -e FIXTURE_WAIT_EXISTING="${FIXTURE_WAIT_EXISTING:-0}" ${RUNNER_URL:+-e ANDROID_RUNNER_URL="$RUNNER_URL"} -w /app "$API" node /tmp/android-fixture/gate.mjs
