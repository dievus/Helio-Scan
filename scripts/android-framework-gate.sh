#!/usr/bin/env bash
# Run the runtime framework probe against a real third-party APK and assert
# that the framework adapter actually loads and observes its runtime.
# Usage: android-framework-gate.sh <apk> <expected.json> [module,module]
set -euo pipefail
cd "$(dirname "$0")/.."

APK="${1:?usage: android-framework-gate.sh <apk> <expected.json> [modules]}"
EXPECTED="${2:?usage: android-framework-gate.sh <apk> <expected.json> [modules]}"
MODULES="${3:-runtime_probe}"
NAME="$(basename "$APK" .apk | tr -c 'A-Za-z0-9_.-' '-')"
REVIEW_ID="framework-gate-$NAME"
DOCKER_BIN="${DOCKER_BIN:-docker}"
if ! "$DOCKER_BIN" info >/dev/null 2>&1; then
  DOCKER_BIN="/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe"
fi
RUNNER="${FIXTURE_RUNNER:-helio-scan-android-runner-1}"
API="${FIXTURE_API:-helio-scan-api-1}"

echo "== stage $NAME =="
cat "$APK" | "$DOCKER_BIN" exec -i "$RUNNER" sh -c "mkdir -p /data/reviews/$REVIEW_ID && cat > /data/reviews/$REVIEW_ID/upload.zip && chown -R 1000:1000 /data/reviews/$REVIEW_ID"
"$DOCKER_BIN" exec "$RUNNER" sh -c "ls -l /data/reviews/$REVIEW_ID/upload.zip"

echo "== copy gate =="
tar -cf - -C fixtures android-fixture/gate.mjs | "$DOCKER_BIN" exec -i "$API" sh -c 'rm -rf /tmp/android-fixture && mkdir -p /tmp/android-fixture && tar -xf - -C /tmp/android-fixture --strip-components=1'
cat "$EXPECTED" | "$DOCKER_BIN" exec -i "$API" sh -c 'cat > /tmp/android-fixture/expected.json'

echo "== run $MODULES =="
"$DOCKER_BIN" exec \
  -e FIXTURE_REVIEW_ID="$REVIEW_ID" \
  -e FIXTURE_APK="/app/data/reviews/$REVIEW_ID/upload.zip" \
  -e FIXTURE_EXPECTED=/tmp/android-fixture/expected.json \
  -e FIXTURE_DEVICE_MODE="${FIXTURE_DEVICE_MODE:-emulator}" \
  -e FIXTURE_API_LEVEL="${FIXTURE_API_LEVEL:-34}" \
  -e FIXTURE_MODULES="$MODULES" \
  -w /app "$API" node /tmp/android-fixture/gate.mjs
