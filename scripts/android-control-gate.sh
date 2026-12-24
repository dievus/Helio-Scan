#!/usr/bin/env bash
# Run the negative-control APK. It has no secret, storage, crypto, WebView, or
# IPC surface, so every risky module must stay skipped/inconclusive and must
# never produce a confirmed finding.
set -euo pipefail
cd "$(dirname "$0")/.."
DOCKER_BIN="${DOCKER_BIN:-docker}"
if ! "$DOCKER_BIN" info >/dev/null 2>&1; then
  DOCKER_BIN="/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe"
fi
RUNNER="${FIXTURE_RUNNER:-helio-scan-android-runner-1}"
API="${FIXTURE_API:-helio-scan-api-1}"
REVIEW_ID="helio-clean-control"
MODULES="${FIXTURE_MODULES:-runtime_probe,components,storage,crypto,logging,clipboard,webview,network}"

echo "== copy control fixture =="
tar -cf - -C fixtures android-clean | "$DOCKER_BIN" exec -i "$RUNNER" sh -c 'rm -rf /tmp/clean && mkdir -p /tmp/clean && tar -xf - -C /tmp/clean && chmod +x /tmp/clean/android-clean/build.sh'
echo "== build control apk =="
"$DOCKER_BIN" exec "$RUNNER" /tmp/clean/android-clean/build.sh /tmp/clean/out >/tmp/helio-clean-build.log
"$DOCKER_BIN" exec "$RUNNER" sh -c "mkdir -p /data/reviews/$REVIEW_ID && cp /tmp/clean/out/helio-fixture.apk /data/reviews/$REVIEW_ID/upload.zip && chown -R 1000:1000 /data/reviews/$REVIEW_ID"
echo "== copy gate =="
tar -cf - -C fixtures android-fixture/gate.mjs android-clean/expected.json | "$DOCKER_BIN" exec -i "$API" sh -c 'rm -rf /tmp/android-fixture && mkdir -p /tmp/android-fixture && tar -xf - -C /tmp/android-fixture --strip-components=1'
echo "== run control modules =="
"$DOCKER_BIN" exec \
  -e FIXTURE_REVIEW_ID="$REVIEW_ID" \
  -e FIXTURE_APK="/app/data/reviews/$REVIEW_ID/upload.zip" \
  -e FIXTURE_EXPECTED=/tmp/android-fixture/expected.json \
  -e FIXTURE_DEVICE_MODE="${FIXTURE_DEVICE_MODE:-emulator}" \
  -e FIXTURE_API_LEVEL="${FIXTURE_API_LEVEL:-34}" \
  -e FIXTURE_MODULES="$MODULES" \
  -w /app "$API" node /tmp/android-fixture/gate.mjs
