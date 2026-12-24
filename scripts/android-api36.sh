#!/usr/bin/env bash
# Start the API 36 fixture runner with the host prerequisites it needs:
#   - emulator 37.x (33.1.24 has no working radio on API 36)
#   - an IPv6-enabled network (the netsim modem connects to ::1)
#   - root enabled (the base image disables it for Play Store compatibility)
#
# Usage:
#   bash scripts/android-api36.sh            # create/start and boot
#   bash scripts/android-api36.sh stop       # stop the device and container
set -euo pipefail
cd "$(dirname "$0")/.."

DOCKER_BIN="${DOCKER_BIN:-docker}"
if ! "$DOCKER_BIN" info >/dev/null 2>&1; then
  DOCKER_BIN="/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe"
fi
NAME="${API36_CONTAINER:-helio-scan-android-runner-api36}"
IMAGE="${API36_IMAGE:-helio-scan-android-runner:api36-avd}"
NETWORK="${API36_NETWORK:-helio-ipv6}"
SHARED_RUNNER="${API36_SHARED_RUNNER:-helio-scan-android-runner-1}"
API="${API36_API:-helio-scan-api-1}"

token() {
  "$DOCKER_BIN" exec "$SHARED_RUNNER" sh -lc 'echo "$ANDROID_RUNNER_TOKEN"'
}

if [ "${1:-}" = "stop" ]; then
  t=$(token)
  "$DOCKER_BIN" exec "$API" sh -lc "curl -s -X POST -H 'Authorization: Bearer $t' -H 'Content-Type: application/json' http://$NAME:8080/device/stop -d '{\"review_id\":\"helio-fixture-api36\"}' >/dev/null 2>&1 || true"
  "$DOCKER_BIN" stop "$NAME" >/dev/null 2>&1 || true
  echo "stopped $NAME"
  exit 0
fi

"$DOCKER_BIN" image inspect "$IMAGE" >/dev/null 2>&1 || "$DOCKER_BIN" build -f android-runner/Dockerfile.api36 -t "$IMAGE" android-runner
"$DOCKER_BIN" network inspect "$NETWORK" >/dev/null 2>&1 || "$DOCKER_BIN" network create --ipv6 --subnet "${API36_SUBNET:-fd00:dead:beef::/64}" "$NETWORK"

TOKEN="$(token)"
"$DOCKER_BIN" rm -f "$NAME" >/dev/null 2>&1 || true
"$DOCKER_BIN" run -d --name "$NAME" \
  --network helio-scan_default \
  --volumes-from "$SHARED_RUNNER" \
  --device /dev/kvm \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
  -e ANDROID_API_LEVEL=36 \
  -e ANDROID_AVD_NAME=review_api_36 \
  -e ANDROID_SYSTEM_IMAGE='system-images;android-36;google_apis;x86_64' \
  -e ANDROID_DEVICE_MODE=emulator \
  -e ANDROID_RUNNER_TOKEN="$TOKEN" \
  -e ANDROID_MITM_HOST=10.0.2.2 \
  -e ANDROID_MITM_PORT=8888 \
  -e ANDROID_DISABLE_ROOT=0 \
  -e ANDROID_ALLOW_UNRESTRICTED_EXEC=true \
  --shm-size=1g \
  "$IMAGE" >/dev/null

# The modem chardev resolves ::1; attach IPv6 before the emulator boots.
"$DOCKER_BIN" network connect "$NETWORK" "$NAME" 2>/dev/null || true
sleep 5

"$DOCKER_BIN" exec "$API" sh -lc "curl -s -X POST -H 'Authorization: Bearer $TOKEN' -H 'Content-Type: application/json' http://$NAME:8080/device/start -d '{\"review_id\":\"helio-fixture-api36\",\"lease\":true,\"mode\":\"emulator\",\"api_level\":36}' >/dev/null"
for _ in $(seq 1 90); do
  if "$DOCKER_BIN" exec "$API" sh -lc "curl -s http://$NAME:8080/health" | grep -q '"ready":true'; then
    echo "API 36 emulator is ready"
    exit 0
  fi
  sleep 3
done
echo "API 36 emulator did not become ready" >&2
exit 1
