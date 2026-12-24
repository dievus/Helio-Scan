#!/usr/bin/env bash
# Full dynamic acceptance gate. This runs the real test suite, the real Android
# fixture matrix, and real Flutter/React Native APKs on a clean emulator.
set -euo pipefail
cd "$(dirname "$0")/.."

CACHE="${FIXTURE_APK_CACHE:-/tmp/opencode/fixtures}"
mkdir -p "$CACHE"

fetch() {
  local name="$1" url="$2" sha="$3"
  if [ ! -f "$CACHE/$name" ]; then
    echo "== download $name =="
    curl -fsSL --retry 2 -o "$CACHE/$name" "$url"
  fi
  echo "$sha  $CACHE/$name" | sha256sum -c -
}

echo "== server tests =="
( cd server && npm test )
echo "== web tests and build =="
( cd web && npm test && npm run build )

echo "== android fixture matrix =="
bash scripts/android-fixture-gate.sh

echo "== android negative control =="
bash scripts/android-control-gate.sh

fetch mcsweepy.apk \
  https://f-droid.org/repo/de.justquitstudios.fluttermcsweepy_4.apk \
  c701af040deb2d3ae73c0cdc01a2dacbe637056e68f37e40dd1570c115258fde
fetch demodulate.apk \
  https://f-droid.org/repo/dev.mateusznowak.demodulate_100223.apk \
  62f749281e40de0fc42fa28ab39ed9f70205e40005f704df97bca992d09500b8

echo "== Flutter adapter =="
bash scripts/android-framework-gate.sh \
  "$CACHE/mcsweepy.apk" fixtures/frameworks/flutter.json runtime_probe

echo "== React Native adapter =="
bash scripts/android-framework-gate.sh \
  "$CACHE/demodulate.apk" fixtures/frameworks/react-native.json runtime_probe

echo "== dynamic acceptance passed =="
