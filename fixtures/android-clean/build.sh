#!/usr/bin/env bash
# Build the dynamic-scanner fixture APK without Gradle. This runs inside the
# android-runner image, which already contains the Android SDK and build-tools.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_SDK_ROOT:-/opt/android-sdk}"
API="${ANDROID_API_LEVEL:-34}"
BT_VERSION="${BUILD_TOOLS_VERSION:-34.0.0}"
BT="$SDK/build-tools/$BT_VERSION"
PLATFORM="$SDK/platforms/android-$API/android.jar"
OUT="${1:-$ROOT/out}"

for tool in "$BT/aapt2" "$BT/d8" "$BT/apksigner" "$BT/zipalign" "$PLATFORM"; do
  [ -e "$tool" ] || { echo "missing build dependency: $tool" >&2; exit 1; }
done

rm -rf "$OUT"
mkdir -p "$OUT/compiled" "$OUT/gen" "$OUT/classes" "$OUT/dex"

"$BT/aapt2" compile --dir "$ROOT/res" -o "$OUT/compiled/res.zip"
"$BT/aapt2" link \
  -o "$OUT/base.apk" \
  -I "$PLATFORM" \
  --manifest "$ROOT/AndroidManifest.xml" \
  -R "$OUT/compiled/res.zip" \
  --java "$OUT/gen" \
  --auto-add-overlay \
  --min-sdk-version 28 \
  --target-sdk-version "$API"

# shellcheck disable=SC2046
javac \
  -source 8 -target 8 \
  -bootclasspath "$PLATFORM" \
  -classpath "$PLATFORM" \
  -d "$OUT/classes" \
  $(find "$ROOT/java" "$OUT/gen" -name '*.java')

# shellcheck disable=SC2046
"$BT/d8" --release --min-api 28 --lib "$PLATFORM" --output "$OUT/dex" \
  $(find "$OUT/classes" -name '*.class')

cp "$OUT/base.apk" "$OUT/unsigned.apk"
( cd "$OUT" && zip -q -0 -j unsigned.apk dex/classes.dex )
# Package the IL2CPP adapter-contract stub under lib/x86_64. It exports real
# il2cpp_* symbols so the Frida adapter is exercised without a Unity license.
if [ -d "$ROOT/lib" ]; then
  ( cd "$ROOT" && zip -q -0 -r "$OUT/unsigned.apk" lib )
fi

"$BT/zipalign" -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

KS="$OUT/fixture.keystore"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -storepass fixture -keypass fixture \
    -alias fixture -keyalg RSA -keysize 2048 -validity 3650 \
    -dname "CN=Helio Fixture" >/dev/null 2>&1
fi

"$BT/apksigner" sign \
  --ks "$KS" --ks-pass pass:fixture --key-pass pass:fixture \
  --out "$OUT/helio-fixture.apk" "$OUT/aligned.apk"
"$BT/apksigner" verify "$OUT/helio-fixture.apk"

echo "$OUT/helio-fixture.apk"
