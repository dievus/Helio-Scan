#!/bin/sh
set -eu

# AVDs are created at image build time and seeded here. The Play Store AVD
# needs to survive container recreation so the Google sign-in and the
# Play-installed app are not lost on every rebuild. The compose file mounts a
# named volume at /root/.android; seed any missing AVD from the image copy.
mkdir -p /root/.android/avd
# A golden AVD volume can carry a prewarmed quickboot snapshot. Seed it once
# per volume so later container restarts keep their current device state.
if [ -d /opt/android-golden ] && [ ! -f /root/.android/.golden-seeded ]; then
  if [ -n "$(ls -A /opt/android-golden 2>/dev/null)" ]; then
    cp -a /opt/android-golden/. /root/.android/
    touch /root/.android/.golden-seeded
  fi
fi
if [ -d /opt/android-avd-seed ]; then
  for ini in /opt/android-avd-seed/*.ini; do
    [ -e "$ini" ] || continue
    name=$(basename "$ini" .ini)
    if [ "${ANDROID_GOLDEN_ONLY:-0}" = "1" ] && [ -n "${ANDROID_AVD_NAME:-}" ] && [ "$name" != "$ANDROID_AVD_NAME" ]; then
      # Fallback AVDs (for example the 32-bit x86 image used for armeabi-v7a
      # packages) can hang on the next boot when stale userdata survives an
      # abruptly stopped runner container. Reset them from the image seed on
      # every container start; the primary AVD keeps its state (including
      # Play Store sign-in when that is the requested device).
      rm -rf "/root/.android/avd/$name.avd" "/root/.android/avd/$name.ini"
      if [ -d "/opt/android-avd-seed/$name.avd" ]; then
        cp -a "$ini" "/root/.android/avd/$name.ini"
        cp -a "/opt/android-avd-seed/$name.avd" "/root/.android/avd/$name.avd"
      fi
      continue
    fi
    if [ ! -f "/root/.android/avd/$name.ini" ]; then
      cp -a "$ini" "/root/.android/avd/$name.ini"
      if [ -d "/opt/android-avd-seed/$name.avd" ]; then
        cp -a "/opt/android-avd-seed/$name.avd" "/root/.android/avd/$name.avd"
      fi
    fi
  done
fi

# A killed emulator leaves locks behind and the next boot refuses to start.
find /root/.android/avd -name '*.lock' -delete 2>/dev/null || true
rm -rf /root/.android/avd/running 2>/dev/null || true

exec "$@"
