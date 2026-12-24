FROM node:22-bookworm-slim

ARG ANDROID_API_LEVEL=34
ARG ANDROID_API_LEVEL_32=30
ARG ANDROID_PLAYSTORE_API_LEVEL=34
# Additional AVD image levels built into the runner. The default image includes
# API 34 (x86_64), API 30 (x86 fallback), and Play Store API 34; keep the
# default lean for typical hosts and override the build arg to add more levels.
ARG ANDROID_API_LEVELS="34"
ENV DEBIAN_FRONTEND=noninteractive
ENV ANDROID_SDK_ROOT=/opt/android-sdk
ENV ANDROID_HOME=/opt/android-sdk
ENV ANDROID_API_LEVEL=${ANDROID_API_LEVEL}
ENV ANDROID_PLAYSTORE_API_LEVEL=${ANDROID_PLAYSTORE_API_LEVEL}
ARG ANDROID_SYSTEM_IMAGE=""
ENV ANDROID_SYSTEM_IMAGE=${ANDROID_SYSTEM_IMAGE:-system-images;android-${ANDROID_API_LEVEL};google_apis;x86_64}
ENV ANDROID_SYSTEM_IMAGE_32=${ANDROID_SYSTEM_IMAGE_32:-system-images;android-${ANDROID_API_LEVEL_32};google_apis;x86}
ARG ANDROID_PLAYSTORE_IMAGE=""
ENV ANDROID_PLAYSTORE_IMAGE=${ANDROID_PLAYSTORE_IMAGE:-system-images;android-${ANDROID_PLAYSTORE_API_LEVEL};google_apis_playstore;x86_64}

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    ca-certificates curl unzip zip openjdk-17-jdk-headless procps \
    python3 python3-pip python3-venv xz-utils openssl socat binutils \
    libpulse0 libglu1-mesa libnss3 libx11-6 libxcomposite1 libxcursor1 \
    libxi6 libxtst6 libasound2 libvulkan1 libxrandr2 libxdamage1 \
    libxfixes3 libxcb1 libxrender1 libegl1 libgles2 libgl1 libglx-mesa0 libxkbfile1 \
  && rm -rf /var/lib/apt/lists/* \
  && python3 -m venv /opt/venv \
  && /opt/venv/bin/pip install --no-cache-dir frida==17.31.1 frida-tools mitmproxy==10.4.2 objection==1.12.5

RUN mkdir -p "${ANDROID_SDK_ROOT}/cmdline-tools" \
  && curl -fsSL "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip" -o /tmp/cmdline-tools.zip \
  && unzip -q /tmp/cmdline-tools.zip -d "${ANDROID_SDK_ROOT}/cmdline-tools" \
  && mv "${ANDROID_SDK_ROOT}/cmdline-tools/cmdline-tools" "${ANDROID_SDK_ROOT}/cmdline-tools/latest" \
  && rm -f /tmp/cmdline-tools.zip

ENV PATH="/opt/venv/bin:${ANDROID_SDK_ROOT}/cmdline-tools/latest/bin:${ANDROID_SDK_ROOT}/platform-tools:${ANDROID_SDK_ROOT}/build-tools/${ANDROID_API_LEVEL}.0.0:${ANDROID_SDK_ROOT}/emulator:${PATH}"

# Emulator 37.x segfaults in FrameBuffer/ColorBuffer during rapid Flutter
# screen transitions. Pin build 11237101 (33.1.24), the last known stable CI
# build for headless UiAutomator walks. The default 320x640 AVD surface
# triggers the same bug, so use a standard 720x1280 phone display.
RUN yes | sdkmanager --licenses >/dev/null \
  && sdkmanager --install \
    "platform-tools" \
    "platforms;android-${ANDROID_API_LEVEL}" \
    "build-tools;${ANDROID_API_LEVEL}.0.0" \
    "emulator" \
    "${ANDROID_SYSTEM_IMAGE}" \
    "${ANDROID_SYSTEM_IMAGE_32}" \
    "${ANDROID_PLAYSTORE_IMAGE}" \
  && echo no | avdmanager create avd \
    -n "review_api_${ANDROID_API_LEVEL}" \
    -k "${ANDROID_SYSTEM_IMAGE}" \
    --force \
  && echo no | avdmanager create avd \
    -n "review_api_${ANDROID_API_LEVEL_32}_x86" \
    -k "${ANDROID_SYSTEM_IMAGE_32}" \
    --force \
  && echo no | avdmanager create avd \
    -n "review_api_${ANDROID_PLAYSTORE_API_LEVEL}_playstore" \
    -k "${ANDROID_PLAYSTORE_IMAGE}" \
    --force \
  && for level in ${ANDROID_API_LEVELS}; do \
       image="system-images;android-${level};google_apis;x86_64"; \
       sdkmanager --install "$image"; \
       echo no | avdmanager create avd -n "review_api_${level}" -k "$image" --force; \
     done \
  && curl -fsSL "https://dl.google.com/android/repository/emulator-linux_x64-11237101.zip" -o /tmp/emulator.zip \
  && rm -rf "${ANDROID_SDK_ROOT}/emulator" \
  && unzip -q /tmp/emulator.zip -d "${ANDROID_SDK_ROOT}" \
  && rm -f /tmp/emulator.zip \
  && for cfg in /root/.android/avd/review_api_*.avd/config.ini; do \
       sed -i -E -e 's/^hw\.lcd\.width[[:space:]]*=.*/hw.lcd.width=720/' \
              -e 's/^hw\.lcd\.height[[:space:]]*=.*/hw.lcd.height=1280/' \
              -e 's/^hw\.lcd\.density[[:space:]]*=.*/hw.lcd.density=320/' \
              -e 's/^hw\.ramSize[[:space:]]*=.*/hw.ramSize=2048M/' "$cfg"; \
     done \
  && mkdir -p /opt/android-avd-seed \
  && cp -a /root/.android/avd/. /opt/android-avd-seed/ \
  && sdkmanager --list_installed | tail -20

# Keep the current emulator alongside the pinned legacy build. The newer
# emulator's swangle renderer is used only when translated ARM64 GL apps crash
# the legacy host SwiftShader path.
RUN yes | sdkmanager --install "emulator" >/dev/null 2>&1 \
  && rm -rf "${ANDROID_SDK_ROOT}/emulator-37" \
  && mv "${ANDROID_SDK_ROOT}/emulator-2" "${ANDROID_SDK_ROOT}/emulator-37" \
  && test -x "${ANDROID_SDK_ROOT}/emulator-37/emulator" \
  && test -x "${ANDROID_SDK_ROOT}/emulator/emulator"

RUN curl -fsSL "https://github.com/frida/frida/releases/download/17.31.1/frida-server-17.31.1-android-x86_64.xz" -o /tmp/frida-server-x86_64.xz \
  && xz -d /tmp/frida-server-x86_64.xz \
  && mv /tmp/frida-server-x86_64 /opt/frida-server-x86_64 \
  && chmod 755 /opt/frida-server-x86_64 \
  && curl -fsSL "https://github.com/frida/frida/releases/download/17.31.1/frida-server-17.31.1-android-x86.xz" -o /tmp/frida-server-x86.xz \
  && xz -d /tmp/frida-server-x86.xz \
  && mv /tmp/frida-server-x86 /opt/frida-server-x86 \
  && chmod 755 /opt/frida-server-x86

# Frida 17 is required for Android 16 (API 36), but its spawn timing misses the
# first activity on API 34 in some builds. Keep a matching Frida 16 toolchain
# for API < 36 and select it by device API level at runtime.
RUN curl -fsSL "https://github.com/frida/frida/releases/download/16.6.6/frida-server-16.6.6-android-x86_64.xz" -o /tmp/frida-server-x86_64-16.xz \
  && xz -d /tmp/frida-server-x86_64-16.xz \
  && mv /tmp/frida-server-x86_64-16 /opt/frida-server-x86_64-16 \
  && chmod 755 /opt/frida-server-x86_64-16 \
  && curl -fsSL "https://github.com/frida/frida/releases/download/16.6.6/frida-server-16.6.6-android-x86.xz" -o /tmp/frida-server-x86-16.xz \
  && xz -d /tmp/frida-server-x86-16.xz \
  && mv /tmp/frida-server-x86-16 /opt/frida-server-x86-16 \
  && chmod 755 /opt/frida-server-x86-16 \
  && python3 -m venv /opt/venv16 \
  && /opt/venv16/bin/pip install --no-cache-dir frida==16.6.6 frida-tools==13.7.1 objection==1.12.5

# Manual scan tooling. The APK and decompiler tools are installed in the
# image so an operator can use them from the in-app terminal without a build.
RUN curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v2.9.3/apktool_2.9.3.jar" -o /opt/apktool.jar \
  && printf '#!/bin/sh\nexec java -jar /opt/apktool.jar "$@"\n' > /usr/local/bin/apktool \
  && chmod 755 /usr/local/bin/apktool \
  && curl -fsSL "https://github.com/skylot/jadx/releases/download/v1.5.1/jadx-1.5.1.zip" -o /tmp/jadx.zip \
  && unzip -q /tmp/jadx.zip -d /opt/jadx \
  && ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx \
  && ln -sf /opt/jadx/bin/jadx-gui /usr/local/bin/jadx-gui \
  && rm -f /tmp/jadx.zip \
  && curl -fsSL "https://github.com/google/bundletool/releases/download/1.17.2/bundletool-all-1.17.2.jar" -o /opt/bundletool.jar \
  && printf '#!/bin/sh\nexec java -jar /opt/bundletool.jar "$@"\n' > /usr/local/bin/bundletool \
  && chmod 755 /usr/local/bin/bundletool

WORKDIR /app
COPY server.mjs /app/server.mjs
COPY envelope.mjs /app/envelope.mjs
COPY console-argv.mjs /app/console-argv.mjs
COPY logcat.mjs /app/logcat.mjs
COPY lib /app/lib
COPY helper /app/helper
COPY frida /app/frida
COPY mitm-capture.py /app/mitm-capture.py
COPY helioscan-term /usr/local/bin/helioscan-term
COPY terminal-shell.bash /etc/helioscan-terminal.bash
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh /usr/local/bin/helioscan-term \
  && chmod 644 /etc/helioscan-terminal.bash

ENV ANDROID_AVD_NAME=review_api_${ANDROID_API_LEVEL}
ENV ANDROID_AVD_NAME_32=review_api_${ANDROID_API_LEVEL_32}_x86
ENV ANDROID_PLAYSTORE_AVD=review_api_${ANDROID_PLAYSTORE_API_LEVEL}_playstore
EXPOSE 8080 5556
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["node", "/app/server.mjs"]
