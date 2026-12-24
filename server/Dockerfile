FROM node:22-bookworm-slim

ARG OPENCODE_VERSION=2.2.5
ARG OSV_SCANNER_VERSION=2.7.0
ARG GO_VERSION=1.24.4
ARG BUNDLETOOL_VERSION=1.17.2
ARG DOCKER_CLI_VERSION=27.5.1
ARG ANDROGUARD_VERSION=4.1.4
ARG LIEF_VERSION=1.0.0
ARG JADX_VERSION=1.5.0
ARG APKTOOL_VERSION=3.0.3
ARG OPENGREP_VERSION=1.25.0
ARG TARGETARCH=amd64

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    bash ca-certificates curl git openssl ripgrep unzip yara clamav clamav-freshclam \
    binutils mono-utils \
    python3 python3-pip python3-venv ruby php-cli openjdk-17-jre-headless \
  && python3 -m venv /opt/venv \
  && /opt/venv/bin/pip install --no-cache-dir pip-audit "pyyaml==6.0.3" "androguard==${ANDROGUARD_VERSION}" "lief==${LIEF_VERSION}" "lz4==4.3.3" \
  && npm install -g @opencode/cli@${OPENCODE_VERSION} \
  && rm -rf /var/lib/apt/lists/* \
  && (freshclam --quiet || echo "ClamAV signature update skipped during build")

RUN curl -fsSL "https://github.com/google/bundletool/releases/download/${BUNDLETOOL_VERSION}/bundletool-all-${BUNDLETOOL_VERSION}.jar" \
    -o /usr/local/bin/bundletool.jar \
  && chmod 0644 /usr/local/bin/bundletool.jar

# Best-effort deobfuscation support. If the release cannot be fetched, the
# analyzer still scans DEX strings and reports the obfuscation signal.
RUN curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
    -o /tmp/jadx.zip \
  && unzip -q /tmp/jadx.zip -d /opt/jadx \
  && chmod +x /opt/jadx/bin/jadx \
  && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
  && rm -f /tmp/jadx.zip \
  || echo "jadx install skipped"

# Smali/resource decoding for the APK explorer. The wrapper keeps the jar
# invocation identical to the apktool CLI.
RUN curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
    -o /usr/local/bin/apktool.jar \
  && printf '#!/bin/sh\nexec java -jar /usr/local/bin/apktool.jar "$@"\n' > /usr/local/bin/apktool \
  && chmod 0755 /usr/local/bin/apktool \
  && java -jar /usr/local/bin/apktool.jar --version

RUN set -eux; \
  case "${TARGETARCH}" in \
    amd64) GO_ARCH=amd64; OSV_ARCH=amd64; OPENGREP_ARCH=x86; DOCKER_ARCH=x86_64 ;; \
    arm64) GO_ARCH=arm64; OSV_ARCH=arm64; OPENGREP_ARCH=aarch64; DOCKER_ARCH=aarch64 ;; \
    *) echo "Unsupported architecture: ${TARGETARCH}"; exit 1 ;; \
  esac; \
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz" -o /tmp/go.tgz; \
  tar -C /usr/local -xzf /tmp/go.tgz; \
  rm -f /tmp/go.tgz; \
  curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${OSV_ARCH}" -o /usr/local/bin/osv-scanner; \
  chmod +x /usr/local/bin/osv-scanner; \
  curl -fsSL "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_${OPENGREP_ARCH}" -o /usr/local/bin/opengrep; \
  chmod +x /usr/local/bin/opengrep; \
  opengrep --version; \
  curl -fsSL "https://download.docker.com/linux/static/stable/${DOCKER_ARCH}/docker-${DOCKER_CLI_VERSION}.tgz" -o /tmp/docker-cli.tgz; \
  tar -xzf /tmp/docker-cli.tgz -C /tmp; \
  install -m 0755 /tmp/docker/docker /usr/local/bin/docker; \
  rm -rf /tmp/docker /tmp/docker-cli.tgz; \
  docker --version

ENV PATH="/usr/local/go/bin:/opt/venv/bin:${PATH}"
ENV HOME=/home/node

WORKDIR /app
COPY review-kit ./review-kit

WORKDIR /app/server
COPY server/package*.json ./
RUN npm ci --omit=dev

COPY server/ ./
COPY server/entrypoint.sh /entrypoint.sh
COPY server/opencode-system.json /etc/opencode/opencode.json
RUN sed -i 's/\r$//' /entrypoint.sh \
  && chmod +x /entrypoint.sh \
  && mkdir -p /app/data /app/workspaces \
    /home/node/.local/share/opencode \
    /home/node/.local/state/opencode \
    /home/node/.config/opencode \
    /home/node/.cache \
  && chown -R node:node /app/data /app/workspaces /home/node

ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/app/data
ENV WORKSPACES_DIR=/app/workspaces
ENV REVIEW_KIT_DIR=/app/review-kit

USER node
EXPOSE 3000
ENTRYPOINT ["/entrypoint.sh"]
CMD ["node", "src/index.js"]
