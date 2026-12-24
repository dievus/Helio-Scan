ARG WEB_RUNNER_BASE=mcr.microsoft.com/playwright:v1.49.1-jammy
FROM ${WEB_RUNNER_BASE}

USER root
RUN curl -fsSL https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip -o /tmp/nuclei.zip \
  && python3 -c "import zipfile; zipfile.ZipFile('/tmp/nuclei.zip').extractall('/usr/local/bin')" \
  && chmod +x /usr/local/bin/nuclei \
  && rm -f /tmp/nuclei.zip

RUN curl -fsSL https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_amd64.tar.gz -o /tmp/ffuf.tgz \
  && tar -xzf /tmp/ffuf.tgz -C /usr/local/bin ffuf \
  && chmod +x /usr/local/bin/ffuf \
  && rm -f /tmp/ffuf.tgz

# Live intercept proxy. mitmdump is isolated per review and writes its CA into
# the review's proxy directory so operators can trust it explicitly.
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3-pip \
  && python3 -m pip install --no-cache-dir "mitmproxy==10.4.2" \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY web-runner/package.json web-runner/server.mjs web-runner/suite.mjs web-runner/payloads.mjs web-runner/mitm-addon.py ./
COPY web-runner/wordlists ./wordlists
RUN npm install --omit=dev --no-audit --no-fund

RUN mkdir -p /data /data/web-proxy /home/pwuser/.config \
  && chown -R pwuser:pwuser /data /home/pwuser /app
RUN su pwuser -s /bin/sh -c 'HOME=/home/pwuser nuclei -update-templates' || true

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
ENV NODE_ENV=production
ENV WEB_RUNNER_TOOLS=nuclei,ffuf,playwright
USER pwuser
EXPOSE 8080
CMD ["node", "server.mjs"]
