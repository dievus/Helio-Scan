#!/bin/bash
set -euo pipefail

AUTH_FILE="${OPENCODE_AUTH_FILE:-/run/secrets/opencode-auth.json}"

# A real API key beats the Console sign-in file. Stored OAuth accounts win
# over the environment inside OpenCode, so drop those accounts when the key
# is set. The key itself stays in the environment and is never written here.
if [[ -n "${OPENCODE_API_KEY:-}" ]]; then
  echo "[entrypoint] OpenCode will use OPENCODE_API_KEY"
  opencode --standalone auth list --format json > /tmp/opencode-auth-list.json 2>/dev/null || true
  node --input-type=module <<'EOF' || echo "[entrypoint] WARNING: could not clear stored OpenCode Console sign-in"
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
let integrations = [];
try {
  integrations = JSON.parse(readFileSync("/tmp/opencode-auth-list.json", "utf8"));
} catch {
  integrations = [];
}
for (const integration of Array.isArray(integrations) ? integrations : []) {
  if (integration?.id !== "opencode" && integration?.id !== "opencode-go") continue;
  for (const connection of integration.connections || []) {
    if (connection?.type !== "credential" || !connection.id) continue;
    try {
      execFileSync("opencode", ["--standalone", "auth", "logout", integration.id, connection.id], { stdio: "ignore" });
    } catch {
      // Already gone, or this OpenCode build rejected the id.
    }
  }
}
EOF
fi

if [[ "${SKIP_OPENCODE_IMPORT:-false}" == "true" ]]; then
  echo "[entrypoint] SKIP_OPENCODE_IMPORT=true; using OpenCode state from a shared volume"
  exec "$@"
fi

if [[ ! -f "$AUTH_FILE" && -f /run/secrets/opencode-auth ]]; then
  AUTH_FILE=/run/secrets/opencode-auth
fi

if [[ -n "${OPENCODE_API_KEY:-}" ]]; then
  echo "[entrypoint] skipping OpenCode auth file import because OPENCODE_API_KEY is set"
elif [[ -f "$AUTH_FILE" ]]; then
  # OpenCode refreshes OAuth credentials into its state volume. Re-importing a
  # static secret file on every restart overwrites that refreshed state with
  # the original (eventually expired) tokens. Only import when no credentials
  # are present, or when an operator explicitly forces a refresh.
  if [[ "${OPENCODE_FORCE_IMPORT:-false}" != "true" ]] && opencode --standalone auth list 2>/dev/null | grep -qE 'stored|Personal'; then
    echo "[entrypoint] OpenCode credentials already present; keeping refreshed state"
    exec "$@"
  fi
  echo "[entrypoint] importing OpenCode credentials from $AUTH_FILE"
  if ! opencode --standalone auth import "$AUTH_FILE" >/dev/null 2>&1; then
    # Some OpenCode versions return non-zero when the credentials are already
    # present. Only warn when the auth list is actually empty.
    if ! opencode --standalone auth list 2>/dev/null | grep -qE 'stored|Personal|authenticated'; then
      echo "[entrypoint] WARNING: OpenCode credential import failed."
      echo "[entrypoint] Check with: docker compose exec api opencode auth list"
      echo "[entrypoint] Deterministic review still works; OpenCode mode will fail until credentials are valid."
    fi
  fi
else
  echo "[entrypoint] no OpenCode auth file at $AUTH_FILE"
  echo "[entrypoint] Deterministic review still works; OpenCode mode will fail until credentials are provided."
fi

exec "$@"
