import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-security-hardening-"));
process.env.WORKSPACES_DIR = path.join(process.env.DATA_DIR, "workspaces");
process.env.DATABASE_URL = "";
process.env.REPO_IMPORT_ALLOWED_HOSTS = "";

const { assertScanContainerIsolation, SCAN_ENV_KEYS } = await import("../src/runners/docker.js");
const { clampResourceOverridesToHost } = await import("../src/resource-settings.js");
const { validateRepoUrl } = await import("../src/repo-import.js");
const { accountLoginBlocked, accountLoginKey, clearAccountLoginFailures, loginBlocked, noteAccountLoginFailure, noteLoginFailure } = await import("../src/login-limits.js");

test("review containers refuse Docker socket binds and unsafe networks", () => {
  assert.throws(() => assertScanContainerIsolation({
    binds: ["/var/run/docker.sock:/var/run/docker.sock"],
    scanNetwork: "scan-sandbox",
  }), /Docker socket/i);
  assert.throws(() => assertScanContainerIsolation({ binds: [], scanNetwork: "host" }), /isolated user-defined network/i);
  assert.throws(() => assertScanContainerIsolation({ binds: [], scanNetwork: "postgres" }), /control-plane/i);
  assert.doesNotThrow(() => assertScanContainerIsolation({
    binds: ["review_data:/app/data", "review_ws:/app/workspaces"],
    scanNetwork: "scan-sandbox",
  }));
});

test("resource overrides are clamped to host CPU and memory capacity", () => {
  const clamped = clampResourceOverridesToHost({
    scan_cpus: 64,
    scan_memory_mb: 65536,
    android_cpus: 2,
    apk_scan_memory_mb: 131072,
  }, { cpus: 8, memory_mb: 16000 });
  assert.equal(clamped.scan_cpus, 8);
  assert.equal(clamped.android_cpus, 2);
  assert.equal(clamped.scan_memory_mb, 12000);
  assert.equal(clamped.apk_scan_memory_mb, 12000);
});

test("scheduler repository validation rejects non-provider hosts and insecure URLs", () => {
  assert.equal(validateRepoUrl("https://github.com/owner/repo"), "https://github.com/owner/repo");
  assert.throws(() => validateRepoUrl("https://example.com/owner/repo"), /Unsupported repository host/i);
  assert.throws(() => validateRepoUrl("http://github.com/owner/repo"), /must use https/i);
  assert.throws(() => validateRepoUrl("https://169.254.169.254/latest/meta-data/"), /Unsupported repository host|valid repository URL/i);
});

test("login lockout applies per-account independently of spoofable client IP", () => {
  const email = "victim@example.test";
  for (let index = 0; index < 10; index += 1) {
    noteLoginFailure(`203.0.113.${index}|${email}`);
    noteAccountLoginFailure(email);
  }
  assert.equal(loginBlocked(`198.51.100.99|${email}`), false);
  assert.equal(accountLoginBlocked(email), true);
  assert.equal(accountLoginKey("Victim@Example.Test"), "account:victim@example.test");
  clearAccountLoginFailures(email);
  assert.equal(accountLoginBlocked(email), false);
});

test("first-run setup token is documented as a data-volume secret, not a log secret", () => {
  const setupToken = fs.readFileSync(path.join(here, "../src/setup-token.js"), "utf8");
  const index = fs.readFileSync(path.join(here, "../src/index.js"), "utf8");
  const app = fs.readFileSync(path.join(here, "../../web/src/App.jsx"), "utf8");
  assert.doesNotMatch(setupToken, /printed in the API log/i);
  assert.match(index, /is not printed here/);
  assert.doesNotMatch(app, /Token from the API logs/);
});

test("scan container environment never includes database, vault, or LLM secrets", () => {
  for (const key of [
    "DATABASE_URL", "DATABASE_SSL", "VAULT_MASTER_KEY", "VAULT_ALLOW_LEGACY_KEY",
    "OPENCODE_API_KEY", "XAI_API_KEY", "OPENAI_API_KEY", "OPENCODE_AUTH_FILE",
  ]) {
    assert.equal(SCAN_ENV_KEYS.includes(key), false, `${key} must not be passed to scan containers`);
  }
});

test("envelope encryption round-trips between the runner sealing copy and the server", async () => {
  const { createEnvelopeKeyPair, sealEnvelopeString, openEnvelopeString, unsealDeep } = await import("../src/net/envelope.js");
  const { sealEnvelopeString: runnerSeal } = await import("../../android-runner/envelope.mjs");
  const { publicKey, privateKey } = createEnvelopeKeyPair();
  const sealed = runnerSeal(publicKey, "captured-secret-value");
  assert.notEqual(sealed, "captured-secret-value");
  assert.equal(openEnvelopeString(privateKey, sealed), "captured-secret-value");
  const nested = unsealDeep({ observation: { value: sealed }, list: [sealed] }, privateKey);
  assert.deepEqual(nested, { observation: { value: "captured-secret-value" }, list: ["captured-secret-value"] });
  const serverSealed = sealEnvelopeString(publicKey, JSON.stringify({ entries: [] }));
  assert.match(serverSealed, /^helioscan-env-v1:/);
});

test("Vault markers get presentation-only highlighting in terminal and Markdown exports", async () => {
  const { highlightVaultMarkersAnsi, highlightVaultMarkersMarkdown } = await import("../src/present/vault-marker.js");
  const marker = "[VAULT:SEC-04]";
  assert.equal(highlightVaultMarkersAnsi(`x ${marker}`, { tty: false }), `x ${marker}`);
  assert.match(highlightVaultMarkersAnsi(`x ${marker}`, { tty: true }), /\x1b\[1;30;103m\[VAULT:SEC-04\]\x1b\[0m/);
  const markdown = highlightVaultMarkersMarkdown(`Token: ${marker}`);
  assert.match(markdown, /<mark class="vault-marker" style="[^"]*background:#ffe500/);
  assert.match(markdown, />\[VAULT:SEC-04\]<\/mark>/);
});

