import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = new URL("../src/setup-token.js", import.meta.url).href;

function runTokenScript(dataDir, env = {}) {
  const script = `
    import { ensureSetupToken, verifySetupToken, clearSetupToken } from ${JSON.stringify(moduleUrl)};
    const token = ensureSetupToken();
    const result = {
      token,
      valid: verifySetupToken(token),
      invalid: verifySetupToken("wrong-token"),
    };
    console.log(JSON.stringify(result));
  `;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    env: {
      ...process.env,
      DATA_DIR: dataDir,
      DATABASE_URL: "",
      SETUP_TOKEN: "",
      ...env,
    },
    encoding: "utf8",
  });
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout.trim());
}

test("generates a persistent first-run setup token", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "setup-token-test-"));
  try {
    const first = runTokenScript(dataDir);
    assert.match(first.token, /^[A-Za-z0-9_-]{40,}$/);
    assert.equal(first.valid, true);
    assert.equal(first.invalid, false);
    const file = path.join(dataDir, "setup-token");
    assert.equal(fs.readFileSync(file, "utf8").trim(), first.token);
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);

    const second = runTokenScript(dataDir);
    assert.equal(second.token, first.token);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test("uses an explicit SETUP_TOKEN without creating the token file", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "setup-token-env-test-"));
  try {
    const result = runTokenScript(dataDir, { SETUP_TOKEN: "operator-pinned-token" });
    assert.equal(result.token, "operator-pinned-token");
    assert.equal(result.valid, true);
    assert.equal(result.invalid, false);
    assert.equal(fs.existsSync(path.join(dataDir, "setup-token")), false);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test("setup rejects a wrong token and clears the token after success", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "setup-auth-test-"));
  try {
    const authUrl = new URL("../src/auth.js", import.meta.url).href;
    const script = `
      import { ensureSetupToken } from ${JSON.stringify(moduleUrl)};
      import { setupAdmin } from ${JSON.stringify(authUrl)};
      const token = ensureSetupToken();
      function run(setupToken) {
        const res = {
          statusCode: 0,
          body: null,
          headers: {},
          status(code) { this.statusCode = code; return this; },
          json(body) { this.body = body; return this; },
          setHeader(key, value) { this.headers[key] = value; },
        };
        setupAdmin({
          body: { name: "Test Admin", email: "admin@example.com", password: "Password123!", workspace_name: "Test", setup_token: setupToken },
          ip: "127.0.0.1",
          socket: {},
          headers: {},
        }, res);
        return { status: res.statusCode, error: res.body?.error, ok: res.body?.ok };
      }
      console.log(JSON.stringify({ tokenLength: token.length, bad: run("wrong"), good: run(token), after: ensureSetupToken() }));
    `;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
      env: { ...process.env, DATA_DIR: dataDir, DATABASE_URL: "", SETUP_TOKEN: "" },
      encoding: "utf8",
    });
    assert.equal(child.status, 0, child.stderr);
    const result = JSON.parse(child.stdout.trim());
    assert.equal(result.bad.status, 403);
    assert.equal(result.good.status, 201);
    assert.equal(result.good.ok, true);
    assert.equal(result.after, null);
    assert.equal(fs.existsSync(path.join(dataDir, "setup-token")), false);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
