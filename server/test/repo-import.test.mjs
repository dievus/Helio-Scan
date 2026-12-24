import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

process.env.REPO_IMPORT_ALLOWED_HOSTS = "192.168.1.130:3000";
const { assertAllowed, importPublicRepo } = await import("../src/repo-import.js");

test("allows http only for the configured internal host and port", () => {
  assert.equal(assertAllowed("http://192.168.1.130:3000/admin/helioscan").host, "192.168.1.130:3000");
  assert.equal(assertAllowed("https://192.168.1.130:3000/admin/helioscan").protocol, "https:");
});

test("rejects http for other hosts and ports", () => {
  assert.throws(() => assertAllowed("http://192.168.1.130:3001/admin/helioscan"), /must use https/);
  assert.throws(() => assertAllowed("http://example.com/owner/repo"), /must use https/);
  assert.throws(() => assertAllowed("http://169.254.169.254/latest/meta-data"), /must use https/);
});

test("keeps the public provider rules intact", () => {
  assert.equal(assertAllowed("https://github.com/owner/repo").protocol, "https:");
  assert.throws(() => assertAllowed("https://user:pass@github.com/owner/repo"), /credentials/);
  assert.throws(() => assertAllowed("https://github.com:8443/owner/repo"), /default HTTPS port/);
  assert.throws(() => assertAllowed("https://example.com/owner/repo"), /Unsupported repository host/);
});

test("imports an internal Gitea repository over http", async () => {
  const calls = [];
  const originalFetch = global.fetch;
  global.fetch = async (url) => {
    const target = String(url);
    calls.push(target);
    if (target.includes("/api/v1/repos/") && !target.includes("/archive/")) {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "content-type": "application/json" }),
        text: async () => JSON.stringify({ default_branch: "main" }),
      };
    }
    return {
      ok: true,
      status: 200,
      headers: new Headers({ "content-length": "3" }),
      body: (async function* chunks() {
        yield new Uint8Array([1, 2, 3]);
      })(),
    };
  };
  const destination = path.join(os.tmpdir(), `repo-import-${process.pid}-${Date.now()}.zip`);
  try {
    const result = await importPublicRepo({
      repoUrl: "http://192.168.1.130:3000/admin/helioscan",
      destination,
      maxBytes: 1024,
    });
    assert.equal(result.provider, "gitea");
    assert.equal(result.branch, "main");
    assert.equal(result.owner, "admin");
    assert.equal(result.repo, "helioscan");
    assert.ok(calls[0].startsWith("http://192.168.1.130:3000/api/v1/repos/admin/helioscan"));
    assert.ok(calls[1].startsWith("http://192.168.1.130:3000/api/v1/repos/admin/helioscan/archive/main.zip"));
    assert.equal(fs.statSync(destination).size, 3);
  } finally {
    global.fetch = originalFetch;
    fs.rmSync(destination, { force: true });
  }
});
