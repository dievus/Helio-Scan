import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const { webDefenseInventory } = await import("../src/review/web-defenses.js");

function fixture(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-web-defenses-"));
  for (const [name, contents] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, contents);
  }
  return root;
}

test("inventories WAF, rate limiting, and header hardening without findings", () => {
  const root = fixture({
    "server/index.js": `
      const express = require("express");
      const helmet = require("helmet");
      const rateLimit = require("express-rate-limit");
      const app = express();
      app.use(helmet());
      app.use(rateLimit({ windowMs: 60000, limit: 100 }));
      app.set("trust proxy", true);
    `,
    "deploy/nginx.conf": `
      limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
      add_header Content-Security-Policy "default-src 'self'";
      add_header Strict-Transport-Security "max-age=31536000";
      server { server_name app.example.com; }
    `,
    "deploy/cloudflare.tf": `
      resource "cloudflare_ruleset" "waf" { name = "custom-waf" }
    `,
    "README.md": "We use Cloudflare and Akamai and DataDome in production.",
  });
  const result = webDefenseInventory({ repo: root });
  const ids = result.signals.map((signal) => signal.id);
  assert.ok(ids.includes("headers.helmet"));
  assert.ok(ids.includes("rate.express"));
  assert.ok(ids.includes("rate.nginx"));
  assert.ok(ids.includes("headers.csp"));
  assert.ok(ids.includes("waf.cloudflare"));
  assert.equal(ids.includes("waf.datadome"), false, "README prose must be excluded");
  assert.equal(result.summary.files_scanned, 3);
  assert.ok(result.summary.categories.waf.length >= 1);
  assert.ok(result.summary.categories.rate_limiting.length >= 1);
});

test("returns an empty inventory when the source is unavailable", () => {
  const result = webDefenseInventory({ repo: "/definitely/not/a/repository" });
  assert.equal(result.summary.files_scanned, 0);
  assert.deepEqual(result.signals, []);
});

test("ignores signature catalogs that name every product", () => {
  const root = fixture({
    "tools/detect.mjs": `
      // @helio-scan-defense-catalog
      const products = ["Cloudflare", "Akamai", "AWS WAF", "DataDome", "express-rate-limit", "helmet"];
    `,
    "server/index.js": "const rateLimit = require('express-rate-limit');",
  });
  const result = webDefenseInventory({ repo: root });
  const ids = result.signals.map((signal) => signal.id);
  assert.equal(ids.includes("waf.cloudflare"), false);
  assert.equal(ids.includes("waf.datadome"), false);
  assert.equal(ids.includes("headers.helmet"), false);
  assert.equal(ids.includes("rate.express"), true);
});

test("does not treat cloud storage hostnames as a WAF", () => {
  const root = fixture({
    "server/repo-import.js": `const hosts = ["r2.cloudflarestorage.com"];`,
  });
  const result = webDefenseInventory({ repo: root });
  assert.equal(result.signals.some((signal) => signal.id === "waf.cloudflare"), false);
});
