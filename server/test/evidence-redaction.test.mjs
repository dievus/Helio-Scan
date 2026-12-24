import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { detectSecrets } from "../src/secrets/detector.js";
import { createSecretIndex, redactText } from "../src/secrets/firewall.js";

const here = path.dirname(fileURLToPath(import.meta.url));

test("does not treat a URL port before @ as basic-auth userinfo", () => {
  const hits = detectSecrets(
    '    ["--endpoint", "http://127.0.0.1:4566@evil.example"],',
    { path: "compatibility-tests/sdk-test-python/tests/test_metric_filter_replay.py" },
  );
  assert.equal(hits.some((hit) => hit.kind === "basic-auth-url"), false);
});

test("still reports expired JWTs", () => {
  const expired = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: "fixture", exp: 1556718100 })).toString("base64url")}.${"a".repeat(43)}`;
  const hits = detectSecrets(expired, { path: "classes.dex", source: "apk" });
  assert.ok(hits.some((hit) => hit.kind === "jwt" && hit.value === expired));
});

test("does not treat source string-concatenation fragments as assigned tokens", () => {
  const line = '        return defpackage.dl1.s(defpackage.io0.q("RevokeTokenRequest{providerId=apple.com, tenantId=", this.a, ", token=", this.b, ", tokenType="), java.lang.String.valueOf(this.c), ", idToken=", this.d, "}");';
  const hits = detectSecrets(line, {
    path: "_decompiled/sources/defpackage/az5.java",
    source: "source",
  });
  assert.equal(hits.some((hit) => hit.kind === "assigned-token"), false);
  const real = detectSecrets('String token = "Abc123TokenValue";', { path: "A.java", source: "source" });
  assert.ok(real.some((hit) => hit.kind === "assigned-token" && hit.value === "Abc123TokenValue"));
});

test("does not flag minified object state or public CA certificate lines", () => {
  const chunk = 'account:state.account,signing:state.signing,code:state.code';
  assert.equal(detectSecrets(chunk, { path: "app/js/friends.js", source: "source" }).length, 0);
  const pem = [
    "-----BEGIN CERTIFICATE-----",
    "MIIF".repeat(16) + "AbCdEf0123456789+/=",
    "-----END CERTIFICATE-----",
  ].join("\n");
  const hits = detectSecrets(pem, {
    path: "runtime/python/Lib/site-packages/grpc/_cython/_credentials/roots.pem",
    source: "sensitive-file",
  });
  assert.equal(hits.some((hit) => hit.kind === "high-entropy"), false);
});

test("does not globally replace a port found in a credential-shaped URL", () => {
  const hits = detectSecrets(
    '    ["--endpoint", "http://127.0.0.1:4566@evil.example"],',
    { path: "compatibility-tests/sdk-test-python/tests/test_metric_filter_replay.py" },
  );
  const index = createSecretIndex({ hits });
  const source = "- `ws://localhost:4566/ws/{apiId}/{stage}`";
  assert.equal(redactText(source, index), source);
});

test("still redacts a real password in a URL", () => {
  const hits = detectSecrets("postgres://admin:S3cretPort@db:5432/app", { path: ".env" });
  assert.ok(hits.some((hit) => hit.kind === "connection-string-password" && hit.value === "S3cretPort"));
  const redacted = redactText("postgres://admin:S3cretPort@db:5432/app", createSecretIndex({ hits }));
  assert.equal(redacted.includes("S3cretPort"), false);
});

test("validator accepts an excerpt containing a redaction placeholder", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-redaction-"));
  const file = path.join(repo, "docs", "services", "api-gateway.md");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const line = "- `ws://localhost:4566/ws/{apiId}/{stage}`";
  fs.writeFileSync(file, `${line}\n`);
  const findings = {
    metadata: {
      repository: "fixture",
      commit: "deadbeef",
      reviewed_at: "2026-11-12T00:00:00.000Z",
      template_version: "1",
      scope: ["docs"],
    },
    summary: {
      release_recommendation: "Fix before release.",
      narrative: "Fixture.",
      top_actions: ["Remove the insecure URL."],
    },
    strengths: [],
    residual_risks: [],
    checks: [],
    findings: [{
      id: "HI-16",
      severity: "high",
      category: "security",
      title: "Insecure WebSocket",
      impact: "Cleartext transport.",
      recommendation: "Use TLS.",
      effort: "S",
      owner: "app",
      verification: "Replay the endpoint.",
      confidence: "high",
      status: "confirmed",
      evidence: [{
        path: "docs/services/api-gateway.md",
        line_start: 1,
        line_end: 1,
        excerpt: "- `ws://localhost:[REDACTED:SEC-1475]/{stage}`",
        claim: "Rule matched this location.",
      }],
    }],
  };
  const findingsPath = path.join(repo, "findings.json");
  fs.writeFileSync(findingsPath, JSON.stringify(findings));
  const script = path.join(here, "..", "..", "review-kit", "scripts", "validate.mjs");
  const output = execFileSync(process.execPath, [script, findingsPath, "--repo", repo], { encoding: "utf8" });
  const result = JSON.parse(output);
  assert.equal(result.ok, true, result.errors.join("; "));
});

test("validator accepts generated runtime evidence that is not in the source tree", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-runtime-"));
  fs.writeFileSync(path.join(repo, "app.js"), "const x = 1;\n");
  const findings = {
    metadata: {
      repository: "fixture",
      commit: "deadbeef",
      reviewed_at: "2026-11-12T00:00:00.000Z",
      template_version: "1",
      scope: ["app.js"],
    },
    summary: {
      release_recommendation: "Fix before release.",
      narrative: "Fixture.",
      top_actions: ["Update dependencies."],
    },
    strengths: [],
    residual_risks: [],
    checks: [],
    findings: [{
      id: "ME-01",
      severity: "medium",
      category: "dependencies",
      title: "Dependency advisory",
      impact: "A dependency is outdated.",
      recommendation: "Upgrade it.",
      effort: "M",
      owner: "Dependencies",
      verification: "Re-run the audit.",
      confidence: "high",
      status: "confirmed",
      evidence: [{
        path: ".review-evidence/dependencies.txt",
        line_start: 1,
        line_end: 1,
        excerpt: "org.example:lib 1.0.0 medium",
        claim: "Generated from the dependency audit.",
      }],
    }],
  };
  const findingsPath = path.join(repo, "findings.json");
  fs.writeFileSync(findingsPath, JSON.stringify(findings));
  const script = path.join(here, "..", "..", "review-kit", "scripts", "validate.mjs");
  const output = execFileSync(process.execPath, [script, findingsPath, "--repo", repo], { encoding: "utf8" });
  const result = JSON.parse(output);
  assert.equal(result.ok, true, result.errors.join("; "));
});

test("detects CTF-style flag markers in packaged assets", () => {
  const hits = detectSecrets("risk_score = 0.42\nFLAG{sample_asset_extraction}\n", {
    path: "assets/pricing_algorithm.txt",
  });
  assert.ok(hits.some((hit) => hit.kind === "embedded-flag" && hit.value === "FLAG{sample_asset_extraction}"));
});

test("known Vault JWT keeps its SEC placeholder in evidence", () => {
  const jwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: "fixture", exp: 4102444800 })).toString("base64url")}.${"a".repeat(43)}`;
  const index = createSecretIndex({ entries: [{
    vaultId: "vault-2",
    fingerprint: "jwt-fixture",
    kind: "jwt",
    placeholder: "[VAULT:SEC-02]",
    value: jwt,
  }] });
  assert.equal(redactText(`"AuthToken":"${jwt}"`, index), '"AuthToken":"[VAULT:SEC-02]"');
  const unknown = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: "other", exp: 4102444800 })).toString("base64url")}.${"b".repeat(43)}`;
  assert.match(redactText(`"Other":"${unknown}"`, index), /\[REDACTED:JWT\]/);
});
