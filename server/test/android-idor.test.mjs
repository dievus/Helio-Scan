import assert from "node:assert/strict";
import test from "node:test";

const { deriveIdorModule, applyAndroidScanResults, buildAndroidSuite } = await import("../src/dynamic/android-suite.js");

const module = { id: "idor", label: "IDOR candidates", kind: "frida", safety: "read_only" };

test("requesting IDOR also schedules API call interception", () => {
  const apk = {
    package: "com.example.app",
    app: { min_sdk: 24, target_sdk: 34 },
    components: { activities: [], services: [], receivers: [], providers: [] },
    permissions: [],
    dex: { content_uris: [], urls: [], hosts: [] },
    native: { libraries: [] },
    signing: {},
  };
  const plan = buildAndroidSuite({
    context: { apk, stack: "Android (APK)" },
    requested: ["idor"],
  });
  const ids = plan.modules.map((item) => item.id);
  assert.ok(ids.includes("api_calls"));
  assert.ok(ids.includes("idor"));
});

test("IDOR is skipped when API call interception did not run", () => {
  const result = deriveIdorModule(module, []);
  assert.equal(result.status, "skipped");
  assert.match(result.reason, /did not run/i);
  assert.deepEqual(result.observations, []);
});

test("IDOR is skipped when API call interception did not complete", () => {
  const result = deriveIdorModule(module, [{
    id: "api_calls",
    status: "skipped",
    observations: [],
  }]);
  assert.equal(result.status, "skipped");
  assert.match(result.reason, /did not complete/i);
});

test("IDOR reports no candidates when API calls had no identifiers", () => {
  const result = deriveIdorModule(module, [{
    id: "api_calls",
    status: "not_reproduced",
    observations: [{ type: "api.request", method: "GET", url: "https://example.test/oauth", idorCandidate: false }],
  }]);
  assert.equal(result.status, "inconclusive");
  assert.match(result.reason, /No ID-bearing API requests/i);
  assert.deepEqual(result.observations, []);
});

test("IDOR keeps unreplayed candidates inconclusive instead of confirming them", () => {
  const candidate = { type: "api.idor_candidate", method: "GET", url: "https://example.test/users/42", segment: "42" };
  const result = deriveIdorModule(module, [{
    id: "api_calls",
    status: "confirmed",
    observations: [candidate],
  }]);
  assert.equal(result.status, "inconclusive");
  assert.match(result.reason, /active replay did not run/i);
  assert.deepEqual(result.observations, [candidate]);
});

test("IDOR confirms a tampered replay that returned different data", () => {
  const replay = {
    type: "api.idor_result",
    status: "confirmed",
    method: "GET",
    url: "https://example.test/users/42",
    tampered_url: "https://example.test/users/43",
    original_status: 200,
    tampered_status: 200,
    original_bytes: 120,
    tampered_bytes: 240,
    different: true,
  };
  const result = deriveIdorModule(module, [{
    id: "api_calls",
    status: "confirmed",
    observations: [replay],
  }]);
  assert.equal(result.status, "confirmed");
  assert.match(result.reason, /returned different data/i);
  assert.deepEqual(result.observations, [replay]);
});

test("derived IDOR findings do not hide the cleartext finding", () => {
  const candidate = { type: "api.idor_candidate", method: "GET", url: "https://example.test/users/42", segment: "42" };
  const apiCalls = {
    id: "api_calls",
    label: "API call interception",
    kind: "frida",
    status: "confirmed",
    observations: [
      candidate,
      { type: "api.request", method: "GET", url: "http://example.test/x", scheme: "http" },
    ],
  };
  const idor = {
    id: "idor",
    label: "IDOR candidates",
    kind: "frida",
    status: "confirmed",
    observations: [candidate],
  };
  const result = applyAndroidScanResults({
    document: { findings: [] },
    modules: [apiCalls, idor],
    target: "android://local-emulator",
  });
  const idorFindings = result.findings.filter((finding) => /Potential IDOR/i.test(finding.title));
  const cleartextFindings = result.findings.filter((finding) => /Cleartext API traffic/i.test(finding.title));
  assert.equal(idorFindings.length, 1);
  assert.equal(cleartextFindings.length, 1);
});
