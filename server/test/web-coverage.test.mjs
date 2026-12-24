import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-web-coverage-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-web-coverage-ws-"));

const { buildWebSuite, webCoverageSummary } = await import("../src/dynamic/web-suite.js");

const requested = ["info", "config", "error", "tls", "auth", "identity", "session", "access", "input", "business", "client", "api", "exposure", "components"];

test("coverage includes the new error, identity, and business tests", () => {
  const plan = buildWebSuite({ target: "https://example.com", requested });
  const ids = new Set(plan.coverage.covered.map((item) => item.id));
  for (const id of ["WSTG-ERRH-01", "WSTG-IDNT-01", "WSTG-BUSL-01", "WSTG-INPV-12", "WSTG-INPV-18", "WSTG-INPV-19"]) {
    assert.ok(ids.has(id), `${id} should be covered`);
  }
});

test("application defenses is read-only and enabled by default", () => {
  const defaults = buildWebSuite({ target: "https://example.com", requested: [] });
  const defenses = defaults.modules.find((module) => module.id === "defenses");
  assert.ok(defenses, "defenses should be a default module");
  assert.equal(defenses.safety, "read_only");
  assert.ok(defenses.wstg.includes("WSTG-INFO-02"));
});

test("business logic is opt-in and state-changing", () => {
  const plan = buildWebSuite({ target: "https://example.com", requested: ["business"] });
  const business = plan.modules.find((module) => module.id === "business");
  assert.equal(business.safety, "state_changing");
  const defaults = buildWebSuite({ target: "https://example.com", requested: [] });
  assert.equal(defaults.modules.some((module) => module.id === "business"), false);
});

test("coverage summary reports gaps honestly", () => {
  const coverage = webCoverageSummary([{ id: "input" }]);
  assert.ok(coverage.covered.some((item) => item.id === "WSTG-INPV-05"));
  assert.ok(coverage.missing.some((item) => item.id === "WSTG-ERRH-01"));
  assert.equal(coverage.owasp.A03, true);
  assert.equal(coverage.owasp.A04, false);
});
