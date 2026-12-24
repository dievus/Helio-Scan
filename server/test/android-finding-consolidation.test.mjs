import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-consolidate-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-consolidate-ws-"));

const { consolidateAndroidFindings } = await import("../src/dynamic/android-suite.js");

test("collapses repeated captured-credential replay findings and merges their impacts", () => {
  const findings = [
    {
      id: "ME-01",
      title: "Captured session credential replays outside the app",
      severity: "critical",
      impact_evidence: [{ method: "GET", url: "http://host/api/accounts", authenticated_status: 200 }],
    },
    {
      id: "ME-02",
      title: "Captured session credential replays outside the app",
      severity: "critical",
      impact_evidence: [{ method: "GET", url: "http://host/api/accounts/1", authenticated_status: 200 }],
    },
    {
      id: "ME-03",
      title: "Captured session credential replays outside the app",
      severity: "critical",
      impact_evidence: [{ method: "GET", url: "http://host/api/accounts/1", authenticated_status: 200 }],
    },
  ];
  const removed = consolidateAndroidFindings(findings);
  assert.equal(removed, 2);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "ME-01");
  assert.equal(findings[0].impact_evidence.length, 2);
  assert.deepEqual(
    findings[0].impact_evidence.map((item) => item.url).sort(),
    ["http://host/api/accounts", "http://host/api/accounts/1"],
  );
});
