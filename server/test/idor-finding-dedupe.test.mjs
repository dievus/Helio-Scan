import test from "node:test";
import assert from "node:assert/strict";

import { applyAndroidScanResults } from "../src/dynamic/android-suite.js";
import { consolidateAndroidFindings } from "../src/dynamic/android-modules/finding-merge.js";

function idorObservation() {
  return {
    type: "api.idor_result",
    status: "confirmed",
    method: "GET",
    url: "http://host.docker.internal:8099/api/accounts/1",
    tampered_url: "http://host.docker.internal:8099/api/accounts/2",
    original_status: 200,
    tampered_status: 200,
    original_bytes: 1095,
    tampered_bytes: 923,
    different: true,
  };
}

test("api_calls and idor modules do not emit duplicate confirmed IDOR findings", () => {
  const document = { findings: [] };
  const observation = idorObservation();
  applyAndroidScanResults({
    document,
    modules: [
      {
        id: "api_calls",
        status: "confirmed",
        observations: [observation],
        commands: [],
      },
      {
        id: "idor",
        status: "confirmed",
        observations: [observation],
        commands: [],
      },
    ],
  });
  const idorFindings = document.findings.filter((item) => /IDOR confirmed/i.test(item.title || ""));
  assert.equal(idorFindings.length, 1);
  assert.match(String(idorFindings[0].evidence?.[0]?.path || ""), /android-scan\/idor/);
});

test("consolidateAndroidFindings merges duplicate IDOR titles as a safety net", () => {
  const findings = [
    { id: "FN-07", title: "IDOR confirmed in API requests", severity: "high", evidence: [{ path: "android-scan/api_calls", excerpt: "a" }] },
    { id: "FN-08", title: "IDOR confirmed in API requests", severity: "high", evidence: [{ path: "android-scan/idor", excerpt: "b" }] },
  ];
  const removed = consolidateAndroidFindings(findings);
  assert.equal(removed, 1);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "FN-07");
  assert.equal(findings[0].evidence.length, 2);
});
