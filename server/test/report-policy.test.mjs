import test from "node:test";
import assert from "node:assert/strict";
import { applyReportPolicy, validateReport } from "../src/review/core/report-policy.js";

test("exported components are capped and unsupported confirmed claims are downgraded", () => {
  const document = {
    findings: [
      {
        id: "FN-01",
        title: "Exported deep-link activity MainActivity accepts external URIs",
        severity: "high",
        status: "confirmed",
        claim_verdict: "partial",
        claims: [
          { id: "exported", kind: "artifact", statement: "Exported.", verdict: "supported", reason: "manifest" },
          { id: "sink", kind: "capability", statement: "Intent reaches sink.", verdict: "unsupported", reason: "ignored" },
        ],
        evidence: [{ path: "AndroidManifest.xml", line_start: 1, excerpt: "exported=true" }],
        false_positive: false,
        baseline: false,
      },
      {
        id: "FN-02",
        title: "Android application backup is enabled",
        severity: "medium",
        status: "confirmed",
        claims: [{ id: "fact", kind: "artifact", statement: "Backup enabled.", verdict: "supported", reason: "manifest" }],
        evidence: [{ path: "AndroidManifest.xml", line_start: 2, excerpt: "allowBackup=true" }],
        false_positive: false,
        baseline: false,
      },
    ],
    summary: { counts: { critical: 0, high: 0, medium: 2, low: 0 } },
  };
  applyReportPolicy(document);
  assert.equal(document.findings[0].severity, "medium");
  assert.notEqual(document.findings[0].status, "confirmed");
});

test("validateReport catches sequential id and severity invariant breaks", () => {
  const bad = {
    findings: [
      { id: "FN-02", title: "Exported activity X accepts external intents", severity: "high", status: "confirmed", claim_verdict: "supported", evidence: [{ path: "AndroidManifest.xml", line_start: 1 }] },
    ],
    summary: { counts: { critical: 0, high: 1, medium: 0, low: 0 } },
  };
  const result = validateReport(bad);
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((issue) => issue.includes("is not FN-01")));
  assert.ok(result.issues.some((issue) => issue.includes("exported component rated high")));
});

test("a clean report passes invariants", () => {
  const document = {
    findings: [
      { id: "FN-01", title: "Backup enabled", severity: "medium", status: "partially_confirmed", claim_verdict: "partial", evidence: [{ path: "AndroidManifest.xml", line_start: 1 }], false_positive: false },
    ],
    summary: { counts: { critical: 0, high: 0, medium: 1, low: 0 } },
  };
  assert.deepEqual(validateReport(document).issues, []);
});

test("a live finding dropped by a later merge is restored, not hidden", async () => {
  const { reconcileLiveFindings } = await import("../src/review/core/report-policy.js");
  const document = {
    findings: [
      { id: "FN-01", title: "Android application backup is enabled", severity: "medium", status: "confirmed", evidence: [{ path: "AndroidManifest.xml" }] },
    ],
  };
  const live = [
    { id: "FN-01", title: "Android application backup is enabled", severity: "medium", status: "confirmed", evidence: [{ path: "AndroidManifest.xml" }] },
    { id: "FN-02", title: "Clipboard contents are exposed to the WebView", severity: "low", status: "needs_validation", evidence: [{ path: "src/bridge.js", line_start: 4 }] },
    { id: "FN-03", title: "Consolidated duplicate", severity: "low", status: "needs_validation", evidence: [{ path: "AndroidManifest.xml" }] },
  ];
  const result = reconcileLiveFindings(document, live);
  assert.equal(result.restored, 1);
  assert.ok(document.findings.some((finding) => /Clipboard/.test(finding.title) && finding.live_restored));
  assert.ok(!document.findings.some((finding) => /Consolidated duplicate/.test(finding.title)));
});

test("reconciled live findings renumber without duplicate report ids", async () => {
  const { reconcileLiveFindings } = await import("../src/review/core/report-policy.js");
  const { renumberDocument } = await import("../src/review/findings.js");
  const document = {
    findings: [{
      id: "FN-01",
      title: "Backup enabled",
      severity: "medium",
      status: "confirmed",
      claim_verdict: "supported",
      evidence: [{ path: "AndroidManifest.xml", line_start: 1 }],
    }],
  };
  const restored = reconcileLiveFindings(document, [{
    id: "FN-01",
    title: "Certificate pinning bypass",
    severity: "high",
    status: "needs_validation",
    evidence: [{ path: "classes.dex", line_start: 20 }],
  }]);
  assert.equal(restored.restored, 1);
  renumberDocument(document);
  assert.deepEqual(document.findings.map((finding) => finding.id), ["FN-01", "FN-02"]);
  assert.equal(new Set(document.findings.map((finding) => finding.id)).size, 2);
});

test("restored live findings get normalized schema values", async () => {
  const { reconcileLiveFindings, normalizeFindingCategory, normalizeFindingSeverity } = await import("../src/review/core/report-policy.js");
  const document = { findings: [] };
  const result = reconcileLiveFindings(document, [{
    id: "FN-20",
    title: "Empty ProGuard rules for release",
    severity: "INFO",
    category: "Hygiene",
    status: "confirmed",
    confidence: "HIGH",
    owner: "",
    evidence: [{ path: "app/proguard-rules.pro", line_start: 1, line_end: 1, excerpt: "x", claim: "Reported." }],
  }]);
  assert.equal(result.restored, 1);
  const finding = document.findings[0];
  assert.equal(finding.category, "maintainability");
  assert.equal(finding.severity, "low");
  assert.equal(finding.status, "needs_validation");
  assert.equal(finding.confidence, "high");
  assert.equal(finding.owner, "Security");
  assert.equal(normalizeFindingCategory("security"), "security");
  assert.equal(normalizeFindingCategory("malware"), "malware");
  assert.equal(normalizeFindingCategory("native-android"), "other");
  assert.equal(normalizeFindingSeverity("moderate"), "medium");
  assert.equal(normalizeFindingSeverity("informational"), "low");
});

test("restored live candidates get the required report fields", async () => {
  const { reconcileLiveFindings } = await import("../src/review/core/report-policy.js");
  const document = { findings: [] };
  const result = reconcileLiveFindings(document, [{
    id: "FN-10",
    title: "Static Native Library Loading",
    severity: "high",
    evidence: [{ path: "_decompiled/sources/com/sample/mobile/NativeGate.java", line_start: 5 }],
  }]);
  assert.equal(result.restored, 1);
  const finding = document.findings[0];
  assert.equal(finding.status, "needs_validation");
  assert.ok(finding.recommendation);
  assert.ok(finding.owner);
  assert.ok(finding.verification);
  assert.ok(["S", "M", "L"].includes(finding.effort));
  assert.ok(["low", "medium", "high"].includes(finding.confidence));
  assert.equal(finding.live_restored, true);
});

test("does not restore streamed objects that have no evidence array", async () => {
  const { reconcileLiveFindings } = await import("../src/review/core/report-policy.js");
  const document = { findings: [] };
  const result = reconcileLiveFindings(document, [
    {
      title: "Verify ad-targeting permissions in the installed package",
      impact: "Confirms permissions.",
      type: "adb",
      request: { commands: [{ argv: ["shell", "id"] }] },
      safety: "read_only",
      evidence_refs: ["AndroidManifest.xml"],
    },
    {
      title: "Real live finding",
      severity: "medium",
      evidence: [{ path: "AndroidManifest.xml", line_start: 1, excerpt: "x" }],
    },
  ]);
  assert.equal(result.restored, 1);
  assert.deepEqual(document.findings.map((finding) => finding.title), ["Real live finding"]);
});
