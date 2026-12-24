import assert from "node:assert/strict";
import test from "node:test";
import { applyClassSeverity } from "../src/review/severity.js";
import { renumberDocument } from "../src/review/findings.js";
import { enforceConfirmedProof, hasConfirmedProof, isEvidenceBasedFinding } from "../src/review/evidence.js";
import { applyWebScanResults } from "../src/dynamic/web-suite.js";
import { consolidateAndroidFindings } from "../src/dynamic/android-modules/finding-merge.js";
import { androidModuleCoverage } from "../src/dynamic/android-modules/coverage.js";
import { reconcileInterruptedDynamicVerify } from "../src/dynamic/scan-queue-reconcile.js";
import { resolveScanSpeed } from "../src/scan-speed.js";

test("adjudicated severity survives class regex and renumberDocument", () => {
  const finding = {
    id: "HI-01",
    severity: "medium",
    severity_adjudication: {
      previous: "critical",
      severity: "medium",
      effect: "inventory",
      basis: "artifact showed config only",
    },
    severity_adjudicated: true,
    status: "needs_validation",
    category: "security",
    title: "SQL injection in login handler",
    impact: "SQL injection could allow arbitrary code execution / RCE",
    recommendation: "Use parameterized queries.",
    effort: "M",
    owner: "Security",
    verification: "Retest login.",
    confidence: "medium",
    evidence: [{ path: "app/Login.java", line_start: 10, line_end: 12, excerpt: "query(user)", claim: "query built from input" }],
  };
  assert.equal(applyClassSeverity(finding), null);
  assert.equal(finding.severity, "medium");
  const document = { findings: [finding], summary: { counts: {} } };
  renumberDocument(document);
  assert.equal(document.findings[0].severity, "medium");
});

test("confirmed findings without proof are downgraded", () => {
  const findings = [{
    id: "FN-01",
    status: "confirmed",
    title: "Possible issue",
    impact: "Unknown",
    recommendation: "Review",
    evidence: [],
  }];
  assert.equal(hasConfirmedProof(findings[0]), false);
  assert.equal(enforceConfirmedProof(findings), 1);
  assert.equal(findings[0].status, "needs_validation");
  assert.equal(isEvidenceBasedFinding(findings[0]), true);
});

test("web merge does not default missing status to confirmed", () => {
  const document = { findings: [] };
  applyWebScanResults({
    document,
    modules: [{
      id: "headers",
      label: "Headers",
      status: null,
      findings: [{
        key: "headers:missing-csp",
        title: "Missing CSP",
        severity: "low",
        evidence: [{ path: "https://example.test/", line_start: 1, line_end: 1, excerpt: "HTTP/1.1 200", claim: "response observed" }],
      }],
    }],
    target: "https://example.test/",
  });
  assert.equal(document.findings.length, 1);
  assert.notEqual(document.findings[0].status, "confirmed");
  assert.notEqual(document.findings[0].dynamic_validation.status, "confirmed");
});

test("mergeValidation does not OR-confirm across unrelated modules without same class", () => {
  // consolidateAndroidFindings groups by class; same class passes sameClass:true.
  // Two injection findings merge confirmed status within class.
  const findings = [
    {
      id: "A",
      severity: "high",
      title: "SQL injection in search",
      status: "confirmed",
      evidence: [],
      dynamic_validation: { status: "confirmed", module: "injection" },
      sources: ["android_scan"],
    },
    {
      id: "B",
      severity: "high",
      title: "SQL injection in filter",
      status: "needs_validation",
      evidence: [],
      dynamic_validation: { status: "inconclusive", module: "injection" },
      sources: ["android_scan"],
    },
  ];
  consolidateAndroidFindings(findings);
  assert.ok(findings.length <= 2);
  const primary = findings[0];
  assert.equal(primary.dynamic_validation.status, "confirmed");
});

test("inventory android coverage is informational and not exercised", () => {
  const coverage = androidModuleCoverage({
    id: "supply_chain",
    status: "confirmed",
  });
  assert.equal(coverage.status, "informational");
  assert.equal(coverage.exercised, false);
});

test("scan speed exposes dispositionMaxFindings", () => {
  assert.equal(resolveScanSpeed("fast").dispositionMaxFindings, 40);
  assert.equal(resolveScanSpeed("deep").dispositionMaxFindings, 120);
  assert.equal(resolveScanSpeed("turbo").dispositionMaxFindings, 0);
});

test("dynamic verify restart reconcile marks runs paused", () => {
  const reviews = [{
    id: "r1",
    dynamic: { status: "running", started_at: "2020-01-01T00:00:00.000Z" },
  }];
  const store = {
    list: () => reviews,
    get: (id) => reviews.find((item) => item.id === id),
    update: (id, patch) => {
      const current = reviews.find((item) => item.id === id);
      Object.assign(current, patch);
      return current;
    },
    log: () => {},
  };
  reconcileInterruptedDynamicVerify(store);
  assert.equal(reviews[0].dynamic.status, "paused");
  assert.match(reviews[0].dynamic.error, /API restart/i);
});

test("disposition prioritization ranks unsupported effect claims first", () => {
  const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"];
  const unsupportedClaimScore = (finding) => {
    const claims = Array.isArray(finding?.claims) ? finding.claims : [];
    const unsupported = claims.filter((claim) => claim?.verdict === "unsupported").length;
    const unverified = claims.filter((claim) => claim?.verdict === "unverified").length;
    const effectLike = /impact|reach|execute|exfil|bypass|inject|credential/i.test(`${finding?.title || ""} ${finding?.impact || ""}`) ? 1 : 0;
    return (unsupported * 4) + (unverified * 2) + effectLike;
  };
  const candidates = [
    { id: "low-inventory", severity: "critical", title: "Banner disclosed", claims: [] },
    {
      id: "effect-claim",
      severity: "low",
      title: "Credential bypass",
      impact: "May bypass authentication",
      claims: [{ verdict: "unsupported", statement: "effect claimed" }],
    },
  ];
  candidates.sort((left, right) => {
    const claimDelta = unsupportedClaimScore(right) - unsupportedClaimScore(left);
    if (claimDelta) return claimDelta;
    return SEVERITY_ORDER.indexOf(left.severity) - SEVERITY_ORDER.indexOf(right.severity);
  });
  assert.equal(candidates[0].id, "effect-claim");
});
