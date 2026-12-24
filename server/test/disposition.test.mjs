import test from "node:test";
import assert from "node:assert/strict";
import { applyDispositions, countActiveBySeverity } from "../src/review/disposition.js";
import { buildDispositionPrompt } from "../src/review/opencode.js";

test("dismisses a high-confidence AI finding and strips its remediation and PoC", () => {
  const findings = [{
    id: "CR-02",
    severity: "critical",
    source: "llm",
    remediation: { kind: "manual", summary: "old" },
    proof_of_concept: { type: "manual", title: "old" },
  }];

  const marked = applyDispositions(findings, [{
    id: "CR-02",
    false_positive: true,
    confidence: "high",
    reason: "The response CSP sandbox creates an opaque origin, so parent.document access is blocked.",
    counterevidence: ["modules/httplib/serve.go:41-77"],
  }]);

  assert.equal(marked.falsePositive, 1);
  assert.equal(findings[0].false_positive, true);
  assert.match(findings[0].false_positive_reason, /CSP sandbox/);
  assert.equal(findings[0].false_positive_by, "AI validation");
  assert.equal(findings[0].remediation, undefined);
  assert.equal(findings[0].proof_of_concept, undefined);
  assert.deepEqual(countActiveBySeverity(findings), { critical: 0, high: 0, medium: 0, low: 0 });
});

test("does not dismiss a low-confidence disposition", () => {
  const findings = [{ id: "HI-01", severity: "high", source: "llm" }];
  const marked = applyDispositions(findings, [{
    id: "HI-01",
    false_positive: true,
    confidence: "low",
    reason: "Maybe a control exists.",
  }]);

  assert.equal(marked.falsePositive, 0);
  assert.notEqual(findings[0].false_positive, true);
  assert.deepEqual(countActiveBySeverity(findings), { critical: 0, high: 1, medium: 0, low: 0 });
});

test("keeps a finding when the disposition says it is valid", () => {
  const findings = [{ id: "ME-01", severity: "medium", source: "llm" }];
  const marked = applyDispositions(findings, [{
    id: "ME-01",
    false_positive: false,
    confidence: "high",
    reason: "No ownership check exists.",
  }]);

  assert.equal(marked.falsePositive, 0);
  assert.notEqual(findings[0].false_positive, true);
  assert.deepEqual(countActiveBySeverity(findings), { critical: 0, high: 0, medium: 1, low: 0 });
});

test("downgrades a real code fact without dismissing it", () => {
  const findings = [{
    id: "FN-33",
    severity: "medium",
    status: "confirmed",
    source: "sast",
    title: "Detected use of java.util.Random()",
    impact: "Not cryptographically strong; if used for passwords this is unsafe.",
    evidence: [{ path: "cn/jiguang/commons/x/e.java", line_start: 17, line_end: 20 }],
  }];

  const marked = applyDispositions(findings, [{
    id: "FN-33",
    verdict: "downgraded",
    severity: "low",
    confidence: "high",
    basis: "reduced_impact",
    reason: "The Math.random() call is real, but it only applies retry jitter and never generates a token, password, or key.",
    supporting_evidence: ["cn/jiguang/commons/x/e.java:17-20"],
    counterevidence: ["cn/jiguang/commons/x/e.java:17-20: the value feeds a bounded retry delay only."],
  }]);

  assert.equal(marked.downgraded, 1);
  assert.equal(marked.falsePositive, 0);
  assert.equal(findings[0].false_positive, undefined);
  assert.equal(findings[0].severity, "low");
  assert.equal(findings[0].severity_downgraded, true);
  assert.equal(findings[0].status, "confirmed");
  assert.match(findings[0].downgrade_reason, /retry jitter/);
  assert.match(findings[0].impact, /Validation:/);
  assert.deepEqual(countActiveBySeverity(findings), { critical: 0, high: 0, medium: 0, low: 1 });
});

test("a downgrade never raises severity", () => {
  const findings = [{ id: "LO-01", severity: "low", status: "confirmed", source: "sast" }];
  applyDispositions(findings, [{
    id: "LO-01",
    verdict: "downgraded",
    severity: "medium",
    confidence: "high",
    reason: "The code fact is real but the claimed impact does not apply.",
    supporting_evidence: ["app/Foo.java:1-2"],
  }]);
  assert.equal(findings[0].severity, "low");
});

test("does not apply a low-confidence downgrade", () => {
  const findings = [{ id: "ME-02", severity: "medium", status: "confirmed", source: "sast" }];
  const marked = applyDispositions(findings, [{
    id: "ME-02",
    verdict: "downgraded",
    severity: "low",
    confidence: "low",
    reason: "Maybe this is only used for jitter.",
    supporting_evidence: ["app/Foo.java:1-2"],
  }]);
  assert.equal(marked.downgraded, 0);
  assert.equal(findings[0].severity, "medium");
  assert.equal(findings[0].severity_downgraded, undefined);
});

test("confirms a finding from concrete AI static evidence", () => {
  const findings = [{ id: "HI-02", severity: "high", status: "needs_validation", source: "deterministic" }];
  const result = applyDispositions(findings, [{
    id: "HI-02",
    verdict: "confirmed",
    confidence: "high",
    basis: "direct_code_path",
    reason: "The request parameter reaches the raw SQL query without parameterization.",
    supporting_evidence: ["server/users.js:42-48"],
    counterevidence: ["server/users.js:1-41: no parameterized query or allowlist was found."],
  }]);
  assert.equal(result.confirmed, 1);
  assert.equal(findings[0].status, "confirmed");
  assert.equal(findings[0].confirmed_by, "ai_static");
  assert.equal(findings[0].ai_validation.verdict, "confirmed");
  assert.deepEqual(findings[0].validation.evidence, ["server/users.js:42-48"]);
});

test("does not confirm capability-only AI evidence", () => {
  const findings = [{ id: "HI-03", severity: "high", status: "needs_validation", source: "deterministic" }];
  const result = applyDispositions(findings, [{
    id: "HI-03",
    verdict: "confirmed",
    confidence: "high",
    basis: "capability_cooccurrence",
    reason: "Contacts and logging APIs are both referenced.",
    supporting_evidence: ["classes.dex:1-1"],
  }]);
  assert.equal(result.confirmed, 0);
  assert.equal(findings[0].status, "needs_validation");
});

test("confirms a manifest finding from static artifact evidence", () => {
  const findings = [{ id: "HI-06", severity: "high", status: "needs_validation", source: "deterministic" }];
  const result = applyDispositions(findings, [{
    id: "HI-06",
    verdict: "confirmed",
    confidence: "high",
    basis: "static_artifact",
    reason: "The decoded manifest declares the activity exported with no permission.",
    supporting_evidence: ["apk-facts/AndroidManifest.xml"],
    counterevidence: [],
  }]);
  assert.equal(result.confirmed, 1);
  assert.equal(findings[0].status, "confirmed");
  assert.equal(findings[0].confirmed_by, "static_artifact");
  assert.equal(findings[0].validation.method, "static_artifact");
});

test("disposition prompt separates a real code fact from an overstated impact", () => {
  const prompt = buildDispositionPrompt(
    { project: "test", stack: "Android", stats: {} },
    [{
      id: "FN-14",
      severity: "medium",
      title: "Detected use of java.util.Random()",
      impact: "Weak randomness can expose secrets.",
      status: "needs_validation",
      evidence: [{ path: "app/Foo.java", line_start: 10, line_end: 12 }],
    }],
    null,
    { tools: false },
  );
  assert.match(prompt, /"downgraded"/);
  assert.match(prompt, /Impact does not determine whether the code fact is true/);
  assert.match(prompt, /retry jitter/);
  assert.match(prompt, /Do not use false_positive merely because the impact is low/);
  assert.match(prompt, /"severity": "low \| medium"/);
});
