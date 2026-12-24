import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fingerprintFinding, normalizeFeedbackInput, similarFindings } from "../src/feedback.js";

test("fingerprints are stable across line shifts and ids", () => {
  const base = {
    id: "HI-01",
    title: "SQL injection",
    category: "security",
    evidence: [{ path: "server/app.js", line_start: 10, excerpt: "db.query('SELECT * FROM users WHERE id = ' + req.query.id)" }],
  };
  const moved = { ...base, id: "HI-99", evidence: [{ ...base.evidence[0], line_start: 99 }] };
  assert.equal(fingerprintFinding(base), fingerprintFinding(moved));
  assert.notEqual(fingerprintFinding(base), fingerprintFinding({ ...base, evidence: [{ ...base.evidence[0], excerpt: "const id = 1" }] }));
});

test("similar findings rank same-rule and same-file candidates", () => {
  const finding = {
    id: "A",
    title: "SQL injection in user lookup",
    category: "security",
    cwe: "CWE-89",
    evidence: [{ path: "server/users.js", excerpt: "db.query(req.query.id)" }],
  };
  const similar = similarFindings(finding, [
    finding,
    { id: "B", title: "SQL injection in user lookup", category: "security", cwe: "CWE-89", evidence: [{ path: "server/users.js", excerpt: "db.query(req.query.name)" }] },
    { id: "C", title: "Missing cookie flag", category: "security", evidence: [{ path: "server/cookies.js", excerpt: "res.cookie('a','b')" }] },
  ]);
  assert.equal(similar[0].id, "B");
  assert.ok(similar[0].score >= 5);
});

test("false positives require a reason code", () => {
  assert.throws(() => normalizeFeedbackInput({ disposition: "false_positive" }), /reason code/i);
  assert.equal(normalizeFeedbackInput({ disposition: "false_positive", reason_code: "sanitizer" }).reason_code, "sanitizer");
});

test("records feedback, suppression, and summary without PostgreSQL", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "feedback-test-"));
  try {
    const moduleUrl = new URL("../src/feedback.js", import.meta.url).href;
    const script = `
      import { recordFindingFeedback, getFindingFeedback, feedbackSummary, listSuppressions, applyFindingSuppressions } from ${JSON.stringify(moduleUrl)};
      const review = { id: "r1", org_id: "o1", project_id: "p1" };
      const finding = {
        id: "F1", title: "SQL injection", category: "security", severity: "high",
        evidence: [{ path: "server/app.js", excerpt: "db.query(req.query.q)" }],
        dynamic_validation: { status: "confirmed" },
      };
      const outcome = recordFindingFeedback({
        review, finding, user: { id: "u1", name: "Tester" },
        body: { disposition: "false_positive", reason_code: "sanitizer", scope: "project", confidence: "high", note: "parameterized query" },
      });
      const later = applyFindingSuppressions([finding], { orgId: "o1", projectId: "p1", reviewId: "r2" });
      console.log(JSON.stringify({
        outcome,
        loaded: getFindingFeedback("r1", "F1"),
        summary: feedbackSummary({ reviewId: "r1" }),
        suppressions: listSuppressions({ reviewId: "r1" }),
        laterDropped: later.dropped,
        laterKept: later.findings.length,
      }));
    `;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
      env: { ...process.env, DATA_DIR: dataDir, DATABASE_URL: "", SETUP_TOKEN: "" },
      encoding: "utf8",
    });
    assert.equal(child.status, 0, child.stderr);
    const result = JSON.parse(child.stdout.trim());
    assert.equal(result.loaded.disposition, "false_positive");
    assert.equal(result.summary.total, 1);
    assert.equal(result.summary.by_disposition.false_positive, 1);
    assert.equal(result.suppressions.length, 1);
    assert.equal(result.suppressions[0].scope, "project");
    assert.equal(result.laterDropped, 1);
    assert.equal(result.laterKept, 0);
    assert.ok(fs.existsSync(path.join(dataDir, "feedback.json")));
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
test("does not treat generic APK metadata as similar findings", () => {
  const first = {
    id: "HI-01",
    title: "Exported activity is reachable without permission",
    category: "security",
    evidence: [{ path: "base.apk", excerpt: "exported=true" }],
  };
  const second = {
    id: "HI-02",
    title: "Exported service is reachable without permission",
    category: "security",
    evidence: [{ path: "base.apk", excerpt: "exported=true" }],
  };
  assert.deepEqual(similarFindings(first, [first, second]), []);
});

test("project and rule suppressions drop matching findings on later reviews", async () => {
  const { applyFindingSuppressions, fingerprintFinding, findingIsSuppressed, ruleIdForFinding } = await import("../src/feedback.js");
  const finding = {
    id: "F1",
    title: "SQL injection",
    category: "security",
    rule_id: "det.app.sql_concat",
    evidence: [{ path: "server/app.js", excerpt: "db.query(req.query.q)" }],
  };
  const fingerprint = fingerprintFinding(finding);
  const ruleId = ruleIdForFinding(finding);
  assert.equal(
    findingIsSuppressed(finding, [{ scope: "project", fingerprint, project_id: "p1", rule_id: ruleId }], { projectId: "p1" }),
    true,
  );
  assert.equal(
    findingIsSuppressed(finding, [{ scope: "project", fingerprint, project_id: "p1", rule_id: ruleId }], { projectId: "p2" }),
    false,
  );
  assert.equal(
    findingIsSuppressed(finding, [{ scope: "rule", rule_id: ruleId, project_id: "p1" }], { projectId: "p1" }),
    true,
  );
  assert.equal(
    findingIsSuppressed(finding, [{ scope: "instance", fingerprint, review_id: "r-old", rule_id: ruleId }], { reviewId: "r-new" }),
    false,
  );
  const applied = applyFindingSuppressions(
    [finding, { ...finding, id: "F2", title: "Other", rule_id: "other", evidence: [{ path: "x.js", excerpt: "noop" }] }],
    { orgId: "o1", projectId: "p1", reviewId: "r2" },
  );
  // Without a backing store the helper loads none; exercise matching via findingIsSuppressed above.
  assert.equal(applied.dropped, 0);
  assert.equal(applied.findings.length, 2);
});
