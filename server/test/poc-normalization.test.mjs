import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-poc-normalize-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-poc-normalize-ws-"));

const { normalizeProofOfConceptFields, restoreSastFindings } = await import("../src/review/report.js");

test("fills missing PoC validator fields", () => {
  const document = { findings: [{ title: "AWS Access Key ID Value detected.", confidence: "high", proof_of_concept: { type: "manual", title: "Validate AWS key" } }] };
  normalizeProofOfConceptFields(document);
  const poc = document.findings[0].proof_of_concept;
  assert.equal(poc.safety, "read_only");
  assert.equal(poc.status, "ready_for_manual_validation");
  assert.equal(poc.confidence, "high");
});

test("restores a SAST source finding that a later merge dropped", () => {
  const document = { findings: [{ id: "FN-02", title: "AWS Access Key ID Value detected.", evidence: [{ path: "CloudServicesActivity.java", line_start: 5 }] }] };
  const context = { sast: { findings: [
    { title: "AWS Access Key ID Value detected.", evidence: [{ path: "CloudServicesActivity.java", line_start: 5 }] },
    { title: "Detected MD5 hash algorithm", severity: "medium", evidence: [{ path: "AccessControlIssue1Activity.java", line_start: 21 }] },
  ] } };
  assert.equal(restoreSastFindings(document, context), 1);
  assert.ok(document.findings.some((finding) => /MD5/.test(finding.title)));
});

test("drops synthetic placeholder PoCs from stored documents", () => {
  const document = { findings: [
    { title: "SQL statement uses a non-literal query argument", proof_of_concept: {
      type: "manual", synthetic: true, title: "Validate: SQL statement uses a non-literal query argument", code: "grep -RIn -E 'rawQuery|execSQL' .",
      notes: ["Generated deterministically from static evidence; no runner execution is offered."],
    } },
    { title: "Legacy placeholder", proof_of_concept: {
      type: "manual", title: "Validate: Legacy placeholder", code: "grep -RIn foo .",
      notes: ["Generated deterministically from static evidence; no runner execution is offered."],
    } },
    { title: "Real manual validation", proof_of_concept: {
      type: "manual", title: "Verify exported provider", code: "adb shell content query --uri content://com.example.provider/items",
      notes: ["Generated from static evidence."],
    } },
  ] };
  normalizeProofOfConceptFields(document);
  assert.equal(document.findings[0].proof_of_concept, undefined);
  assert.equal(document.findings[1].proof_of_concept, undefined);
  assert.equal(document.findings[2].proof_of_concept.title, "Verify exported provider");
});
