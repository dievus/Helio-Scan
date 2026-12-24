import test from "node:test";
import assert from "node:assert/strict";
import { isEvidenceBasedFinding } from "../src/review/evidence.js";

test("an AI action sentence repeated as impact and recommendation is not a finding", () => {
  assert.equal(isEvidenceBasedFinding({
    title: "Fix exported components to prevent unauthorized access.",
    impact: "Fix exported components to prevent unauthorized access.",
    recommendation: "Fix exported components to prevent unauthorized access.",
    source: "llm",
    evidence: [{ path: "apk-facts/AndroidManifest.xml" }],
  }), false);
});

test("a normal evidence-backed finding is listed", () => {
  assert.equal(isEvidenceBasedFinding({
    title: "Exported receiver accepts external broadcasts",
    impact: "Any app can trigger the receiver.",
    recommendation: "Require a signature permission.",
    evidence: [{ path: "AndroidManifest.xml" }],
  }), true);
});

test("baseline and false-positive findings stay out of the active list", () => {
  assert.equal(isEvidenceBasedFinding({ title: "Baseline", baseline: true }), false);
  assert.equal(isEvidenceBasedFinding({ title: "Rejected", false_positive: true }), false);
});
