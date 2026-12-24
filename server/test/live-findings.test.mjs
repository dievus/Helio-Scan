import test from "node:test";
import assert from "node:assert/strict";

import { emitFindings, normalizeLlmFindingIds } from "../src/review/analyze.js";
import { mergeLiveFindings } from "../src/review/live-findings.js";

function finding(index) {
  return {
    severity: index % 2 ? "medium" : "high",
    category: "security",
    title: `Finding ${index}`,
    evidence: [{ path: "src/app.js", line_start: index }],
  };
}

test("emits every finding into the activity log as it is identified", () => {
  const events = [];
  emitFindings((event) => events.push(event), Array.from({ length: 302 }, (_, index) => finding(index + 1)), "Pre-scan");

  const findings = events.filter((event) => event.finding);
  const logged = findings.filter((event) => event.message);

  assert.equal(findings.length, 302);
  assert.equal(logged.length, 302);
  assert.equal(new Set(findings.map((event) => event.finding.id)).size, 302);
  assert.equal(events.filter((event) => event.level === "info").length, 0);
});

test("AI findings are logged without a 40-message cap", () => {
  const events = [];
  emitFindings((event) => events.push(event), Array.from({ length: 75 }, (_, index) => finding(index + 1)), "OpenCode");

  assert.equal(events.filter((event) => event.finding).length, 75);
  assert.equal(events.filter((event) => event.finding && event.message).length, 75);
});

test("dedupes discoveries across checkpoints when seen is shared", () => {
  const events = [];
  const seen = new Set();
  emitFindings((event) => events.push(event), [finding(1), finding(2)], "Agent", { seen });
  emitFindings((event) => events.push(event), [finding(2), finding(3)], "Agent", { seen });
  assert.equal(events.filter((event) => event.finding).length, 3);
  assert.deepEqual(
    events.filter((event) => event.finding).map((event) => event.finding.title),
    ["Finding 1", "Finding 2", "Finding 3"],
  );
});

test("normalizes AI finding identifiers to the report schema", () => {
  const document = {
    summary: { narrative: "SEC-01 and MED-01 are the main issues." },
    findings: [
      { id: "SEC-01", severity: "high", title: "One" },
      { id: "SEC-02", severity: "high", title: "Two" },
      { id: "MED-01", severity: "medium", title: "Three" },
      { id: "SEC-01", severity: "medium", title: "Duplicate" },
    ],
  };
  normalizeLlmFindingIds(document);
  assert.deepEqual(document.findings.map((finding) => finding.id), ["FN-01", "FN-02", "FN-03", "FN-04"]);
  assert.equal(document.summary.narrative, "FN-01 and FN-03 are the main issues.");
});

test("preserves valid AI identifiers and renumbers duplicates", () => {
  const document = {
    findings: [
      { id: "HI-01", severity: "high", title: "One" },
      { id: "HI-01", severity: "high", title: "Two" },
      { id: "LO-02", severity: "low", title: "Three" },
    ],
  };
  normalizeLlmFindingIds(document);
  assert.deepEqual(document.findings.map((finding) => finding.id), ["HI-01", "FN-01", "LO-02"]);
});

test("live findings use content keys so model ids cannot replace unrelated rows", () => {
  const current = [
    { id: "FN-01", title: "Deterministic finding", evidence: [{ path: "AndroidManifest.xml", line_start: 1 }] },
    { id: "FN-02", title: "Another deterministic finding", evidence: [{ path: "classes.dex", line_start: 1 }] },
  ];
  const merged = mergeLiveFindings(current, [
    { id: "FN-01", title: "OpenCode finding one", evidence: [{ path: "AndroidManifest.xml", line_start: 42 }] },
    { id: "FN-01", title: "OpenCode finding two", evidence: [{ path: "AndroidManifest.xml", line_start: 31 }] },
  ]);
  assert.deepEqual(merged.map((item) => item.title), [
    "Deterministic finding",
    "Another deterministic finding",
    "OpenCode finding one",
    "OpenCode finding two",
  ]);
});

test("live findings replace the same discovery instead of duplicating it", () => {
  const finding = { id: "FN-01", title: "Same finding", evidence: [{ path: "AndroidManifest.xml", line_start: 42 }] };
  const updated = { ...finding, id: "FN-09", impact: "Updated impact" };
  const merged = mergeLiveFindings([finding], updated);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].impact, "Updated impact");
});

test("keeps live IDs stable and unique across separate incremental batches", () => {
  const events = [];
  const seen = new Set();
  emitFindings((event) => events.push(event), [finding(1)], "Deterministic", { seen });
  emitFindings((event) => events.push(event), [finding(2)], "Deterministic", { seen });
  const ids = events.filter((event) => event.finding).map((event) => event.finding.id);
  assert.equal(ids.length, 2);
  assert.equal(new Set(ids).size, 2);
  assert.ok(ids.every((id) => id.startsWith("PRE-")));
});
