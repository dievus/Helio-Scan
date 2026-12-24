import test from "node:test";
import assert from "node:assert/strict";

import { publicSummary } from "../src/store.js";

function finding(id, severity, title = "Finding", line = 1) {
  return { id, severity, title, evidence: [{ path: "src/app.js", line_start: line }] };
}

test("dashboard counts use the authoritative review counts", () => {
  const review = {
    id: "review-1",
    status: "completed",
    counts: { critical: 1, high: 19, medium: 0, low: 0 },
    partial: {
      live_findings: [
        finding("CR-01", "critical", "Critical live"),
        finding("CR-02", "critical", "Duplicate live"),
        ...Array.from({ length: 241 }, (_, index) => finding(`HI-${index}`, "high", `High live ${index}`)),
      ],
    },
    findings_preview: [
      finding("CR-01", "critical", "Critical preview"),
      ...Array.from({ length: 19 }, (_, index) => finding(`HI-${index}`, "high", `High preview ${index}`)),
    ],
  };

  const summary = publicSummary(review);
  assert.deepEqual(summary.finding_counts, { total: 20, critical: 1, high: 19, medium: 0, low: 0 });
});

test("in-progress counts dedupe live findings that also appear in the preview", () => {
  const review = {
    id: "review-2",
    status: "running",
    counts: null,
    partial: {
      live_findings: [
        finding("HI-01", "high", "Same finding"),
        finding("ME-01", "medium", "Different finding", 9),
      ],
    },
    findings_preview: [
      finding("HI-01", "high", "Same finding"),
    ],
  };

  const summary = publicSummary(review);
  assert.deepEqual(summary.finding_counts, { total: 2, critical: 0, high: 1, medium: 1, low: 0 });
});

test("dismissed and accepted findings are not counted", () => {
  const review = {
    id: "review-3",
    status: "running",
    counts: null,
    partial: {
      live_findings: [
        finding("HI-01", "high", "Active"),
        { ...finding("HI-02", "high", "Dismissed"), false_positive: true },
        { ...finding("ME-01", "medium", "Accepted"), status: "accepted" },
      ],
    },
  };

  const summary = publicSummary(review);
  assert.deepEqual(summary.finding_counts, { total: 1, critical: 0, high: 1, medium: 0, low: 0 });
});

test("summaries omit large attack path payloads used only by the review workspace", () => {
  const review = {
    id: "review-4",
    status: "completed",
    attack_paths: [{ id: "path-1", steps: Array.from({ length: 1000 }, (_, index) => ({ step: index })) }],
    attack_paths_graph: { nodes: Array.from({ length: 1000 }, (_, index) => ({ id: index })) },
    attack_paths_model: { paths: ["large"] },
    attack_paths_warning: "partial",
    attack_paths_generated_at: "2026-12-31T00:00:00.000Z",
  };
  const summary = publicSummary(review);
  assert.equal("attack_paths" in summary, false);
  assert.equal("attack_paths_graph" in summary, false);
  assert.equal("attack_paths_model" in summary, false);
  assert.equal(summary.attack_paths_warning, "partial");
  assert.equal(summary.attack_paths_generated_at, "2026-12-31T00:00:00.000Z");
});
