import assert from "node:assert/strict";
import test from "node:test";

import {
  ARCHIVED_EVIDENCE,
  scrubOccurrenceEvidence,
} from "../src/library.js";

test("scrubOccurrenceEvidence always returns a redacted stub", () => {
  assert.deepEqual(scrubOccurrenceEvidence({ excerpt: "secret=abc", path: "a.java" }), ARCHIVED_EVIDENCE);
  assert.deepEqual(scrubOccurrenceEvidence(null), ARCHIVED_EVIDENCE);
  assert.deepEqual(scrubOccurrenceEvidence(ARCHIVED_EVIDENCE), ARCHIVED_EVIDENCE);
  assert.equal(scrubOccurrenceEvidence({ excerpt: "x" }).redacted, true);
  assert.equal(Object.prototype.hasOwnProperty.call(scrubOccurrenceEvidence({ excerpt: "x" }), "excerpt"), false);
});

test("archiveReviewFindings is exported and no-ops without a database", async () => {
  const { archiveReviewFindings, removeReviewFindings } = await import("../src/library.js");
  assert.equal(typeof archiveReviewFindings, "function");
  assert.equal(typeof removeReviewFindings, "function");
  // Without DATABASE_URL the helpers must not throw.
  assert.equal(archiveReviewFindings(""), 0);
  assert.equal(archiveReviewFindings(null), 0);
  assert.equal(removeReviewFindings(""), 0);
});
