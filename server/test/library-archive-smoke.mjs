import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import { archiveReviewFindings, getLibraryClass } from "../src/library.js";
import { databaseEnabled, querySync, safeJsonStringify } from "../src/db/index.js";

test("archiveReviewFindings scrubs evidence and keeps the class", async (t) => {
  if (!databaseEnabled()) {
    t.skip("DATABASE_URL is not configured");
    return;
  }

  const reviewId = `smoke-archive-${crypto.randomUUID()}`;
  const libraryId = crypto.randomUUID();
  const occId = crypto.randomUUID();
  const classKey = `smoke-${crypto.randomUUID().slice(0, 8)}`;

  querySync(
    `INSERT INTO finding_library
       (id, org_id, class_key, family, title, severity, status, occurrences_count, reviews_count)
     VALUES ($1,'',$2,'android','Smoke exported component','high','observed',1,1)`,
    [libraryId, classKey],
  );
  querySync(
    `INSERT INTO finding_library_occurrences
       (id, library_id, org_id, project_id, review_id, finding_id, fingerprint, provenance, rule_id,
        validation, severity, title, path, line_start, evidence, project_name, app_name, package_label)
     VALUES ($1,$2,'org','proj',$3,'FN-01','fp_smoke','deterministic',null,
             'validated','high','Smoke exported component','AndroidManifest.xml',12,$4::jsonb,
             'Smoke Project','Smoke App','com.smoke.app')`,
    [occId, libraryId, reviewId, safeJsonStringify({ excerpt: "android:exported=true secret=should-go" })],
  );

  try {
    const before = querySync("SELECT evidence, source_gone_at FROM finding_library_occurrences WHERE id = $1", [occId]).rows[0];
    assert.equal(before.evidence.excerpt, "android:exported=true secret=should-go");
    assert.equal(before.source_gone_at, null);

    const archived = archiveReviewFindings(reviewId, {
      review: { project: "Smoke Project", app_name: "Smoke App", filename: "smoke.apk" },
    });
    assert.equal(archived, 1);

    const after = querySync(
      "SELECT evidence, source_gone_at, project_name, app_name, path, title FROM finding_library_occurrences WHERE id = $1",
      [occId],
    ).rows[0];
    assert.equal(after.evidence.redacted, true);
    assert.equal(after.evidence.excerpt, undefined);
    assert.ok(after.source_gone_at);
    assert.equal(after.project_name, "Smoke Project");
    assert.equal(after.path, "AndroidManifest.xml");
    assert.equal(after.title, "Smoke exported component");

    const classStill = querySync("SELECT id FROM finding_library WHERE id = $1", [libraryId]).rows[0];
    assert.ok(classStill);

    const detail = getLibraryClass(libraryId);
    const occ = detail.occurrences.find((row) => row.id === occId);
    assert.equal(occ.source_gone, true);
    assert.ok(occ.project === "Smoke Project" || occ.project === "Deleted project");
  } finally {
    querySync("DELETE FROM finding_library_occurrences WHERE id = $1", [occId]);
    querySync("DELETE FROM finding_library WHERE id = $1", [libraryId]);
  }
});
