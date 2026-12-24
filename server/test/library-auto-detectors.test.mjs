import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

import { paths } from "../src/config.js";
import { databaseEnabled, querySync } from "../src/db/index.js";
import { syncOccurrenceValidation } from "../src/library.js";
import { activeDetectorFindings, autoSyncLibraryDetector } from "../src/library-detectors.js";

test("validated library classes activate checks automatically and retire when invalidated", async (t) => {
  if (!databaseEnabled()) {
    t.skip("DATABASE_URL is not configured");
    return;
  }

  const suffix = crypto.randomUUID().slice(0, 8);
  const reviewId = `smoke-auto-detector-${crypto.randomUUID()}`;
  const libraryId = crypto.randomUUID();
  const detectorOrg = "";
  const context = { apk: { manifest_xml: "<application android:debuggable=\"true\" />", components: {} } };
  const reviewPath = path.join(paths.reviews, reviewId);

  querySync(
    `INSERT INTO finding_library
       (id, org_id, class_key, family, title, severity, status, occurrences_count, reviews_count, validated_count)
     VALUES ($1,$2,$3,'android.debuggable','Debuggable build smoke','high','validated',1,1,1)`,
    [libraryId, detectorOrg, `smoke-auto-${suffix}`],
  );
  querySync(
    `INSERT INTO finding_library_occurrences
       (id, library_id, org_id, project_id, review_id, finding_id, fingerprint, provenance, rule_id,
        validation, severity, title, path, line_start, evidence, project_name, app_name, package_label)
     VALUES ($1,$2,'','proj',$3,'FN-01','fp_smoke_auto','ai',null,
             'validated','high','Debuggable build smoke','AndroidManifest.xml',1,'{}'::jsonb,
             'Smoke Project','Smoke App','com.smoke.app')`,
    [crypto.randomUUID(), libraryId, reviewId],
  );
  fs.mkdirSync(reviewPath, { recursive: true });
  fs.writeFileSync(path.join(reviewPath, "context.json"), `${JSON.stringify(context)}\n`, "utf8");

  try {
    const synced = autoSyncLibraryDetector(libraryId);
    assert.equal(synced?.status, "active");
    assert.equal(synced?.approved_by, "automatic");

    const findings = activeDetectorFindings({ context, reviewDir: reviewPath, orgId: detectorOrg });
    assert.ok(findings.some((finding) => finding.library_id === libraryId));

    syncOccurrenceValidation({ reviewId, findingId: "FN-01", disposition: "false_positive" });
    const cls = querySync("SELECT status FROM finding_library WHERE id = $1", [libraryId]).rows[0];
    assert.equal(cls?.status, "observed");
    const retired = querySync("SELECT status FROM finding_library_detectors WHERE library_id = $1 ORDER BY updated_at DESC LIMIT 1", [libraryId]).rows[0];
    assert.equal(retired?.status, "retired");
  } finally {
    fs.rmSync(reviewPath, { recursive: true, force: true });
    querySync("DELETE FROM finding_library_detectors WHERE library_id = $1", [libraryId]);
    querySync("DELETE FROM finding_library_occurrences WHERE library_id = $1", [libraryId]);
    querySync("DELETE FROM finding_library WHERE id = $1", [libraryId]);
  }
});
