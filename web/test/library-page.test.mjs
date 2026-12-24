import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const libraryPage = fs.readFileSync(path.join(here, "../src/LibraryPage.jsx"), "utf8");
const apiSource = fs.readFileSync(path.join(here, "../src/api.js"), "utf8");

test("Library page is read-only and does not expose manual rule promotion", () => {
  assert.doesNotMatch(libraryPage, /DetectorPipeline|Promote|Test past|Enable|Retire|Rebuild from reports/);
  assert.match(libraryPage, /Learned automatically from completed scans/);
  assert.equal(fs.existsSync(path.join(here, "../src/DetectorPipeline.jsx")), false);
});

test("Library API client has no promotion or rebuild mutations", () => {
  assert.doesNotMatch(apiSource, /\/api\/library\/(?:rules|detectors|candidates|backfill)/);
  assert.doesNotMatch(apiSource, /getLibraryDetectors|getLibraryCandidates|draftLibraryDetector|shadowLibraryDetector|setLibraryDetectorStatus|rebuildLibrary/);
});
