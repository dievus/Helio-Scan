import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-helper-hints-"));
process.env.DATA_DIR = dataDir;
process.env.DATABASE_URL = "";
const reviewId = "review-hints";
const sources = path.join(dataDir, "reviews", reviewId, "_decompiled", "sources", "com", "example", "app");
fs.mkdirSync(sources, { recursive: true });
fs.writeFileSync(path.join(sources, "KeyService.java"), "class KeyService { String k(){ getSharedPreferences(\"lab_prefs\",0); String s = \"device_key_frontdoor\"; String g = \"device_key_garage\"; String v = \"device_key_vault\"; return s; } }");
fs.writeFileSync(path.join(sources, "LabProvider.java"), "class LabProvider { static { UriMatcher m = new UriMatcher(-1); m.addURI(\"com.example.app.provider\", \"accounts\", 1); } }");

const { helperSpecFromFinding } = await import("../src/dynamic/helper-apk.js");

const context = {
  review_id: reviewId,
  apk: {
    package: "com.example.app",
    target_sdk: 34,
    components: {
      services: [{ name: "com.example.app.KeyService", exported: true }],
      providers: [{ name: "com.example.app.LabProvider", exported: true, authorities: ["com.example.app.provider"] }],
    },
  },
};

test("service helper derives multiple probe keys from review source", () => {
  const finding = {
    id: "FN-26",
    title: "Exported service KeyService is bindable by other apps",
    impact: "The exported service is bindable by other apps.",
    component: { kind: "service", name: "com.example.app.KeyService" },
    evidence: [{ excerpt: '<service android:name=".KeyService" android:exported="true" />', claim: "Exported." }],
    proof_of_concept: { type: "adb", code: "adb shell am startservice -n com.example.app/.KeyService", steps: [] },
  };
  const spec = helperSpecFromFinding(finding, context);
  assert.ok(spec);
  assert.equal(spec.operation, "probe_service");
  const keys = JSON.parse(spec.extras.probe_keys);
  assert.ok(keys.includes("frontdoor"));
  assert.ok(keys.includes("garage"));
  assert.ok(keys.includes("vault"));
});

test("provider helper resolves an addURI path instead of querying the bare authority root", () => {
  const finding = {
    id: "FN-41",
    title: "Exported content provider grants URI permissions",
    impact: "The exported provider com.example.app.LabProvider grants URI permissions.",
    evidence: [{ excerpt: '<provider android:name="com.example.app.LabProvider" android:authorities="com.example.app.provider" android:exported="true" />', claim: "Provider is exported." }],
    proof_of_concept: {
      type: "adb",
      code: "adb shell content query --uri content://com.example.app.provider/",
      steps: [],
      request: { commands: [{ argv: ["shell", "content", "query", "--uri", "content://com.example.app.provider/"] }] },
    },
  };
  const spec = helperSpecFromFinding(finding, context);
  assert.ok(spec);
  assert.equal(spec.operation, "query_provider");
  assert.equal(spec.data, "content://com.example.app.provider/accounts");
});
