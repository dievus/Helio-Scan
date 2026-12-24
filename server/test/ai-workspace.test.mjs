import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-ai-ws-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-ai-ws-data-"));

const { buildAiWorkspace } = await import("../src/secrets/workspace.js");
const { seedApkAiWorkspace, seedApkEvidenceFiles } = await import("../src/secrets/workspace.js");
const { createSecretIndex } = await import("../src/secrets/firewall.js");
const { fingerprintSecret } = await import("../src/secrets/detector.js");

test("AI workspace omits sensitive files and redacts detected secrets", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-ai-repo-"));
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-ai-work-"));
  const raw = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  fs.writeFileSync(path.join(repo, "app.js"), `const key = "${raw}";\n`);
  fs.writeFileSync(path.join(repo, ".env"), `AWS_ACCESS_KEY_ID=${raw}\n`);
  fs.writeFileSync(path.join(repo, `${raw}.js`), "const x = 1;\n");
  const index = createSecretIndex({
    reviewId: "test",
    hits: [{ kind: "aws-access-key", value: raw, fingerprint: fingerprintSecret("aws-access-key", raw), preview: "AKIA************MPLE" }],
  });
  const result = buildAiWorkspace({ repo, workspaceRoot: workspace, index });
  assert.ok(result.copied >= 1);
  const app = fs.readFileSync(path.join(result.aiRepo, "app.js"), "utf8");
  assert.equal(app.includes(raw), false);
  const env = fs.readFileSync(path.join(result.aiRepo, ".env"), "utf8");
  assert.match(env, /sensitive artifact omitted/);
  assert.equal(env.includes(raw), false);
  const entries = fs.readdirSync(result.aiRepo, { recursive: true });
  assert.equal(entries.some((entry) => String(entry).includes(raw)), false);
});

test("seeds decoded APK facts into an otherwise empty AI workspace", () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-ai-apk-"));
  const repo = path.join(workspace, "repo");
  const aiRepo = path.join(workspace, "ai-workspace");
  const evidenceDir = path.join(repo, ".review-evidence");
  const reviewDir = path.join(workspace, "review");
  fs.mkdirSync(evidenceDir, { recursive: true });
  fs.mkdirSync(path.join(reviewDir, "_apktool-resources", "res", "values"), { recursive: true });
  fs.writeFileSync(path.join(evidenceDir, "dex-strings.txt"), "Landroid/content/ContactsContract;\n");
  fs.writeFileSync(path.join(evidenceDir, "apk-assessment.txt"), "contacts_read=true\n");
  const raw = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  fs.writeFileSync(
    path.join(reviewDir, "_apktool-resources", "res", "values", "strings.xml"),
    `<resources><string name="lab_api_key">${raw}</string></resources>\n`,
  );
  const context = {
    apk: {
      package: "com.example.app",
      manifest_xml: `<manifest package="com.example.app"><application><activity android:name=".MainActivity" android:exported="true"/></application><meta-data android:value="${raw}"/></manifest>`,
      permissions: ["android.permission.READ_CONTACTS"],
      components: { activities: [{ name: ".MainActivity", exported: true, permission: null }] },
      dex: {
        files: 2,
        strings_scanned: 1000,
        api_hits: { contacts_read: true },
        urls: [],
        secret_hits: [{ kind: "api-key", path: "res/values/strings.xml", line: 7, preview: "AKIA************MPLE", confidence: "high" }],
      },
      flags: {},
    },
  };
  const index = createSecretIndex({
    reviewId: "test",
    hits: [{ kind: "aws-access-key", value: raw, fingerprint: fingerprintSecret("aws-access-key", raw), preview: "AKIA************MPLE" }],
  });
  const result = seedApkAiWorkspace({ aiRepo, context, index, evidenceDir, reviewDir });
  assert.equal(result.files, 6);
  const manifest = fs.readFileSync(path.join(aiRepo, "apk-facts", "AndroidManifest.xml"), "utf8");
  assert.match(manifest, /android:exported="true"/);
  assert.equal(manifest.includes(raw), false);
  const facts = JSON.parse(fs.readFileSync(path.join(aiRepo, "apk-facts", "apk-facts.json"), "utf8"));
  assert.equal(facts.package, "com.example.app");
  assert.deepEqual(facts.permissions, ["android.permission.READ_CONTACTS"]);
  assert.equal(facts.dex.api_hits.contacts_read, true);
  assert.equal(fs.readFileSync(path.join(aiRepo, "apk-facts", "dex-strings.txt"), "utf8").includes("ContactsContract"), true);
  const secretHits = fs.readFileSync(path.join(aiRepo, "apk-facts", "secret-hits.txt"), "utf8");
  assert.match(secretHits, /res\/values\/strings\.xml:7/);
  assert.equal(secretHits.includes(raw), false);
  const strings = fs.readFileSync(path.join(aiRepo, "apk-facts", "res", "values", "strings.xml"), "utf8");
  assert.equal(strings.includes(raw), false);
  assert.match(strings, /REDACTED/);

  // Heuristic pseudo-mapping is a scanner-generated navigation artifact, not
  // shipped app evidence, so it must not be exposed to the AI workspace.
  fs.mkdirSync(path.join(reviewDir, "_decompiled", "unmangled"), { recursive: true });
  fs.writeFileSync(
    path.join(reviewDir, "_decompiled", "unmangled", "report.md"),
    `# APK pseudo-mapping report\nSample value ${raw}\n`,
  );
  fs.writeFileSync(
    path.join(reviewDir, "_decompiled", "unmangled", "pseudo_mapping.json"),
    JSON.stringify({ disclaimer: "inferred names only", mappings: { classes: [] } }),
  );
  const withPseudo = seedApkAiWorkspace({ aiRepo, context, index, evidenceDir, reviewDir });
  assert.equal(withPseudo.files, 6);
  assert.equal(fs.existsSync(path.join(aiRepo, "apk-facts", "unmangled-report.md")), false);
  assert.equal(fs.existsSync(path.join(aiRepo, "apk-facts", "pseudo-mapping.json")), false);
});

test("APK workspace seeds every high-value source and evidence-cited low-value files", () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-ai-apk-values-"));
  const aiRepo = path.join(workspace, "ai-workspace");
  const reviewDir = path.join(workspace, "review");
  const sourceDir = path.join(reviewDir, "_decompiled", "sources", "defpackage");
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, "HighRisk.java"), "class HighRisk { void q(SQLiteDatabase db, String sql) { db.rawQuery(sql, null); } }\n");
  fs.writeFileSync(path.join(sourceDir, "LowRisk.java"), "class LowRisk { int value() { return 1; } }\n");
  const context = { apk: { package: "com.example.app", manifest_xml: "<manifest />", components: {} } };
  const index = createSecretIndex({ reviewId: "test", hits: [] });
  const seeded = seedApkAiWorkspace({ aiRepo, context, index, reviewDir });
  assert.equal(fs.existsSync(path.join(aiRepo, "_decompiled", "sources", "defpackage", "HighRisk.java")), true);
  assert.equal(fs.existsSync(path.join(aiRepo, "_decompiled", "sources", "defpackage", "LowRisk.java")), false);
  assert.ok(seeded.files >= 3);

  // A finding may cite a low-value helper or use the older `_decompiled/<path>`
  // form; validation still needs that exact file in the workspace.
  const cited = seedApkEvidenceFiles({
    aiRepo,
    reviewDir,
    paths: ["_decompiled/defpackage/LowRisk.java"],
    index,
  });
  assert.equal(cited.files, 1);
  assert.equal(fs.existsSync(path.join(aiRepo, "_decompiled", "sources", "defpackage", "LowRisk.java")), true);
});

test("does not seed APK facts for a source-only review", () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-ai-src-"));
  const aiRepo = path.join(workspace, "ai-workspace");
  fs.mkdirSync(aiRepo, { recursive: true });
  const result = seedApkAiWorkspace({ aiRepo, context: { apk: null } });
  assert.equal(result.files, 0);
  assert.equal(fs.existsSync(path.join(aiRepo, "apk-facts")), false);
});
