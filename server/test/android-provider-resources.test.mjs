import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-resources-"));
const workspacesDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-workspaces-"));
process.env.DATA_DIR = dataDir;
process.env.WORKSPACES_DIR = workspacesDir;

const reviewId = "resource-test";
const reviewRoot = path.join(dataDir, "reviews", reviewId);
const javaRoot = path.join(reviewRoot, "_decompiled", "sources", "com", "sample", "mobile");
const resourceRoot = path.join(reviewRoot, "_apktool", "res", "values");
fs.mkdirSync(javaRoot, { recursive: true });
fs.mkdirSync(resourceRoot, { recursive: true });

fs.writeFileSync(path.join(resourceRoot, "strings.xml"), `<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">Sample</string>
    <string name="lab_admin_token">SAMPLE-ADMIN-TOKEN-c4f1e8a29b7d</string>
    <string name="lab_api_base">http://host.docker.internal:8099</string>
    <string name="lab_api_key">SAMPLE-API-KEY-7f3c9a1e4b6d8f02</string>
    <string name="lab_crypto_key">0123456789abcdef</string>
</resources>
`);

fs.writeFileSync(path.join(javaRoot, "LabProvider.java"), `package com.sample.mobile;
public class LabProvider extends android.content.ContentProvider {
    private static final java.lang.String AUTHORITY = "com.sample.mobile.provider";
    static { MATCHER.addURI(AUTHORITY, "notes", 1); }
    public android.database.Cursor query(android.net.Uri uri, java.lang.String[] p, java.lang.String str, java.lang.String[] a, java.lang.String s) {
        return this.db.getReadableDatabase().rawQuery("SELECT id, owner, title, body FROM notes WHERE title LIKE '%" + (str == null ? "" : str) + "%'", null);
    }
}
`);

fs.writeFileSync(path.join(javaRoot, "NotesActivity.java"), `package com.sample.mobile;
public class NotesActivity extends android.app.Activity {
    void open() { startActivity(new android.content.Intent("android.intent.action.VIEW", android.net.Uri.parse("sample://open?url=" + com.sample.mobile.ApiClient.base() + "/lab/bridge"))); }
}
`);

fs.writeFileSync(path.join(javaRoot, "DeepLinkActivity.java"), `package com.sample.mobile;
public class DeepLinkActivity extends android.app.Activity {
    void open() {
        android.net.Uri data = getIntent().getData();
        java.lang.String url = data.getQueryParameter("url");
        android.webkit.WebView webView = new android.webkit.WebView(this);
        webView.loadUrl(url);
    }
}
`);

const context = {
  review_id: reviewId,
  apk: {
    package: "com.sample.mobile",
    components: {
      activities: [
        {
          name: "com.sample.mobile.DeepLinkActivity",
          exported: true,
          intent_filters: [{
            actions: ["android.intent.action.VIEW"],
            data: [{ scheme: "sample", host: "open" }],
          }],
        },
      ],
      services: [],
      receivers: [],
      providers: [{
        name: "com.sample.mobile.LabProvider",
        exported: true,
        authorities: ["com.sample.mobile.provider"],
      }],
    },
    dex: { api_hits: { webview_javascript: true, javascript_interface: true, raw_sql: true }, secret_hits: [] },
  },
};

const { collectResourceSecretHits, mergeResourceSecretHits } = await import("../src/review/apk-secrets.js");
const { buildAndroidSuite } = await import("../src/dynamic/android-suite.js");

test("collects API key, admin token, and crypto key from decoded resources", () => {
  const hits = collectResourceSecretHits(reviewId);
  assert.equal(hits.length, 3);
  assert.deepEqual(hits.map((hit) => hit.type).sort(), ["api-key", "crypto-key", "token"]);
  assert.ok(hits.every((hit) => hit.source === "res/values/strings.xml:" + hit.line));
  assert.ok(hits.every((hit) => hit.value && hit.fingerprint));
});

test("merges resource hits without duplicating fingerprints", () => {
  const apk = { dex: { secret_hits: [] } };
  mergeResourceSecretHits(apk, reviewId);
  mergeResourceSecretHits(apk, reviewId);
  assert.equal(apk.dex.secret_hits.length, 3);
});

test("provider hints resolve addURI(AUTHORITY, path) and use a LIKE-safe payload", () => {
  const plan = buildAndroidSuite({
    context,
    requested: ["injection", "components", "deep_links", "webview"],
    allowStateChanging: true,
    findings: [],
    review: { id: reviewId, filename: "sample-debug.apk" },
  });
  const injection = plan.modules.find((module) => module.id === "injection");
  const data = injection.commands.find((command) => /static-data$/.test(command.id || ""));
  assert.ok(data, "static-data probe should be generated");
  assert.match(data.argv.join(" "), /content:\/\/com\.sample\.mobile\.provider\/notes/);
  assert.match(data.argv.join(" "), /x' UNION SELECT id,owner,title,body FROM notes--/);

  const components = plan.modules.find((module) => module.id === "components");
  assert.ok(components.commands.some((command) => /provider-path:.*:notes$/.test(command.id || "")));

  const webview = plan.modules.find((module) => module.id === "webview");
  assert.ok(webview.pre_commands?.[0]?.argv?.join(" ").includes("sample://open?url="));
  assert.ok(webview.pre_commands[0].argv.join(" ").includes("lab%2Fbridge"));
});
