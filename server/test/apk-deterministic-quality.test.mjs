import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { markBaselineFindings } from "../src/review/baseline.js";
import { apkFindings } from "../src/review/apk.js";
import {
  apkPromotedFindings,
  dedupeApkInventoryAgainstPromotions,
  dedupeExportedComponentFindings,
} from "../src/review/apk-promote.js";
import { resolveScanSpeed } from "../src/scan-speed.js";
import { annotateRuleIds } from "../src/review/scan-rules.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const APK_ANALYZE = path.join(ROOT, "review-kit", "scripts", "apk-analyze.py");

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-apk-det-"));
  fs.mkdirSync(path.join(root, ".review-evidence"), { recursive: true });
  return root;
}

function apkContext(apiHits = {}, extras = {}) {
  return {
    apk: {
      format: "apk",
      package: "owasp.sat.agoat",
      app_name: "AndroGoat",
      version_name: "1.0",
      version_code: 1,
      min_sdk: "19",
      target_sdk: "28",
      permissions: [],
      components: {
        activities: [{
          name: "owasp.sat.agoat.DeepLinkActivity",
          exported: true,
          intent_filters: [{
            actions: ["android.intent.action.VIEW"],
            categories: ["android.intent.category.BROWSABLE"],
            deep_link: true,
            data: [{ scheme: "androgoat", host: "open", path: "/" }],
          }],
        }],
        services: [],
        receivers: [],
        providers: [],
      },
      flags: { debuggable: true, allow_backup: true },
      signing: { debug_certificate: true },
      native_libraries: [],
      dex: {
        files: 1,
        strings: 100,
        secret_hits: [],
        urls: [],
        api_hits: {
          trust_all_certificates: true,
          raw_sql: true,
          logging: true,
          javascript_interface: true,
          webview_javascript: true,
          world_readable_storage: true,
          ...apiHits,
        },
      },
      defenses: { packers: [], compilers: ["Kotlin"] },
      errors: [],
      ...extras,
    },
  };
}

test("turbo profile uses full deterministic APK depth", () => {
  const turbo = resolveScanSpeed("turbo");
  assert.equal(turbo.ai, "none");
  assert.equal(turbo.depth, 3);
  assert.equal(turbo.dispositionMaxFindings, 0);
});

test("apkFindings floors depth so deep-link and JS bridge emit on shallow profiles", () => {
  const findings = apkFindings(apkContext(), tempRepo(), { depth: 0 });
  const titles = findings.map((item) => item.title);
  assert.ok(titles.some((title) => /deep-link activity/i.test(title)), "deep-link finding missing");
  assert.ok(titles.some((title) => /JavaScript bridge/i.test(title)), "JS bridge finding missing");
  assert.ok(titles.some((title) => /trust-all/i.test(title)), "trust-all finding missing");
});

test("baseline keeps capability inventory but promotes trust-all, dynamic code, and webview", () => {
  const findings = [
    { title: "APK references Android logging APIs", rule_id: "det.apk.logging" },
    { title: "APK references trust-all certificate handling", rule_id: "det.apk.trust_all" },
    { title: "Dynamic code loading without visible integrity verification", rule_id: "det.apk.dynamic_code" },
    { title: "APK enables JavaScript in WebView", rule_id: "det.apk.webview" },
    { title: "APK references raw SQLite execution APIs", rule_id: "det.apk.raw_sql" },
    {
      title: "SQL statement is built with string concatenation",
      rule_id: "det.apk.sql_injection",
      evidence: [{ path: "_decompiled/owasp/sat/agoat/SqlActivity.java", line_start: 12, excerpt: "execSQL(\"select \" + input)" }],
    },
  ];
  markBaselineFindings(findings);
  assert.equal(findings.find((item) => item.rule_id === "det.apk.logging")?.baseline, true);
  assert.equal(findings.find((item) => item.rule_id === "det.apk.raw_sql")?.baseline, true);
  assert.equal(findings.find((item) => item.rule_id === "det.apk.trust_all")?.baseline, undefined);
  assert.equal(findings.find((item) => item.rule_id === "det.apk.dynamic_code")?.baseline, undefined);
  assert.equal(findings.find((item) => item.rule_id === "det.apk.webview")?.baseline, undefined);
  assert.equal(findings.find((item) => item.rule_id === "det.apk.sql_injection")?.baseline, undefined);
});

test("apkPromotedFindings emits world-readable storage and decompiled SQL/trust-all", () => {
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-apk-promote-"));
  const sourceDir = path.join(reviewDir, "_decompiled", "sources", "owasp", "sat", "agoat");
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, "TrustAll.java"), `
public class TrustAll implements X509TrustManager {
  public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {}
  public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException { return; }
  public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
}
`);
  fs.writeFileSync(path.join(sourceDir, "SqlActivity.java"), `
public class SqlActivity {
  void query(String input) {
    db.execSQL("select * from users where name='" + input + "'");
  }
  void queryVar(String str) {
    db.execSQL(str);
  }
}
`);
  fs.writeFileSync(path.join(sourceDir, "Prefs.java"), `
public class Prefs {
  void open(Context ctx) {
    ctx.getSharedPreferences("p", Context.MODE_WORLD_READABLE);
  }
  void save(SharedPreferences.Editor edit, String password) {
    edit.putString("password", password);
  }
}
`);

  const context = apkContext({ world_readable_storage: true });
  const promoted = apkPromotedFindings({ context, reviewDir });
  const titles = promoted.map((item) => item.title);
  assert.ok(titles.some((title) => /World-readable local storage/i.test(title)));
  assert.ok(titles.some((title) => /Trust-all TLS/i.test(title)));
  assert.ok(titles.some((title) => /SQL statement/i.test(title)));
  assert.ok(titles.some((title) => /plaintext SharedPreferences/i.test(title)));
  assert.ok(promoted.every((item) => item.promoted || item.apk_promoted));
  const sqlFinding = promoted.find((item) => /SQL statement/i.test(item.title));
  assert.match(sqlFinding.evidence[0].path, /^_decompiled\/sources\/owasp\/sat\/agoat\/SqlActivity\.java$/);
});

test("apkPromotedFindings catches AndroGoat-style execSQL(variable)", () => {
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-apk-sql-"));
  const sourceDir = path.join(reviewDir, "_decompiled", "sources", "owasp", "sat", "agoat");
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, "InsecureStorageSQLiteActivity.java"), `
public class InsecureStorageSQLiteActivity {
  void verify(SQLiteDatabase db, String str) {
    if (db != null) { db.execSQL(str); }
  }
}
`);
  const promoted = apkPromotedFindings({ context: apkContext(), reviewDir });
  assert.ok(promoted.some((item) => /non-literal query argument/i.test(item.title)));
});

test("apkPromotedFindings catches command injection, WebView file flags, setReadable, NSC, keyboard cache", () => {
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-apk-promo2-"));
  const sourceDir = path.join(reviewDir, "_decompiled", "sources", "owasp", "sat", "agoat");
  const xmlDir = path.join(reviewDir, "_apktool-resources", "res", "xml");
  const layoutDir = path.join(reviewDir, "_apktool-resources", "res", "layout");
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.mkdirSync(xmlDir, { recursive: true });
  fs.mkdirSync(layoutDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, "CmdVar.java"), `
public class CmdVar {
  void run(String str) {
    Runtime.getRuntime().exec(str);
  }
}
`);
  fs.writeFileSync(path.join(sourceDir, "CmdConcat.java"), `
public class CmdConcat {
  void ping(String input) {
    Runtime.getRuntime().exec("ping " + input);
  }
}
`);
  fs.writeFileSync(path.join(sourceDir, "Web.java"), `
public class Web {
  void load(WebView webView, EditText editText) {
    WebSettings settings = webView.getSettings();
    settings.setJavaScriptEnabled(true);
    settings.setAllowUniversalAccessFromFileURLs(true);
    webView.loadUrl(editText.getText().toString());
  }
}
`);
  fs.writeFileSync(path.join(sourceDir, "Temp.java"), `
public class Temp {
  void save(EditText editText2) throws Exception {
    File createTempFile = File.createTempFile("users", "tmp", new File("/data"));
    createTempFile.setReadable(true);
    FileWriter fileWriter = new FileWriter(createTempFile);
    fileWriter.write("password is " + editText2.getText() + "\\n");
  }
}
`);
  fs.writeFileSync(path.join(xmlDir, "network_security_config.xml"), `
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>
`);
  fs.writeFileSync(path.join(layoutDir, "activity_keyboard_cache.xml"), `
<LinearLayout>
  <EditText android:id="@id/password" android:layout_width="match_parent" android:layout_height="wrap_content" />
</LinearLayout>
`);

  const promoted = apkPromotedFindings({ context: apkContext(), reviewDir });
  const titles = promoted.map((item) => item.title);
  assert.ok(titles.some((title) => /Shell command uses a non-literal argument/i.test(title)), "command injection missing");
  assert.ok(titles.some((title) => /Shell command is built with string concatenation/i.test(title)), "command concat missing");
  assert.ok(titles.some((title) => /file-URL cross-origin access/i.test(title)), "webview file access missing");
  assert.ok(titles.some((title) => /Local file is made world-readable/i.test(title)), "setReadable missing");
  assert.ok(titles.some((title) => /Credentials written to a temporary file/i.test(title)), "temp credentials missing");
  assert.ok(titles.some((title) => /Network security config permits cleartext traffic/i.test(title)), "nsc cleartext missing");
  assert.ok(titles.some((title) => /trusts user-installed CAs/i.test(title)), "nsc user ca missing");
  assert.ok(titles.some((title) => /Password field may be cached by the keyboard/i.test(title)), "keyboard cache missing");
});

test("dedupe drops inventory trust-all when promoted sibling exists", () => {
  const findings = dedupeApkInventoryAgainstPromotions([
    { title: "APK references trust-all certificate handling", rule_id: "det.apk.trust_all" },
    {
      title: "Trust-all TLS certificate validation is implemented",
      rule_id: "det.apk.trust_all",
      promoted: true,
      evidence: [{ path: "_decompiled/a.java", line_start: 1 }],
    },
  ]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].promoted, true);
});

test("dedupeExportedComponentFindings prefers deep-link variant", () => {
  const findings = dedupeExportedComponentFindings([
    { title: "Exported activity AccessControl1ViewActivity accepts external intents" },
    { title: "Exported deep-link activity .AccessControl1ViewActivity is reachable without permission" },
    { title: "Exported service DownloadInvoiceService is bindable by other apps" },
  ]);
  assert.equal(findings.length, 2);
  assert.ok(findings.some((item) => /deep-link activity/i.test(item.title)));
  assert.ok(!findings.some((item) => /Exported activity AccessControl1ViewActivity accepts/i.test(item.title)));
  assert.ok(findings.some((item) => /DownloadInvoiceService/i.test(item.title)));
});

test("exported component titles annotate to det.apk.exported", () => {
  const findings = [
    { title: "Exported activity AccessControl1ViewActivity accepts external intents" },
    { title: "Exported service DownloadInvoiceService is bindable by other apps" },
  ];
  annotateRuleIds({ findings });
  assert.equal(findings[0].rule_id, "det.apk.exported");
  assert.equal(findings[1].rule_id, "det.apk.exported");
});

test("Ijiami fingerprint ignores bare ijm substring", () => {
  if (!fs.existsSync(APK_ANALYZE)) {
    test.skip("apk-analyze.py missing");
    return;
  }
  const script = `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("apk_analyze", r"""${APK_ANALYZE.replace(/\\/g, "\\\\")}""")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
hits = mod.empty_api_hits()
mod.collect_defense_paths(["classes.dex", "lib/arm64-v8a/libsomething_ijm_helper.so", "assets/readme.txt"], hits)
packers = [item for item in hits["defenses"] if item.startswith("packer:Ijiami")]
print("PACKERS=" + ",".join(sorted(packers)))
hits2 = mod.empty_api_hits()
mod.collect_defense_paths(["lib/arm64-v8a/libijmprotect.so", "assets/ijiami.dat"], hits2)
packers2 = [item for item in hits2["defenses"] if item.startswith("packer:Ijiami")]
print("REAL=" + ",".join(sorted(packers2)))
`;
  const result = spawnSync("python3", ["-c", script], { encoding: "utf8" });
  if (result.error || result.status !== 0) {
    const fallback = spawnSync("python", ["-c", script], { encoding: "utf8" });
    assert.equal(fallback.status, 0, fallback.stderr || fallback.stdout);
    assert.match(fallback.stdout, /PACKERS=\s*$/m);
    assert.match(fallback.stdout, /REAL=packer:Ijiami/);
    return;
  }
  assert.match(result.stdout, /PACKERS=\s*$/m);
  assert.match(result.stdout, /REAL=packer:Ijiami/);
});
