import test from "node:test";
import assert from "node:assert/strict";
import { applyClaimChecks, enforceClaimStatus } from "../src/review/claim-check.js";
import { sanitizeSummaryReferences } from "../src/review/findings.js";

const sources = {
  "com/sample/mobile/SampleKeyService.java": `
    public class SampleKeyService extends android.app.Service {
      public android.os.IBinder onBind(android.content.Intent intent) { return binder; }
    }`,
  "com/sample/mobile/SampleKeyService$1.java": `
    class SampleKeyService$1 extends ISampleKeyService$Stub {
      public String getDeviceKey(String name) {
        return getSharedPreferences("lab_prefs", 0).getString("device_key_" + name, null);
      }
    }`,
  "com/sample/mobile/PluginLoaderActivity.java": `
    public class PluginLoaderActivity extends Activity {
      private String loadPlugin() {
        File file = new File(getExternalFilesDir("plugins"), "plugin.dex");
        return new dalvik.system.DexClassLoader(file.getAbsolutePath(), getCodeCacheDir().getAbsolutePath(), null, getClassLoader()).loadClass("com.acme.plugin.Plugin").getMethod("run").invoke(null);
      }
    }`,
  "com/sample/mobile/DeepLinkActivity.java": `
    public class DeepLinkActivity extends Activity {
      protected void onCreate(Bundle bundle) {
        Uri data = getIntent().getData();
        String url = data.getQueryParameter("url");
        settings.setAllowUniversalAccessFromFileURLs(true);
        webView.addJavascriptInterface(new DocumentBridge(), "DocumentBridge");
        webView.loadUrl(url);
      }
    }`,
  "com/sample/mobile/DeepLinkActivity$DocumentBridge.java": `
    public class DocumentBridge {
      @android.webkit.JavascriptInterface public String getToken() { return ""; }
      @android.webkit.JavascriptInterface public String readFile(String path) { return ""; }
    }`,
  "com/sample/mobile/LegacyNetworkActivity.java": `
    public class LegacyNetworkActivity extends Activity {
      private void open() { settings.setMixedContentMode(0); }
      private String trustAll() {
        TrustManager[] managers = { new X509TrustManager() {
          public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) throws CertificateException { }
          public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) { }
        }};
        return true;
      }
    }`,
  "com/sample/mobile/DiagnosticsActivity.java": `
    public class DiagnosticsActivity extends Activity {
      private String runPing(String host) {
        Process exec = Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", "ping -c 1 " + host});
        return "";
      }
      protected void onCreate(Bundle bundle) {
        String host = getIntent().getStringExtra("host");
      }
    }`,
  "com/sample/mobile/MainActivity.java": `
    public class MainActivity extends Activity {
      void login() {
        Log.d(TAG, "auth token: " + token);
        Log.d(TAG, "api key: " + getString(R.string.lab_api_key));
        edit.putString("admin_token", getString(R.string.lab_admin_token));
      }
    }`,
  "com/sample/mobile/LabProvider.java": `
    public class LabProvider extends ContentProvider {
      public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) {
        return db.rawQuery("SELECT id, owner FROM accounts WHERE name LIKE '%" + selection + "%'", null);
      }
    }`,
  "com/sample/mobile/PrivacyActivity.java": `
    public class PrivacyActivity extends Activity {
      void sync() {
        String values = "email=alice@sample.local phone=+1-555-0142 token=" + token;
        Log.d("SampleLab", "preference sync " + values);
      }
    }`,
  "com/sample/mobile/CryptoHelper.java": `
    final class CryptoHelper {
      static String decrypt(String value) {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        return "";
      }
      static String predictable(String value) {
        byte[] key = (Build.MANUFACTURER + "|" + Build.MODEL + "|" + Build.DEVICE).getBytes();
        return "";
      }
    }`,
  "com/sample/mobile/ApiClient.java": `
    final class ApiClient {
      static String profile(String token) {
        return get("/api/profile?email=alice@sample.local&token=" + token, null);
      }
      private static void request(String token) {
        connection.setRequestProperty("Authorization", "Bearer " + token);
      }
    }`,
  "res/xml/network_security_config.xml": `<?xml version="1.0" encoding="utf-8"?>
    <network-security-config><base-config cleartextTrafficPermitted="true">
      <trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors>
    </base-config></network-security-config>`,
};

const apk = {
  permissions: ["android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION", "android.permission.READ_CONTACTS"],
  components: {
    activities: [
      { name: "com.sample.mobile.MainActivity", exported: true, intent_filters: [{ actions: ["android.intent.action.MAIN"], categories: ["android.intent.category.LAUNCHER"] }] },
      { name: "com.sample.mobile.DeepLinkActivity", exported: true },
      { name: "com.sample.mobile.PluginLoaderActivity", exported: true },
      { name: "com.sample.mobile.DiagnosticsActivity", exported: true },
      { name: "com.sample.mobile.LegacyNetworkActivity", exported: true },
    ],
    services: [{ name: "com.sample.mobile.SampleKeyService", exported: true }],
    providers: [{ name: "com.sample.mobile.LabProvider", exported: true }],
    receivers: [{ name: "com.sample.mobile.BootReceiver", exported: true, intent_filters: [{ actions: ["android.intent.action.BOOT_COMPLETED"] }] }],
  },
  dex: {
    // Simulate the old detector's false positive: the API hit exists even
    // though the source has no pin-set.
    api_hits: { certificate_pinning: true },
    secret_hits: [{ kind: "token", path: "res/values/strings.xml", line: 5 }],
  },
};

function finding(overrides) {
  return {
    id: "HI-01",
    severity: "high",
    category: "security",
    status: "confirmed",
    confidence: "high",
    title: "Test finding",
    impact: "",
    recommendation: "Fix it.",
    evidence: [{
      path: "apk-facts/AndroidManifest.xml",
      line_start: 1,
      line_end: 1,
      excerpt: "<application />",
      claim: "Artifact evidence.",
      artifact: true,
    }],
    ...overrides,
  };
}

function run(findings) {
  const copy = findings.map((item) => ({ ...item, evidence: [...(item.evidence || [])] }));
  const summary = applyClaimChecks(copy, { apk, sources });
  return { findings: copy, summary };
}

function claim(finding, id) {
  return (finding.claims || []).find((item) => item.id === id);
}

test("CR-02 keeps the export fact but rejects the AndroidKeyStore claim", () => {
  const { findings } = run([finding({
    id: "CR-02",
    title: "Exported key service exposes Binder operations without caller verification",
    impact: "SampleKeyService is exported with no permission and exposes banking key material stored via AndroidKeyStore.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "exported_component").verdict, "supported");
  assert.equal(claim(item, "keystore_material").verdict, "unsupported");
  assert.equal(item.status, "confirmed");
  assert.equal(item.claim_verdict, "partial");
  assert.equal(item.requires_validation, false);
  assert.equal(item.unsupported_claims, undefined);
  assert.ok(item.narrowed_claims.length > 0);
  assert.ok(!/AndroidKeyStore/.test(item.impact));
  assert.match(item.impact, /SharedPreferences/);
});

test("CR-03 rejects the intent-controlled DEX claim and corrects the impact", () => {
  const { findings } = run([finding({
    id: "CR-03",
    severity: "critical",
    title: "Exported PluginLoaderActivity loads external DEX via DexClassLoader",
    impact: "PluginLoaderActivity is exported. If the activity path or extra influences the loaded DEX location, an attacker can supply a malicious plugin and execute code inside the banking app process, inheriting its permissions and key access.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "exported_component").verdict, "supported");
  assert.equal(claim(item, "intent_controls_sink").verdict, "unsupported");
  assert.equal(item.status, "confirmed");
  assert.equal(item.claim_verdict, "partial");
  assert.match(item.impact, /fixed plugin\.dex/);
});

test("HI-07 rejects pinning but keeps the trust-all finding", () => {
  const { findings } = run([finding({
    id: "HI-07",
    title: "APK references trust-all certificate handling",
    impact: "A permissive X509TrustManager accepts attacker certificates despite the app-level pinning configuration.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "tls_pinning").verdict, "unsupported");
  assert.equal(claim(item, "trust_all").verdict, "supported");
  assert.equal(item.status, "confirmed");
  assert.equal(item.claim_verdict, "partial");
  assert.ok(!/pinning/.test(item.impact));
});

test("HI-13 rejects mixed content in the deep-link WebView", () => {
  const { findings } = run([finding({
    id: "HI-13",
    title: "BROWSABLE deep link hands attacker URLs to an exported WebView activity",
    impact: "DeepLinkActivity is exported and also carries WebView JavaScript and mixed-content configuration.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "exported_component").verdict, "supported");
  assert.equal(claim(item, "mixed_content_scope"), undefined);
  assert.equal(item.status, "confirmed");
  assert.ok(!/mixed-content/.test(item.impact));
});

test("HI-14 rejects code execution through a data-only bridge", () => {
  const { findings } = run([finding({
    id: "HI-14",
    title: "WebView enables JavaScript bridge plus universal file access from file URLs",
    impact: "A page loaded into that WebView can invoke exposed Java objects, turning content injection into local data theft and possible code execution through the bridge.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "javascript_bridge").verdict, "supported");
  assert.equal(claim(item, "webview_code_exec").verdict, "unsupported");
  assert.equal(item.status, "confirmed");
  assert.equal(item.claim_verdict, "partial");
  assert.ok(!/code execution/.test(item.impact));
});

test("HI-04 rejects the local-file claim but keeps the shell sink", () => {
  const { findings } = run([finding({
    id: "HI-04",
    title: "APK invokes system commands to read or process local data",
    impact: "DEX strings reference shell command execution (for example /system/bin/cat, Runtime.exec, or ProcessBuilder) together with HTTP or SMS transmission.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "command_exec").verdict, "supported");
  assert.equal(claim(item, "local_data_read").verdict, "unsupported");
  assert.equal(item.status, "partially_confirmed");
  assert.match(item.title, /shell command/);
  assert.ok(!/SMS/.test(item.impact));
});

test("ME-10 distinguishes app-specific external storage from shared storage", () => {
  const { findings } = run([finding({
    id: "ME-10",
    severity: "medium",
    category: "privacy",
    title: "APK reads or writes external storage",
    impact: "DEX strings reference external storage APIs. Data written outside app-scoped storage may be readable by other apps or exposed on removable media.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "external_storage_api").verdict, "supported");
  assert.equal(claim(item, "shared_storage").verdict, "unsupported");
  assert.equal(item.status, "confirmed");
  assert.equal(item.claim_verdict, "partial");
  assert.ok(!/readable by other apps/.test(item.impact));
});

test("an API-key minting finding does not inherit unrelated secret or collection claims", () => {
  const { findings } = run([finding({
    id: "HI-04",
    title: "Minting an organization API key grants all tenant view capabilities regardless of the creator's role",
    impact: "A low-privilege member can mint an organization API key that carries view capabilities beyond their role.",
    recommendation: "Check the creator's role before minting an organization API key.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "hardcoded_secret"), undefined);
  assert.equal(claim(item, "data_collection"), undefined);
});

test("clears stale claims when no current claim is derivable", () => {
  const { findings } = run([finding({
    id: "HI-04",
    title: "Minting an organization API key grants all tenant view capabilities regardless of the creator's role",
    impact: "A low-privilege member can mint an organization API key that carries view capabilities beyond their role.",
    claims: [{ id: "data_collection", verdict: "unsupported", statement: "Old claim", reason: "Old reason" }],
    unsupported_claims: ["Old claim"],
    claim_verdict: "partial",
  })]);
  const item = findings[0];
  assert.equal(item.claims, undefined);
  assert.equal(item.unsupported_claims, undefined);
  assert.equal(item.claim_verdict, undefined);
});

test("enforceClaimStatus keeps confirmed findings valid", () => {
  const item = finding({
    status: "confirmed",
    claim_verdict: "partial",
    claims: [{ id: "x", verdict: "supported", statement: "Supported", reason: "ok" }],
    unsupported_claims: ["Rejected detail."],
  });
  enforceClaimStatus([item]);
  assert.equal(item.status, "confirmed");
  assert.equal(item.unsupported_claims, undefined);
  assert.deepEqual(item.narrowed_claims, ["Rejected detail."]);

  const unsupported = finding({
    status: "confirmed",
    claim_verdict: "unsupported",
    claims: [],
    unsupported_claims: ["Core claim rejected."],
  });
  enforceClaimStatus([unsupported]);
  assert.equal(unsupported.status, "needs_validation");
  assert.equal(unsupported.requires_validation, true);
});

test("HI-01 debuggable does not trigger a bridge code-execution claim", () => {
  const { findings } = run([finding({
    id: "HI-01",
    title: "Android application is debuggable",
    impact: "The APK declares android:debuggable=\"true\". An attacker with adb access can attach a debugger, inspect application data, and execute code in the app process.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "webview_code_exec"), undefined);
});

test("CR-04 keeps the embedded secret but leaves administrative scope unverified", () => {
  const { findings } = run([finding({
    id: "CR-04",
    severity: "critical",
    title: "Backend admin token and API key hardcoded in client resources",
    impact: "Anyone who downloads the APK can extract them and call the bank backend with administrative or service-level authority.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "hardcoded_secret").verdict, "supported");
  assert.equal(claim(item, "admin_authority").verdict, "unverified");
  assert.equal(item.status, "confirmed");
  assert.equal(item.claim_verdict, "partial");
  assert.match(item.impact, /unverified/);
});

test("ME-06 rejects remote debugging while keeping mixed content", () => {
  const { findings } = run([finding({
    id: "ME-06",
    severity: "medium",
    title: "WebView allows mixed content",
    impact: "The app configures a WebView to allow mixed content. DEX strings reference WebView remote debugging or JavaScript bridge APIs.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "mixed_content_scope").verdict, "supported");
  assert.equal(claim(item, "remote_debugging"), undefined);
  assert.equal(item.status, "confirmed");
  assert.ok(!/remote debugging/.test(item.impact));
});

test("ME-12 is an over-permission finding, not proof of collection", () => {
  const { findings } = run([finding({
    id: "ME-12",
    severity: "medium",
    category: "privacy",
    title: "Banking app requests fine location and contacts without visible purpose gating",
    impact: "A private banking app declares ACCESS_FINE_LOCATION and READ_CONTACTS. If these are used, the app collects highly sensitive personal data.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "permission_declaration").verdict, "supported");
  assert.equal(claim(item, "data_collection").verdict, "unsupported");
  assert.equal(item.status, "confirmed");
  assert.equal(item.claim_verdict, "partial");
});

test("HI-02 records launcher and protected-broadcast scope notes", () => {
  const { findings } = run([finding({
    id: "HI-02",
    title: "Exported Android components lack permission protection",
    impact: "MainActivity and BootReceiver are exported without a component-level permission.",
    evidence: [{
      path: "apk-facts/AndroidManifest.xml",
      line_start: 9,
      line_end: 9,
      excerpt: "<activity android:name=\"com.sample.mobile.MainActivity\" android:exported=\"true\">",
      claim: "activity com.sample.mobile.MainActivity is exported.",
      artifact: true,
    }],
  })]);
  const item = findings[0];
  assert.equal(claim(item, "exported_component").verdict, "supported");
  assert.ok(item.scope_notes.some((note) => /LAUNCHER/.test(note)));
  assert.ok(item.scope_notes.some((note) => /protected broadcast/.test(note)));
});

test("CR-01 keeps a confirmed SQL injection when concatenation is present", () => {
  const { findings } = run([finding({
    id: "CR-01",
    severity: "critical",
    title: "Exported content provider exposes raw-query data with URI grants and no permission",
    impact: "LabProvider is exported and uses rawQuery with caller-controlled selection.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "sql_injection").verdict, "supported");
  assert.equal(item.status, "confirmed");
});

test("summary references with unknown or mismatched IDs are removed", () => {
  const document = {
    findings: [
      { id: "HI-01", title: "Android application is debuggable", recommendation: "Disable debuggable." },
      { id: "HI-07", title: "APK references trust-all certificate handling", recommendation: "Remove trust-all TLS handling." },
    ],
    summary: {
      title: "Review",
      subtitle: "Two issues",
      bottom_line: "Fix HI-01 and HI-99.",
      narrative: "See HI-07.",
      top_actions: [
        "Replace the trust-all X509TrustManager (HI-02)",
        "Fix HI-07 by removing trust-all certificate handling",
      ],
    },
  };
  const result = sanitizeSummaryReferences(document);
  assert.equal(result.removedActions, 1);
  assert.equal(document.summary.top_actions.length, 1);
  assert.match(document.summary.top_actions[0], /HI-07/);
  assert.ok(!/HI-99/.test(document.summary.bottom_line));
});

test("duplicate decompiled roots and nested bridge classes do not hide intent-controlled loading", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "claim-check-roots-"));
  const source = `
    package com.sample.mobile;
    public class DeepLinkActivity extends Activity {
      protected void onCreate(Bundle bundle) {
        Uri data = getIntent().getData();
        String target = data == null ? getIntent().getStringExtra("url") : data.getQueryParameter("url");
        webView.addJavascriptInterface(new DeepLinkActivity$DocumentBridge(), "DocumentBridge");
        webView.loadUrl(target);
      }
      public class DocumentBridge { @JavascriptInterface public String getToken() { return ""; } }
    }`;
  const dirs = ["app-sources", "sources"].map((name) => {
    const dir = path.join(root, name, "com", "sample", "mobile");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "DeepLinkActivity.java"), source, "utf8");
    return path.join(root, name);
  });
  const item = finding({
    id: "FN-01",
    severity: "critical",
    title: "Exported deep link loads attacker-controlled URLs into a WebView with a token bridge",
    impact: "Any app can launch DeepLinkActivity with sample://open?url=... and load attacker JavaScript that calls DocumentBridge.getToken().",
    evidence: [{
      path: "_decompiled/app-sources/com/sample/mobile/DeepLinkActivity.java",
      line_start: 1,
      line_end: 1,
      excerpt: "webView.addJavascriptInterface(new com.sample.mobile.DeepLinkActivity$DocumentBridge(this), \"DocumentBridge\");",
      artifact: true,
    }],
  });
  const result = applyClaimChecks([item], { apk, sourceRoot: dirs, repo: root });
  assert.equal(result.claims > 0, true);
  assert.equal(claim(item, "intent_controls_sink").verdict, "supported");
  assert.equal(item.unsupported_claims, undefined);
  assert.equal(item.status, "confirmed");
  fs.rmSync(root, { recursive: true, force: true });
});

test("detects SQL injection built through a StringBuilder before rawQuery", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "claim-check-sql-"));
  const dir = path.join(root, "com", "sample", "mobile");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "LabProvider.java"), `
    public class LabProvider extends ContentProvider {
      public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) {
        StringBuilder sb = new StringBuilder("SELECT id, owner, name FROM accounts WHERE name LIKE '%");
        sb.append(selection).append("%'");
        return db.rawQuery(sb.toString(), null);
      }
    }`, "utf8");
  const item = finding({
    id: "FN-19",
    severity: "medium",
    title: "Exported LabProvider concatenates caller-controlled selection into raw SQL",
    impact: "A crafted selection bypasses the name filter and returns all accounts.",
  });
  applyClaimChecks([item], { apk, sourceRoot: root });
  assert.equal(claim(item, "sql_injection").verdict, "supported");
  assert.equal(item.status, "confirmed");
  fs.rmSync(root, { recursive: true, force: true });
});

test("hypothetical token storage text does not inherit hardcoded-secret or admin-authority claims", () => {
  const { findings } = run([finding({
    id: "FN-51",
    severity: "low",
    title: "Broad backup and device-transfer rules include credentials, databases and files",
    impact: "Cloud backup can copy SharedPreferences containing the session token, admin token, API key and device keys.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "hardcoded_secret"), undefined);
  assert.equal(claim(item, "admin_authority"), undefined);
});

test("bridge local file read title derives and supports the local_data_read claim", () => {
  const { findings } = run([finding({
    id: "FN-24",
    severity: "medium",
    title: "DocumentBridge.readFile exposes arbitrary local file reads to page JavaScript",
    impact: "A page loaded in the preview WebView can request any path readable by the app UID.",
  })]);
  const item = findings[0];
  assert.equal(claim(item, "local_data_read")?.verdict, "supported");
  assert.equal(item.status, "confirmed");
});

test("rejects a static-field claim when the cited source only has an instance field", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "claim-check-static-"));
  const dir = path.join(root, "com", "example");
  fs.mkdirSync(dir, { recursive: true });
  const sourcePath = path.join(dir, "BaseActivity.java");
  fs.writeFileSync(sourcePath, `
    package com.example;
    public abstract class BaseActivity {
      public static int mIsRunInBackground;
      public android.app.ProgressDialog E;
    }`, "utf8");
  const item = finding({
    id: "FN-03",
    severity: "high",
    title: "Public ProgressDialog instance exposed as static field",
    impact: "Public ProgressDialog instance exposed as static field",
    evidence: [{
      path: "BaseActivity.java",
      line_start: 5,
      line_end: 5,
      excerpt: "public android.app.ProgressDialog E;",
    }],
  });
  applyClaimChecks([item], { apk, sourceRoot: root });
  assert.equal(claim(item, "static_field")?.verdict, "unsupported");
  assert.equal(item.status, "needs_validation");
  assert.match(item.unsupported_claims.join(" "), /non-static field ProgressDialog E/);
  fs.rmSync(root, { recursive: true, force: true });
});
