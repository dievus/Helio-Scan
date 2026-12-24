import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { androidSourceFindings } from "../src/review/android-source-rules.js";

function scan(files) {
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-android-source-"));
  const dir = path.join(reviewDir, "_decompiled", "app-sources", "com", "example");
  fs.mkdirSync(dir, { recursive: true });
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), body);
  }
  return androidSourceFindings({ reviewDir, context: { apk: { package: "com.example" } } });
}

test("detects Android source sinks in decompiled app classes", () => {
  const findings = scan({
    "MainActivity.java": `
      class MainActivity {
        void run(String password, String id) {
          android.util.Log.d("auth", "password=" + password);
          getSharedPreferences("auth", 0).edit().putString("token", password).apply();
          db.rawQuery("SELECT * FROM users WHERE id=" + id, null);
          webView.getSettings().setJavaScriptEnabled(true);
          webView.addJavascriptInterface(new Bridge(), "bridge");
          getExternalFilesDir(null);
        }
      }
    `,
  });
  const titles = findings.map((finding) => finding.title);
  assert.ok(titles.some((title) => /logs/i.test(title)));
  assert.ok(titles.some((title) => /shared preferences/i.test(title)));
  assert.ok(titles.some((title) => /SQL statement/i.test(title)));
  assert.ok(titles.some((title) => /JavaScript is enabled/i.test(title)));
  assert.ok(titles.some((title) => /JavaScript bridge/i.test(title)));
  assert.ok(!titles.some((title) => /external storage/i.test(title)), "a storage API read without a write is not a write finding");
});

test("follows values one line above the sink", () => {
  const findings = scan({
    "InsecureLoggingActivity.java": `
      class InsecureLoggingActivity {
        void run(EditText user, EditText pass) {
          String str = "Username: " + user.getText() + " and Password: " + pass.getText();
          android.util.Log.i("Info:", str);
          System.out.println(str);
        }
      }
    `,
  });
  assert.ok(findings.some((finding) => /logs/i.test(finding.title)));
});

test("detects command injection, WebView, clipboard, and storage sinks", () => {
  const findings = scan({
    "Sinks.java": `
      class Sinks {
        void command(EditText ip) {
          String cmd = "ping " + ip.getText();
          Runtime.getRuntime().exec(cmd);
        }
        void web(WebView view, EditText url) {
          view.loadUrl(url.getText().toString());
          view.loadData("<html>" + scanned.getText() + "</html>", "text/html", "UTF-8");
        }
        void clip() {
          ClipboardManager manager = null;
          int otp = 1234;
          manager.setPrimaryClip(ClipData.newPlainText("OTP", String.valueOf(otp)));
        }
        void sql() {
          SQLiteDatabase db = openOrCreateDatabase("users", 0, null);
          db.execSQL("CREATE TABLE users (username TEXT, password TEXT)");
        }
        void external() {
          File file = File.createTempFile("users", "tmp", getExternalFilesDir(null));
          FileWriter writer = new FileWriter(file);
          writer.write("password is " + value);
        }
        void temp() {
          File file = File.createTempFile("users", "tmp");
          FileWriter writer = new FileWriter(file);
          writer.write("username is " + user);
          writer.write("password is " + pass);
        }
      }
    `,
  });
  const titles = findings.map((finding) => finding.title);
  assert.ok(titles.some((title) => /OS command/i.test(title)));
  assert.ok(titles.some((title) => /loads a user-controlled URL/i.test(title)));
  assert.ok(titles.some((title) => /unsanitized external content/i.test(title)));
  assert.ok(titles.some((title) => /clipboard/i.test(title)));
  assert.ok(titles.some((title) => /plaintext SQLite/i.test(title)));
  assert.ok(titles.some((title) => /external storage/i.test(title)));
  assert.ok(titles.some((title) => /plaintext file/i.test(title)));
});

test("flags hardcoded keys and business logic without leaking the value", () => {
  const findings = scan({
    "Credentials.java": `
      class Credentials {
        private final String openAIApiKey = "sk-abcdef1234567890abcdef1234567890abcdef12";
        private final String promoCode = "NEW2019";
        private final String url = "http://demo.testfire.net";
        void run() { StrictMode.setThreadPolicy(new StrictMode.ThreadPolicy.Builder().permitAll().build()); }
      }
    `,
  });
  const key = findings.find((finding) => /Hardcoded API key/i.test(finding.title));
  assert.ok(key);
  assert.equal(key.severity, "high");
  assert.doesNotMatch(key.evidence[0].excerpt, /sk-abcdef/);
  assert.match(key.evidence[0].excerpt, /\[REDACTED\]/);
  assert.ok(findings.some((finding) => /Promotional or discount/i.test(finding.title)));
  assert.ok(findings.some((finding) => /Cleartext HTTP/i.test(finding.title)));
  assert.ok(findings.some((finding) => /StrictMode permits/i.test(finding.title)));
});

test("does not taint debug logging from unrelated methods in the same class", () => {
  const findings = scan({
    "DebugView.java": `
      class DebugView {
        void first(EditText edit) {
          String str = edit.getText().toString();
        }
        void second(String str, View view) {
          StringBuilder r4 = new StringBuilder();
          r4.append(view.getHeight());
          android.util.Log.e("LayoutDiag", r4.toString());
        }
      }
    `,
  });
  assert.ok(!findings.some((finding) => /Sensitive data written to application logs/i.test(finding.title)));
});
