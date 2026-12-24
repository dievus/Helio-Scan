import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-enrich-ci-"));
process.env.DATA_DIR = dataDir;
process.env.DATABASE_URL = "";
const reviewId = "review-command-injection";
const sourceDir = path.join(dataDir, "reviews", reviewId, "_decompiled", "sources", "com", "example", "app");
fs.mkdirSync(sourceDir, { recursive: true });
fs.writeFileSync(path.join(sourceDir, "DiagnosticsActivity.java"), [
  "package com.example.app;",
  "public class DiagnosticsActivity extends android.app.Activity {",
  "  protected void onCreate(android.os.Bundle b) {",
  "    String host = getIntent().getStringExtra(\"host\");",
  "  }",
  "  void runPing(String host) { Runtime.getRuntime().exec(new String[]{\"/system/bin/sh\", \"-c\", \"ping -c 1 \" + host}); }",
  "}",
].join("\n"));
fs.writeFileSync(path.join(sourceDir, "MainActivity.java"), [
  "package com.example.app;",
  "public class MainActivity extends android.app.Activity {",
  "  protected void onCreate(android.os.Bundle b) {",
  "    android.util.Log.i(\"SampleLab\", \"FLAG{logged_sensitive_value}\");",
  "  }",
  "}",
].join("\n"));

const { ensureBasicPocs } = await import("../src/review/enrich.js");

test("Android command injection finding gets a runnable state-changing adb PoC", () => {
  const findings = [{
    id: "FN-08",
    severity: "medium",
    status: "confirmed",
    title: "OS command executed with user-controlled input",
    impact: "The app runs a shell command built from input text.",
    recommendation: "Do not pass user input to a shell.",
    evidence: [{ path: "_decompiled/com/example/app/DiagnosticsActivity.java", line_start: 6, line_end: 6, excerpt: "Runtime.getRuntime().exec", claim: "Sink." }],
  }];
  ensureBasicPocs(findings, {
    review_id: reviewId,
    apk: {
      package: "com.example.app",
      target_sdk: 34,
      components: { activities: [{ name: "com.example.app.DiagnosticsActivity", exported: true }] },
    },
  });
  const poc = findings[0].proof_of_concept;
  assert.ok(poc);
  assert.equal(poc.type, "adb");
  assert.equal(poc.safety, "state_changing");
  assert.equal(poc.status, "ready_for_manual_validation");
  assert.match(poc.steps.join(" "), /Tap the Run button/i);
  const command = poc.request.commands[0].argv.join(" ");
  assert.match(command, /am start -n com\.example\.app\/\.DiagnosticsActivity/);
  assert.match(command, /--es host 127\.0\.0\.1; id/);
  assert.deepEqual(poc.request.expect.stdout_contains, ["uid=", "gid="]);

  const loggingFindings = [{
    id: "FN-15",
    severity: "medium",
    status: "confirmed",
    title: "Sensitive data written to application logs",
    impact: "A logging call writes credential data to application logs.",
    recommendation: "Remove sensitive values from logs.",
    evidence: [{ path: "_decompiled/com/example/app/MainActivity.java", line_start: 4, line_end: 4, excerpt: "Log.i(TAG, \"FLAG{logged_sensitive_value}\")", claim: "Logs sensitive value." }],
  }];
  ensureBasicPocs(loggingFindings, {
    review_id: reviewId,
    apk: {
      package: "com.example.app",
      target_sdk: 34,
      components: { activities: [{ name: "com.example.app.MainActivity", exported: true }] },
    },
  });
  const logPoc = loggingFindings[0].proof_of_concept;
  assert.ok(logPoc);
  assert.equal(logPoc.type, "adb");
  assert.equal(logPoc.safety, "read_only");
  const logCommands = logPoc.request.commands.map((item) => item.argv.join(" "));
  assert.ok(logCommands.some((line) => /am start -n com\.example\.app\/\.MainActivity/.test(line)));
  assert.ok(logCommands.some((line) => /logcat -d -t 500/.test(line)));
  assert.deepEqual(logPoc.request.expect.stdout_contains, ["FLAG{logged_sensitive_value}"]);
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("certificate pinning findings never get a synthesized run-as PoC", () => {
  const findings = [{
    id: "FN-13",
    severity: "low",
    status: "needs_validation",
    title: "Certificate pinning is not implemented",
    impact: "The APK does not show certificate pinning indicators. If a user trusts an attacker-controlled CA, or the device is compromised, a local proxy can intercept HTTPS traffic.",
    recommendation: "Implement certificate pinning with a controlled backup pin, preferably through the network security configuration, and test rotation before release.",
    evidence: [{ path: "output.txt", line_start: 1, line_end: 1, excerpt: "Certificate pinning: not detected" }],
  }];
  ensureBasicPocs(findings, { apk: { package: "com.example.app", components: { activities: [] } } });
  assert.equal(findings[0].proof_of_concept, undefined);
});

test("replaces a logging PoC that has no expected log marker", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "enrich-logging-"));
  const sourceDir = path.join(dataDir, "reviews", "review-1", "_decompiled", "sources", "com", "example");
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, "MainActivity.java"), [
    "package com.example;",
    "public class MainActivity extends android.app.Activity {",
    "  void login() { android.util.Log.d(\"Auth\", \"token=\" + token); }",
    "}",
  ].join("\n"));
  const findings = [{
    id: "FN-08",
    title: "Sensitive data written to application logs",
    impact: "Logs a token.",
    status: "confirmed",
    evidence: [{ path: "com/example/MainActivity.java", line_start: 3, line_end: 3, excerpt: "Log.d(\"Auth\", \"token=\" + token);" }],
    proof_of_concept: {
      type: "manual",
      title: "Logcat",
      code: "adb shell logcat -c\nadb shell monkey -p com.example -c android.intent.category.LAUNCHER 1\nadb shell logcat -d -t 500",
      status: "ready_for_manual_validation",
      request: { commands: [{ argv: ["shell", "logcat", "-d", "-t", "500"] }] },
    },
  }];
  ensureBasicPocs(findings, { review_id: "review-1", apk: { package: "com.example", components: { activities: [{ name: "com.example.MainActivity", exported: true }] } } });
  const poc = findings[0].proof_of_concept;
  assert.equal(poc.type, "adb");
  assert.ok(Array.isArray(poc.request.expect.stdout_contains));
  assert.ok(poc.request.expect.stdout_contains.length > 0);
  fs.rmSync(dataDir, { recursive: true, force: true });
});


test("generic static findings no longer receive synthetic placeholder PoCs and old ones are removed", () => {
  const findings = [{
    id: "FN-01",
    severity: "medium",
    status: "needs_validation",
    title: "SQL statement uses a non-literal query argument",
    impact: "A SQLite query is built from a non-literal value or string concatenation.",
    recommendation: "Use bind arguments or a parameterized query.",
    evidence: [{ path: "_decompiled/sources/defpackage/example.java", line_start: 1, line_end: 1, excerpt: "rawQuery(str, null)", claim: "Sink." }],
  }, {
    id: "FN-20",
    severity: "low",
    status: "needs_validation",
    title: "Contacts APIs and outbound channels co-occur",
    impact: "The app references a content provider and outbound network channels.",
    recommendation: "Review data flows.",
    evidence: [{ path: "classes.dex", line_start: 1, line_end: 1, excerpt: "content://", claim: "Provider reference." }],
  }];
  ensureBasicPocs(findings, {
    apk: {
      package: "cn.example.app",
      components: { activities: [{ name: "cn.example.app.ui.SplashActivity", exported: true }] },
    },
  });
  assert.equal(findings[0].proof_of_concept, undefined);
  assert.equal(findings[1].proof_of_concept, undefined);

  const legacy = [{
    id: "FN-02",
    title: "SQL statement uses a non-literal query argument",
    impact: "A SQLite query is built from a non-literal value.",
    recommendation: "Use bind arguments.",
    evidence: [{ path: "_decompiled/sources/example.java", line_start: 1, line_end: 1, excerpt: "rawQuery(str, null)" }],
    proof_of_concept: {
      type: "manual",
      synthetic: true,
      title: "Validate: SQL statement uses a non-literal query argument",
      code: "grep -RIn -E 'rawQuery|execSQL' . | head -50\n# Inspect the decoded APK sources under _decompiled/sources for call sites.",
      status: "ready_for_manual_validation",
      notes: ["Generated deterministically from static evidence; no runner execution is offered."],
    },
  }];
  ensureBasicPocs(legacy, { apk: { package: "com.example.app", components: { activities: [] } } });
  assert.equal(legacy[0].proof_of_concept, undefined);
});
