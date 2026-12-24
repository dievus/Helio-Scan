import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-android-signal-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-android-signal-ws-"));

const { buildAndroidSuite, injectionSignals, androidScopeReview, applyAndroidScanResults } = await import("../src/dynamic/android-suite.js");

function commands({ payloadOutput, observeOutput }) {
  return [
    { id: "injection:deeplink:Main:xss:q:prepare", argv: ["shell", "logcat", "-c"], phase: "prepare", exit_code: 0 },
    { id: "injection:deeplink:Main:xss:q", argv: ["shell", "am start"], phase: "payload", exit_code: 0, stdout: payloadOutput, injection: "xss", probe_id: "deeplink:Main:xss:q" },
    { id: "injection:deeplink:Main:xss:q:observe", argv: ["shell", "logcat", "-d", "-t", "200"], phase: "observe", exit_code: 0, stdout: observeOutput, probe_id: "deeplink:Main:xss:q" },
  ];
}

test("does not treat an unresolved am start echo as XSS execution", () => {
  const module = {
    id: "injection",
    commands: commands({
      payloadOutput: "Starting: Intent { dat=sample{client-id}://example.com/?q=javascript:console.log('HELIOSCAN_XSS') }\nError: Activity not started, unable to resolve Intent { ... }",
      observeOutput: "11-11 12:00:00.000  1000  1000 I ActivityManager: START u0 {dat=sample{client-id}://example.com/?q=javascript:console.log('HELIOSCAN_XSS')} from uid 2000",
    }),
  };
  const signals = injectionSignals(module);
  assert.equal(signals.some((signal) => signal.kind === "xss"), false);
});

test("accepts Chromium console output as XSS evidence", () => {
  const module = {
    id: "injection",
    commands: commands({
      payloadOutput: "Starting: Intent { dat=realapp://example.com/?q=javascript:console.log('HELIOSCAN_XSS') }",
      observeOutput: "I/chromium: [INFO:CONSOLE(1)] \"HELIOSCAN_XSS\", source: realapp://example.com/",
    }),
  };
  const signals = injectionSignals(module);
  assert.equal(signals.some((signal) => signal.kind === "xss"), true);
});

test("keeps literal manifest schemes containing braces as usable deep links", () => {
  const apk = {
    package: "com.test",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [{
        name: "com.test.Main",
        exported: true,
        intent_filters: [{
          actions: ["android.intent.action.VIEW"],
          data: [
            { scheme: "sample{client-id}", host: "example.com" },
            { scheme: "realapp", host: "example.com" },
          ],
        }],
      }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: {} },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    requested: ["deep_links", "injection"],
    allowStateChanging: true,
    maxComponents: 5,
    maxDeepLinks: 5,
  });
  const deepLinks = plan.modules.find((module) => module.id === "deep_links");
  assert.equal(deepLinks.commands.length, 1);
  assert.equal(deepLinks.commands[0].argv.at(-1), "sample{client-id}://example.com/");
  const injection = plan.modules.find((module) => module.id === "injection");
  assert.ok(injection.commands.length > 0);
});

function providerModule(output) {
  return {
    id: "injection",
    commands: [{
      id: "injection:provider:userpinsprovider:0:projection",
      argv: ["shell", "content", "query"],
      exit_code: 0,
      stdout: output,
      probe_id: "provider:userpinsprovider:0",
      phase: "payload",
    }],
  };
}

test("confirms provider SQL injection only when schema or rows are returned", () => {
  const schema = providerModule("Row: 0 type=table, name=user_pins, sql=CREATE TABLE user_pins (id INTEGER)");
  const schemaSignals = injectionSignals(schema);
  const schemaSignal = schemaSignals.find((signal) => signal.kind === "sqli");
  assert.equal(schemaSignal?.status, "confirmed");

  const error = providerModule("android.database.sqlite.SQLiteException: near \"' OR '\": syntax error (code 1 SQLITE_ERROR)");
  const errorSignals = injectionSignals(error);
  const errorSignal = errorSignals.find((signal) => signal.kind === "sqli");
  assert.equal(errorSignal?.status, "needs_validation");
});

test("does not confirm NoSQL injection from an API validation error that echoes $ne", () => {
  const module = {
    id: "injection",
    commands: [{
      id: "injection:proxy:query:signedRequest",
      argv: ["shell", "curl -i -X POST 'https://www.googleapis.com/certificateprovisioning/v1/devicecertificates/create?signedRequest=%7B%22%24ne%22%3Anull%7D'"],
      exit_code: 400,
      stdout: JSON.stringify({
        error: {
          code: 400,
          message: "Invalid value at 'signed_request' (TYPE_BYTES), Base64 decoding failed for \"{\"$ne\":null}\"",
          status: "INVALID_ARGUMENT",
        },
      }),
      injection: "nosql",
      phase: "observe",
    }],
    observations: [{
      type: "proxy",
      kind: "nosql",
      status: "confirmed",
      signal: true,
      field: "POST https://www.googleapis.com/certificateprovisioning/v1/devicecertificates/create · query:signedRequest",
      payload: '{"$ne":null}',
      reason: "A mutated proxy request produced a NoSQL error or operator reference.",
      evidence: '400\n{"error":{"code":400,"message":"Invalid value at \'signed_request\' (TYPE_BYTES), Base64 decoding failed for \"{\"$ne\":null}\"","status":"INVALID_ARGUMENT"}}',
    }],
  };
  const signal = injectionSignals(module).find((item) => item.kind === "nosql");
  assert.ok(signal);
  assert.equal(signal.status, "needs_validation");
  assert.match(signal.title, /validation error/i);
  assert.match(signal.impact, /not confirmed/i);
  assert.match(signal.evidence.excerpt, /Base64 decoding failed/);
  assert.doesNotMatch(signal.evidence.excerpt, /signedRequest=[A-Za-z0-9_-]{200}/);
});

test("detects a blind boolean provider injection from a true/false row differential", () => {
  const module = {
    id: "injection",
    commands: [
      { id: "injection:provider:notes:0:baseline", argv: ["shell", "content", "query"], exit_code: 0, stdout: "Row: 0 _id=1, title=note", probe_id: "provider:notes:0", phase: "baseline" },
      { id: "injection:provider:notes:0:sqli-blind-or-true", argv: ["shell", "content", "query"], exit_code: 0, stdout: "Row: 0 _id=1\nRow: 1 _id=2\nRow: 2 _id=3", probe_id: "provider:notes:0", phase: "blind-true" },
      { id: "injection:provider:notes:0:sqli-blind-or-false", argv: ["shell", "content", "query"], exit_code: 0, stdout: "No result found.", probe_id: "provider:notes:0", phase: "blind-false" },
    ],
  };
  const signals = injectionSignals(module);
  const signal = signals.find((item) => item.kind === "sqli" && /blind boolean/i.test(item.title));
  assert.ok(signal);
  assert.equal(signal.status, "confirmed");
  assert.match(signal.impact, /3 row\(s\).*0/);
});

test("does not call a blind pair an injection when both sides return the same rows", () => {
  const module = {
    id: "injection",
    commands: [
      { id: "injection:provider:notes:0:baseline", argv: ["shell", "content", "query"], exit_code: 0, stdout: "Row: 0 _id=1, title=note", probe_id: "provider:notes:0", phase: "baseline" },
      { id: "injection:provider:notes:0:sqli-blind-or-true", argv: ["shell", "content", "query"], exit_code: 0, stdout: "No result found.", probe_id: "provider:notes:0", phase: "blind-true" },
      { id: "injection:provider:notes:0:sqli-blind-or-false", argv: ["shell", "content", "query"], exit_code: 0, stdout: "No result found.", probe_id: "provider:notes:0", phase: "blind-false" },
    ],
  };
  const signals = injectionSignals(module);
  assert.equal(signals.some((item) => item.kind === "sqli" && /blind boolean/i.test(item.title)), false);
});

test("builds a blind boolean proof from the actual true/false commands", () => {
  const trueCommand = `content query --uri "content://com.sample.mobile.provider/accounts" --where "x' OR '1'='1'-- -"`;
  const falseCommand = `content query --uri "content://com.sample.mobile.provider/accounts" --where "x' OR '1'='2'-- -"`;
  const module = {
    id: "injection",
    static_hints: {
      providers: [{
        authority: "com.sample.mobile.provider",
        paths: ["accounts"],
        sql: [{ table: "accounts", columns: ["id", "owner", "name"], statement: "SELECT id, owner, name FROM accounts WHERE name LIKE '%<selection>%'" }],
      }],
    },
    commands: [
      { id: "injection:provider:accounts:0:baseline", argv: ["shell", `content query --uri "content://com.sample.mobile.provider/accounts"`], exit_code: 0, stdout: "Row: 0 _id=1, owner=alice, name=Alice private account", probe_id: "provider:accounts:0", phase: "baseline", provider_uri: "content://com.sample.mobile.provider/accounts" },
      { id: "injection:provider:accounts:0:sqli-blind-or-true", argv: ["shell", trueCommand], exit_code: 0, stdout: "Row: 0 _id=1, owner=alice\nRow: 1 _id=2, owner=bob\nRow: 2 _id=3, owner=admin", probe_id: "provider:accounts:0", phase: "blind-true", provider_uri: "content://com.sample.mobile.provider/accounts" },
      { id: "injection:provider:accounts:0:sqli-blind-or-false", argv: ["shell", falseCommand], exit_code: 0, stdout: "No result found.", probe_id: "provider:accounts:0", phase: "blind-false", provider_uri: "content://com.sample.mobile.provider/accounts" },
    ],
  };
  const signal = injectionSignals(module).find((item) => item.kind === "sqli" && /blind boolean/i.test(item.title));
  assert.ok(signal);
  assert.equal(signal.proof_of_concept.technique, "Boolean-based blind");
  assert.match(signal.proof_of_concept.code, /True condition \(3 row\(s\)\)/);
  assert.match(signal.proof_of_concept.code, /False condition \(0 row\(s\)\)/);
  assert.match(signal.command, /^adb shell 'content query/);
  assert.match(signal.command, /OR/);
  assert.match(signal.payload, /OR '1'='1/);
  assert.match(signal.proof_of_concept.request.false_command, /^adb shell 'content query/);
  assert.match(signal.proof_of_concept.request.false_command, /OR/);
  assert.ok(signal.proof_of_concept.further_exploitation.some((item) => /FROM accounts/.test(item)));
  assert.ok(signal.proof_of_concept.further_exploitation.some((item) => /projection.*sqlite_master/.test(item)));
  assert.equal(signal.proof_of_concept.further_exploitation.some((item) => /FROM Alice/.test(item)), false);
});

test("taps the action button after an exported-activity command payload", () => {
  const reviewId = "tap-fixture";
  const sourceDir = path.join(process.env.DATA_DIR, "reviews", reviewId, "_decompiled", "com", "sample", "mobile");
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, "DiagnosticsActivity.java"), `
    package com.sample.mobile;
    public class DiagnosticsActivity extends android.app.Activity {
      protected void onCreate(android.os.Bundle bundle) {
        android.widget.EditText host = (android.widget.EditText) findViewById(R.id.diagnostics_host);
        android.widget.Button run = (android.widget.Button) findViewById(R.id.diagnostics_run);
        String extra = getIntent().getStringExtra("host");
        if (extra != null) host.setText(extra);
        run.setOnClickListener(view -> {
          Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", "ping -c 1 " + host.getText().toString()});
        });
      }
    }`);
  const apk = {
    package: "com.sample.mobile",
    min_sdk: 24,
    target_sdk: 34,
    flags: {},
    permissions: [],
    components: {
      activities: [{ name: "com.sample.mobile.DiagnosticsActivity", exported: true }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: {} },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    review: { id: reviewId },
    requested: ["injection"],
    allowStateChanging: true,
    maxComponents: 5,
    maxDeepLinks: 5,
  });
  const injection = plan.modules.find((module) => module.id === "injection");
  assert.ok(injection, "the injection module should be eligible for an exported activity with an extra and a shell sink");
  assert.notEqual(injection.kind, "skip");
  const ids = injection.commands.map((command) => command.id);
  const tap = injection.commands.find((command) => /:command:tap$/.test(command.id));
  assert.ok(tap, `expected a tap command, got ${ids.join(", ")}`);
  assert.equal(tap.tap_action, true);
  assert.ok(injection.commands.some((command) => /:command:observe-ui$/.test(command.id)));
  assert.ok(injection.commands.some((command) => (
    command.injection === "command"
    && /am start -n com\.sample\.mobile\/com\.sample\.mobile\.DiagnosticsActivity --es host/.test(String(command.argv?.[1] || ""))
  )));
});

test("confirms command injection when a simulated tap produces command output", () => {
  const probeId = "component-extra:com.test.DiagnosticsActivity:host:command";
  const module = {
    id: "injection",
    commands: [
      { id: "injection:extra:com.test.DiagnosticsActivity:host:command", argv: ["shell", "am start -n com.test/.DiagnosticsActivity --es host '; id'"], phase: "payload", exit_code: 0, stdout: "Starting: Intent", injection: "command", probe_id: probeId },
      { id: "injection:extra:com.test.DiagnosticsActivity:host:command:tap", argv: ["shell", "input", "tap", "360", "622"], phase: "payload", exit_code: 0, stdout: "Tapped RUN TEST at 360,622", injection: "command", probe_id: probeId },
      { id: "injection:extra:com.test.DiagnosticsActivity:host:command:observe", argv: ["shell", "logcat", "-d", "-t", "200"], phase: "observe", exit_code: 0, stdout: "", probe_id: probeId },
      { id: "injection:extra:com.test.DiagnosticsActivity:host:command:observe-ui", argv: ["shell", "uiautomator dump /sdcard/window_dump.xml"], phase: "observe", exit_code: 0, stdout: 'text="uid=10123(u0_a123) gid=10123(u0_a123)"', probe_id: probeId },
    ],
  };
  const signal = injectionSignals(module).find((item) => item.kind === "command_injection");
  assert.equal(signal?.status, "confirmed");
  assert.match(signal.proof_of_concept.code, /am start -n com\.test\/\.DiagnosticsActivity/);
  assert.match(signal.proof_of_concept.code, /input tap 360 622/);
  assert.ok(signal.proof_of_concept.steps.some((step) => /action button/i.test(step)));
});

test("only runs SQLi probes for provider arguments the source interpolates", () => {
  const reviewId = "provider-injection-fixture";
  const sourceDir = path.join(process.env.DATA_DIR, "reviews", reviewId, "_decompiled", "com", "sample", "mobile");
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, "LabProvider.java"), `
    package com.sample.mobile;
    public class LabProvider extends android.content.ContentProvider {
      private static final String AUTHORITY = "com.sample.mobile.provider";
      static final String CREATE = "CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT)";
      public android.database.Cursor query(android.net.Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return db.getReadableDatabase().rawQuery("SELECT id, owner, name, details, balance FROM accounts WHERE name LIKE '%" + (selection == null ? "" : selection) + "%'", null);
      }
    }`);
  const apk = {
    package: "com.sample.mobile",
    min_sdk: 24,
    target_sdk: 34,
    flags: {},
    permissions: [],
    components: {
      activities: [],
      services: [],
      receivers: [],
      providers: [{ name: "com.sample.mobile.LabProvider", authorities: ["com.sample.mobile.provider"], exported: true }],
    },
    dex: { api_hits: {} },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    review: { id: reviewId },
    requested: ["injection"],
    allowStateChanging: true,
    maxComponents: 5,
    maxDeepLinks: 5,
  });
  const injection = plan.modules.find((module) => module.id === "injection");
  const ids = injection.commands.map((command) => command.id);
  assert.ok(ids.some((id) => /sqli-blind-or-true/.test(id)), "selection probes should still run");
  assert.equal(ids.some((id) => /sqli-schema-projection|sqli-sort/.test(id)), false, "projection and sort probes should be skipped when the provider ignores those arguments");
  const seed = injection.commands.find((command) => /injection:seed:/.test(command.id));
  const cleanup = (injection.cleanup_commands || []).find((command) => /injection:cleanup:/.test(command.id));
  assert.ok(seed, "an exported provider should get a marker seed");
  assert.match(seed.argv.join(" "), /content insert .*--bind name:s:HELIOSCAN_PROBE_/);
  assert.ok(cleanup, "the seeded marker should be cleaned up after the dump");
  assert.match(cleanup.argv.join(" "), /content delete .*--where/);
  assert.equal(injection.commands.some((command) => /injection:cleanup:/.test(command.id)), false);
  assert.ok(injection.approval, "provider mutations must require approval");
  assert.ok(injection.approval.actions.some((action) => /seed|insert/i.test(action.label || "")));
  assert.ok(injection.approval.actions.some((action) => /delete|remove/i.test(action.label || "")));
});

test("skips shared hosting preview domains declared as App Links", () => {
  const apk = {
    package: "com.example.app",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [{
        name: "com.example.app.MainActivity",
        exported: true,
        intent_filters: [{
          actions: ["android.intent.action.VIEW"],
          data: [
            { scheme: "https", host: "preview.example.pages.dev", pathPrefix: "/community" },
            { scheme: "https", host: "app.example.test", pathPrefix: "/community" },
            { scheme: "sample", host: "community" },
          ],
        }],
      }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: {} },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    requested: ["deep_links", "injection"],
    allowStateChanging: true,
    maxComponents: 5,
    maxDeepLinks: 5,
  });
  const deepLinks = plan.modules.find((module) => module.id === "deep_links");
  const deepText = JSON.stringify(deepLinks.commands);
  assert.equal(deepText.includes("pages.dev"), false);
  assert.ok(deepText.includes("app.example.test"));
  const injection = plan.modules.find((module) => module.id === "injection");
  const injectionText = JSON.stringify(injection.commands);
  assert.equal(injectionText.includes("pages.dev"), false);
});


test("scope review exposes shared hosts and approved hosts become probeable", () => {
  const apk = {
    package: "com.example.app",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [{
        name: "com.example.app.MainActivity",
        exported: true,
        intent_filters: [{
          actions: ["android.intent.action.VIEW"],
          data: [
            { scheme: "https", host: "preview.example.pages.dev", pathPrefix: "/community" },
            { scheme: "https", host: "app.example.test", pathPrefix: "/community" },
          ],
        }],
      }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: {} },
  };
  const pending = androidScopeReview({ apk }, {});
  assert.equal(pending.length, 1);
  assert.equal(pending[0].host, "preview.example.pages.dev");
  assert.equal(pending[0].status, "pending");

  const approved = androidScopeReview({ apk }, { approved_hosts: ["preview.example.pages.dev"] });
  assert.equal(approved[0].status, "approved");

  const plan = buildAndroidSuite({
    context: { apk },
    requested: ["deep_links"],
    allowStateChanging: true,
    maxComponents: 5,
    maxDeepLinks: 5,
    approvedHosts: ["preview.example.pages.dev"],
  });
  const deepLinks = plan.modules.find((module) => module.id === "deep_links");
  assert.ok(JSON.stringify(deepLinks.commands).includes("pages.dev"));
});

test("does not classify a redirect probe as XSS from a stale console line", () => {
  const probeId = "component-extra:com.test.AdActivity:url:redirect";
  const module = {
    id: "injection",
    commands: [
      { id: "injection:extra:com.test.AdActivity:url:redirect:prepare", argv: ["shell", "logcat", "-c"], phase: "prepare", exit_code: 0, probe_id: probeId },
      { id: "injection:extra:com.test.AdActivity:url:redirect", argv: ["shell", "am start"], phase: "payload", exit_code: 0, injection: "redirect", probe_id: probeId, stdout: "Starting: Intent { ... --es url \"https://example.invalid/redirect\" }" },
      { id: "injection:extra:com.test.AdActivity:url:redirect:observe", argv: ["shell", "logcat", "-d", "-t", "200"], phase: "observe", exit_code: 0, probe_id: probeId, stdout: "I/chromium: [INFO:CONSOLE(1)] \"HELIOSCAN_XSS\", source:  (1)" },
    ],
  };
  const signals = injectionSignals(module);
  assert.equal(signals.some((signal) => signal.kind === "xss"), false);
});

test("reports exported URL forwarding separately from XSS", () => {
  const probeId = "component-extra:com.test.AdActivity:url:redirect";
  const module = {
    id: "injection",
    static_hints: {
      deep_links: [{ component: "com.test.AdActivity", activity: "AdActivity", extras: ["url"], sinks: ["WebView.loadUrl", "activity"] }],
    },
    commands: [
      { id: "injection:extra:com.test.AdActivity:url:redirect:prepare", argv: ["shell", "logcat", "-c"], phase: "prepare", exit_code: 0, probe_id: probeId },
      { id: "injection:extra:com.test.AdActivity:url:redirect", argv: ["shell", "am start"], phase: "payload", exit_code: 0, injection: "redirect", probe_id: probeId, stdout: "Starting: Intent { ... --es url \"https://example.invalid/redirect\" }" },
      { id: "injection:extra:com.test.AdActivity:url:redirect:observe", argv: ["shell", "logcat", "-d", "-t", "200"], phase: "observe", exit_code: 0, probe_id: probeId, stdout: "I/chromium: [INFO:CONSOLE(1)] \"unrelated\"" },
    ],
  };
  const signal = injectionSignals(module).find((item) => item.kind === "url_forwarding");
  assert.ok(signal);
  assert.equal(signal.status, "needs_validation");
  assert.match(signal.title, /WebView/);
  assert.ok(signal.mastg.some((item) => item.id === "MASTG-TEST-0027"));
  assert.ok(signal.mastg.some((item) => item.id === "MASTG-TEST-0029"));
  assert.ok(signal.mastg.some((item) => item.id === "MASTG-TEST-0394"));
  assert.ok(signal.owasp.some((item) => item.id === "M4"));
});

test("confirms URL forwarding when the external URL appears in runtime output", () => {
  const probeId = "component-extra:com.test.AdActivity:url:redirect";
  const module = {
    id: "injection",
    static_hints: {
      deep_links: [{ component: "com.test.AdActivity", activity: "AdActivity", extras: ["url"], sinks: ["WebView.loadUrl"] }],
    },
    commands: [
      { id: "injection:extra:com.test.AdActivity:url:redirect", argv: ["shell", "am start"], phase: "payload", exit_code: 0, injection: "redirect", probe_id: probeId, stdout: "Starting: Intent { ... --es url \"https://example.invalid/redirect\" }" },
      { id: "injection:extra:com.test.AdActivity:url:redirect:observe", argv: ["shell", "logcat", "-d", "-t", "200"], phase: "observe", exit_code: 0, probe_id: probeId, stdout: "I/chromium: [INFO:CONSOLE(1)] \"https://example.invalid/redirect\", source: https://example.invalid/redirect" },
    ],
  };
  const signal = injectionSignals(module).find((item) => item.kind === "url_forwarding");
  assert.ok(signal);
  assert.equal(signal.status, "confirmed");
  assert.equal(signal.confidence, "high");
});

test("a plain 1=1 versus 1=0 provider query is not SQL injection", () => {
  const probeId = "provider:com.example.Provider:trackerusers";
  const base = {
    probe_id: probeId,
    provider_uri: "content://com.example.Provider/trackerusers",
    injection: "sqli",
  };
  const module = {
    id: "injection",
    static_hints: { providers: [{ authority: "com.example.Provider", paths: ["trackerusers"], sql: [{ table: "names", columns: ["id", "name"] }] }] },
    commands: [
      { ...base, id: "provider:com.example.Provider:trackerusers:baseline", argv: ["shell", "content query"], stdout: "Row: 0 id=1, name=HELIOSCAN_PROBE_x", stderr: "" },
      { ...base, id: "provider:com.example.Provider:trackerusers:sqli-true", argv: ["shell", "content query --where 1=1"], stdout: "Row: 0 id=1, name=HELIOSCAN_PROBE_x", stderr: "" },
      { ...base, id: "provider:com.example.Provider:trackerusers:sqli-false", argv: ["shell", "content query --where 1=0"], stdout: "No result found.", stderr: "" },
    ],
  };
  const signals = injectionSignals(module);
  assert.equal(signals.some((signal) => signal.kind === "sqli" && /boolean/i.test(signal.title || "")), false);
});

test("confirms a provider SQL injection from a blind boolean differential even when a syntax probe errored", () => {
  const base = { exit_code: 0, stderr: "" };
  const module = {
    id: "injection",
    static_hints: { providers: [] },
    observations: [],
    commands: [
      { ...base, id: "injection:provider:X:0:baseline", argv: ["shell", "content query --uri content://x/users"], probe_id: "provider:X:0", phase: "baseline", stdout: "Row: 0 id=1, name=alice\nRow: 1 id=2, name=bob\n" },
      { ...base, id: "injection:provider:X:0:sqli-true", argv: ["shell", "content query --uri content://x/users --where \"1=1\""], probe_id: "provider:X:0", injection: "sqli", stdout: "No result found.\n" },
      { ...base, id: "injection:provider:X:0:sqli-false", argv: ["shell", "content query --uri content://x/users --where \"1=0\""], probe_id: "provider:X:0", injection: "sqli", stdout: "No result found.\n" },
      { ...base, id: "injection:provider:X:0:sqli-quote", argv: ["shell", "content query --uri content://x/users --where \"1'\""], probe_id: "provider:X:0", injection: "sqli", stdout: "", stderr: "SQLiteException: unrecognized token: \"1'\"\n" },
      { ...base, id: "injection:provider:X:0:sqli-blind-or-true", argv: ["shell", "content query --uri content://x/users --where \"x' OR '1'='1'-- -\""], probe_id: "provider:X:0", injection: "sqli", stdout: "Row: 0 id=1, name=alice\nRow: 1 id=2, name=bob\n" },
      { ...base, id: "injection:provider:X:0:sqli-blind-or-false", argv: ["shell", "content query --uri content://x/users --where \"x' OR '1'='2'-- -\""], probe_id: "provider:X:0", injection: "sqli", stdout: "No result found.\n" },
    ],
  };
  const signals = injectionSignals(module);
  const confirmed = signals.filter((signal) => signal.kind === "sqli" && signal.status === "confirmed");
  assert.equal(confirmed.length, 1);
  assert.match(confirmed[0].title, /boolean/i);
});

test("applyAndroidScanResults promotes a blind provider differential into a confirmed finding", () => {
  const base = { exit_code: 0, stderr: "" };
  const module = {
    id: "injection",
    label: "Injection and OWASP probes",
    kind: "commands",
    status: "confirmed",
    reason: "Provider SQL injection confirmed: the true condition returned 2 row(s) and the matching false condition returned 0 row(s).",
    static_hints: { providers: [] },
    observations: [],
    commands: [
      { ...base, id: "injection:provider:X:0:baseline", argv: ["shell", "content query --uri content://x/users"], probe_id: "provider:X:0", phase: "baseline", stdout: "Row: 0 id=1, name=alice\nRow: 1 id=2, name=bob\n" },
      { ...base, id: "injection:provider:X:0:sqli-blind-or-true", argv: ["shell", "content query --uri content://x/users --where \"x' OR '1'='1'-- -\""], probe_id: "provider:X:0", injection: "sqli", stdout: "Row: 0 id=1, name=alice\nRow: 1 id=2, name=bob\n" },
      { ...base, id: "injection:provider:X:0:sqli-blind-or-false", argv: ["shell", "content query --uri content://x/users --where \"x' OR '1'='2'-- -\""], probe_id: "provider:X:0", injection: "sqli", stdout: "No result found.\n" },
    ],
  };
  const document = { findings: [], summary: {} };
  applyAndroidScanResults({ document, modules: [module], target: "android://local-emulator" });
  const finding = (document.findings || []).find((item) => /boolean|SQL injection/i.test(String(item.title || "")));
  assert.ok(finding, "expected a SQL injection finding");
  assert.equal(finding.status, "confirmed");
  assert.equal(finding.dynamic_validation?.module, "injection");
});

test("UI injection probes include a blind SQL true/false pair", () => {
  const apk = {
    package: "com.test",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [],
      services: [],
      receivers: [],
      providers: [{ name: "com.test.Provider", exported: true, authorities: ["com.test.provider"] }],
    },
    dex: { api_hits: {}, urls: [] },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    requested: ["injection"],
    allowStateChanging: true,
  });
  const injection = plan.modules.find((module) => module.id === "injection");
  const ids = (injection?.ui_payloads || []).map((payload) => payload.id);
  assert.ok(ids.includes("sqli-blind-true"));
  assert.ok(ids.includes("sqli-blind-false"));
});

test("applyAndroidScanResults promotes a boolean UI oracle observation", () => {
  const module = {
    id: "injection",
    label: "Injection and OWASP probes",
    kind: "commands",
    status: "confirmed",
    reason: "The app returned true for a SQL true-condition payload and false for the matching false-condition payload.",
    static_hints: { providers: [] },
    observations: [{
      type: "injection.sqli",
      kind: "sqli",
      status: "confirmed",
      signal: true,
      reason: "The app returned true for a SQL true-condition payload and false for the matching false-condition payload, indicating a boolean-based blind SQL injection oracle.",
      field: "search_query",
      payload: "zz' OR 1=1--",
      evidence: "True: Match: true\nFalse: Match: false",
    }],
    commands: [{
      id: "injection:ui:0:sqli-blind-true:observe",
      argv: ["shell", "uiautomator dump"],
      exit_code: 0,
      stdout: "Match: true",
      phase: "observe",
      injection: "sqli-blind-true",
    }],
  };
  const document = { findings: [], summary: {} };
  applyAndroidScanResults({ document, modules: [module], target: "android://local-emulator" });
  const finding = (document.findings || []).find((item) => /SQL injection through app input/i.test(String(item.title || "")));
  assert.ok(finding, "expected a UI SQL injection finding");
  assert.equal(finding.status, "confirmed");
  assert.equal(finding.dynamic_validation?.module, "injection");
  assert.equal(finding.dynamic_validation.commands.length, 0);
  assert.equal(String(finding.proof_of_concept?.code || "").includes("keyevent"), false);
  assert.match(finding.proof_of_concept?.result || "", /Match: true/);
  assert.match(finding.proof_of_concept?.result || "", /Match: false/);
});

test("a UI SSRF observation keeps the sink output and drops keyevent taps", () => {
  const module = {
    id: "injection",
    label: "Injection and OWASP probes",
    kind: "commands",
    status: "confirmed",
    commands: [{ id: "injection:extra:OtherActivity:path:xss-js", argv: ["shell", "am", "start", "-n", "com.test/.Other"], stdout: "Starting" }],
    observations: [{
      type: "injection.ssrf",
      kind: "ssrf",
      status: "confirmed",
      signal: true,
      field: "Preview URL",
      payload: "http://docs.example.local@127.0.0.1:8100/api/health",
      reason: "The app displayed an upstream response for a URL typed into the form.",
      evidence: "Upstream status: 200\n{\"ok\":true,\"service\":\"lab\"}",
      commands: [
        { label: "Type payload", command: "adb shell input keyevent 36 48", stdout: "field_text=http://docs.example.local@127.0.0.1:8100/api/health" },
        { label: "Submit", command: "adb shell input tap 433 747", stdout: "" },
        { label: "Observe", command: "adb shell uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml", stdout: "Upstream status: 200" },
      ],
    }],
  };
  const document = { findings: [], summary: {} };
  applyAndroidScanResults({ document, modules: [module], target: "android://local-emulator" });
  const finding = document.findings.find((item) => /ssrf sink/i.test(item.title));
  assert.ok(finding);
  assert.equal(String(finding.proof_of_concept.code || "").includes("keyevent"), false);
  assert.equal(String(finding.proof_of_concept.code || "").includes("input tap"), false);
  assert.match(finding.proof_of_concept.result, /Upstream status: 200/);
  assert.equal(finding.dynamic_validation.commands.some((command) => /OtherActivity/.test(JSON.stringify(command))), false);
  assert.equal(JSON.stringify(finding.evidence).includes("keyevent"), false);
});


test("generated Android am start probes always target the package explicitly", () => {
  const apk = {
    package: "com.test.app",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [{
        name: "com.test.app.MainActivity",
        exported: true,
        intent_filters: [{
          actions: ["android.intent.action.VIEW"],
          data: [
            { scheme: "demo", host: "open", pathPrefix: "/item" },
            { scheme: "content", host: "*", pathPattern: "/.*" },
          ],
        }],
      }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: {} },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    requested: ["deep_links", "injection", "webview"],
    allowStateChanging: true,
    maxComponents: 5,
    maxDeepLinks: 5,
  });
  const commands = plan.modules.flatMap((module) => [
    ...(module.commands || []),
    ...(module.pre_commands || []),
  ]);
  const amStarts = commands.filter((command) => /(?:^|\s)am start(?:\s|$)/.test((command.argv || []).join(" ")));
  assert.ok(amStarts.length > 0);
  for (const command of amStarts) {
    const line = command.argv.join(" ");
    assert.match(line, /-n com\.test\.app\/com\.test\.app\.MainActivity/, `implicit am start: ${line}`);
  }
});

test("injection module is applicable to launchable hybrid/WebView apps without exported providers or deep links", () => {
  const apk = {
    package: "com.test.hybrid",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [{
        name: "com.test.hybrid.MainActivity",
        exported: true,
        intent_filters: [{ actions: ["android.intent.action.MAIN"], categories: ["android.intent.category.LAUNCHER"] }],
      }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: { webview_javascript: true, javascript_interface: true }, urls: [] },
  };
  const defaultPlan = buildAndroidSuite({
    context: { apk },
    requested: ["injection"],
    allowStateChanging: true,
  });
  assert.equal(defaultPlan.modules.find((module) => module.id === "injection")?.kind, "skip");
  assert.equal(defaultPlan.deep_ui_discovery, false);
  const plan = buildAndroidSuite({
    context: { apk },
    requested: ["injection"],
    allowStateChanging: true,
    deepUiDiscovery: true,
  });
  const injection = plan.modules.find((module) => module.id === "injection");
  assert.ok(injection);
  assert.notEqual(injection.kind, "skip");
  assert.ok(Array.isArray(injection.ui_payloads) && injection.ui_payloads.length > 0);
  assert.equal(injection.deep_ui_discovery, true);
  assert.equal(plan.deep_ui_discovery, true);
});

test("deep UI discovery is enabled only when explicitly requested for a test package", () => {
  const apk = {
    package: "com.test.hybrid",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [{
        name: "com.test.hybrid.MainActivity",
        exported: true,
        intent_filters: [{ actions: ["android.intent.action.MAIN"], categories: ["android.intent.category.LAUNCHER"] }],
      }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: { webview_javascript: true }, urls: [] },
  };
  const approved = buildAndroidSuite({
    context: { apk },
    requested: ["injection"],
    allowStateChanging: true,
    deepUiDiscovery: true,
  });
  assert.equal(approved.deep_ui_discovery, true);
  assert.equal(approved.modules.find((module) => module.id === "injection")?.deep_ui_discovery, true);
});

test("injection module stays skipped only when no provider, deep link, WebView, or launcher exists", () => {
  const apk = {
    package: "com.test.empty",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: { activities: [], services: [], receivers: [], providers: [] },
    dex: { api_hits: {}, urls: [] },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    requested: ["injection"],
    allowStateChanging: true,
  });
  const injection = plan.modules.find((module) => module.id === "injection");
  assert.ok(injection);
  assert.equal(injection.kind, "skip");
  assert.match(injection.reason, /No exported providers or deep links are available for injection probes/);
});

test("packaged WebView assets build a static route, field, link, and endpoint catalog", async () => {
  const { webviewAssetCatalog } = await import("../src/dynamic/android-suite.js");
  const reviewId = "asset-catalog-review";
  const publicDir = path.join(process.env.DATA_DIR, "reviews", reviewId, "_apktool", "assets", "public");
  fs.mkdirSync(publicDir, { recursive: true });
  fs.writeFileSync(path.join(publicDir, "index.html"), `
    <form id="login-form" action="/api/session?token=do-not-store" method="post">
      <label for="user">Email address</label>
      <input id="user" name="email" type="email" placeholder="Email address" autocomplete="username">
      <input id="pass" name="password" type="password" placeholder="Password">
      <a href="/login">Sign in</a>
      <a href="/reset?token=do-not-store">Reset password</a>
      <a href="https://help.example.test/account">Help</a>
    </form>
  `);
  fs.writeFileSync(path.join(publicDir, "main.js"), `
    const routes = [{ path: \`home\` }, { path: \`login\` }, { path: \`news-detail/:id\` }];
    const api = "https://api.example.test/v1/members?api_key=secret";
    const config = { formControlName: "memberId", placeholder: "Search posts" };
  `);
  const catalog = webviewAssetCatalog({ id: reviewId });
  assert.ok(catalog.routes.includes("login"));
  assert.ok(catalog.routes.includes("news-detail/:id"));
  assert.ok(catalog.fields.some((field) => field.placeholder === "Email address"));
  assert.ok(catalog.fields.some((field) => field.form_control === "memberId"));
  assert.ok(catalog.links.some((link) => link.path === "/login"));
  assert.ok(catalog.links.every((link) => !String(link.href || "").includes("do-not-store")));
  assert.ok(catalog.endpoints.some((endpoint) => endpoint.url === "https://api.example.test/v1/members"));
  assert.equal(JSON.stringify(catalog).includes("do-not-store"), false);
  assert.equal(JSON.stringify(catalog).includes("secret"), false);
});

test("injection plan carries the packaged WebView catalog and WebView API seeds", async () => {
  const reviewId = "asset-plan-review";
  const publicDir = path.join(process.env.DATA_DIR, "reviews", reviewId, "_apktool", "assets", "public");
  fs.mkdirSync(publicDir, { recursive: true });
  fs.writeFileSync(path.join(publicDir, "main.js"), `
    const routes = [{ path: \`login\` }];
    fetch("https://api.example.test/v1/search");
  `);
  const apk = {
    package: "com.test.hybrid",
    min_sdk: 24,
    target_sdk: 35,
    flags: {},
    permissions: [],
    components: {
      activities: [{
        name: "com.test.hybrid.MainActivity",
        exported: true,
        intent_filters: [{ actions: ["android.intent.action.MAIN"], categories: ["android.intent.category.LAUNCHER"] }],
      }],
      services: [],
      receivers: [],
      providers: [],
    },
    dex: { api_hits: { webview_javascript: true }, urls: [] },
  };
  const plan = buildAndroidSuite({
    context: { apk },
    review: { id: reviewId },
    requested: ["injection"],
    allowStateChanging: true,
    deepUiDiscovery: true,
  });
  const injection = plan.modules.find((module) => module.id === "injection");
  assert.ok(injection);
  assert.equal(injection.webview_surface, true);
  assert.ok(injection.static_hints.asset_catalog.routes.includes("login"));
  assert.ok(injection.proxy_seeds.some((seed) => seed.url === "https://api.example.test/v1/search"));
});

test("hybrid WebView runtime discovery extracts shadow DOM inputs and probes them through Frida", async () => {
  const fsModule = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const catalogScript = fsModule.readFileSync(path.join(root, "android-runner", "frida", "ui_catalog.js"), "utf8");
  const probeScript = fsModule.readFileSync(path.join(root, "android-runner", "frida", "ui_probe.js"), "utf8");
  const runnerSource = fsModule.readFileSync(path.join(root, "android-runner", "server.mjs"), "utf8");
  assert.match(catalogScript, /shadowRoot/);
  assert.match(catalogScript, /evaluateJavascript/);
  assert.match(catalogScript, /webview\.dom\.catalog/);
  assert.match(catalogScript, /href_path/);
  assert.match(probeScript, /InputEvent/);
  assert.match(probeScript, /Object\.getOwnPropertyDescriptor\(HTMLInputElement\.prototype, "value"\)/);
  assert.match(probeScript, /requestSubmit/);
  assert.match(probeScript, /webview\.ui\.probe\.after/);
  assert.match(runnerSource, /collectWebViewDomCatalog/);
  assert.match(runnerSource, /runWebViewDomProbe/);
  assert.match(runnerSource, /uiNavigationCandidates/);
  assert.match(runnerSource, /type: "ui\.screen"/);
  assert.match(runnerSource, /type: "ui\.asset_catalog"/);
  assert.match(runnerSource, /source: "webview_dom"/);
  assert.match(runnerSource, /const deepUiDiscovery = module\?\.deep_ui_discovery === true/);
  assert.match(runnerSource, /const wantsWebViewCatalog = deepUiDiscovery && module\?\.webview_surface !== false/);
  assert.match(runnerSource, /Deep UI\/WebView discovery is disabled/);
  assert.match(runnerSource, /while \(deepUiDiscovery && !fields\.length/);
});
