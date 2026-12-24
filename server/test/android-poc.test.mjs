import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

// Loading android-runner -> apk.js -> config creates DATA_DIR/WORKSPACES_DIR.
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-android-poc-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-android-poc-ws-"));

const { buildAndroidPoC, parseAdbCode, runAndroidTlsProxyCheck } = await import("../src/dynamic/android-runner.js");

function context({ components = {}, contentUris = [] } = {}) {
  return {
    apk: {
      package: "com.example.app",
      components: {
        activities: [],
        services: [],
        receivers: [],
        providers: [],
        ...components,
      },
      dex: { content_uris: contentUris },
    },
  };
}

function manualFinding(title, evidence = []) {
  return {
    title,
    impact: "",
    evidence,
    proof_of_concept: { type: "manual", code: "", status: "ready_for_manual_validation" },
  };
}

test("synthesizes a provider query from the evidence URI", () => {
  const finding = manualFinding("Exported content provider exposes user_pins with no permissions", [
    { excerpt: "content://com.example.app.provider.userpinsprovider/user_pins" },
    { excerpt: "<provider android:name=\"com.example.app.PinsProvider\" android:authorities=\"com.example.app.provider.userpinsprovider\" />" },
  ]);
  const plan = buildAndroidPoC(finding, {
    context: context({
      contentUris: ["content://com.example.app.provider.userpinsprovider/user_pins"],
      components: {
        providers: [{ name: "com.example.app.PinsProvider", authorities: ["com.example.app.provider.userpinsprovider"] }],
      },
    }),
  });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.equal(plan.commands[0].argv.join(" "), "shell content query --uri content://com.example.app.provider.userpinsprovider/user_pins");
});

test("synthesizes a broadcast for an exported receiver", () => {
  const finding = manualFinding("ShowDataReceiver is exported with no permission and no intent filter", [
    { excerpt: "<receiver android:name=\"com.example.app.ShowDataReceiver\" android:exported=\"true\" />" },
  ]);
  const plan = buildAndroidPoC(finding, {
    context: context({
      components: {
        receivers: [{ name: "com.example.app.ShowDataReceiver" }],
      },
    }),
  });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.match(plan.commands[0].argv.join(" "), /am broadcast .*ShowDataReceiver/);
});

test("synthesizes run-as for a debuggable finding", () => {
  const finding = manualFinding("Application is debuggable, allowing run-as and debugger attachment", [
    { excerpt: "android:debuggable=\"true\"" },
  ]);
  const plan = buildAndroidPoC(finding, { context: context() });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.equal(plan.commands[0].argv.join(" "), "shell run-as com.example.app id");
});

test("keeps the skip when nothing can be synthesized", () => {
  const plan = buildAndroidPoC(manualFinding("Some vague finding", []), { context: context() });
  assert.match(plan.skip, /No adb or local-tool commands/);
});

test("accepts structured commands that still include the adb prefix", () => {
  const finding = {
    title: "Exported activity can be launched by another app",
    evidence: [],
    proof_of_concept: {
      type: "adb",
      code: "",
      status: "ready_for_manual_validation",
      request: {
        commands: [{ command: "adb shell am start -n com.example.app/.MainActivity" }],
      },
    },
  };
  const plan = buildAndroidPoC(finding, { context: context() });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.equal(plan.commands[0].argv.join(" "), "shell am start -n com.example.app/.MainActivity");
});

test("preserves adb forward and local curl chains for loopback service PoCs", () => {
  const finding = {
    title: "Cleartext HTTP loopback service",
    impact: "The app exposes an HTTP service on 127.0.0.1:7820.",
    evidence: [],
    proof_of_concept: {
      type: "manual",
      safety: "read_only",
      status: "ready_for_manual_validation",
      code: "adb forward tcp:17820 tcp:7820 && curl -i http://127.0.0.1:17820/api/appver; adb forward --remove tcp:17820",
    },
  };
  const plan = buildAndroidPoC(finding, { context: context() });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.deepEqual(plan.commands.map((command) => `${command.kind || "adb"}:${command.argv[0]}`), [
    "adb:forward",
    "tool:curl",
    "adb:forward",
  ]);
  assert.match(plan.commands[0].argv.join(" "), /tcp:17820 tcp:7820/);
  assert.match(plan.commands[1].argv.join(" "), /http:\/\/127\.0\.0\.1:17820\/api\/appver/);
  assert.match(plan.commands[2].argv.join(" "), /--remove tcp:17820/);
});

test("turns adb logcat grep pipelines into a bounded device-shell pipeline", () => {
  const finding = {
    title: "WebView bridge logcat verification",
    impact: "",
    evidence: [],
    proof_of_concept: {
      type: "adb",
      safety: "read_only",
      code: "adb logcat -c; adb logcat -s SpoonerAndroid | grep 'page: POC_REMOTE_SCRIPT_EXECUTED'",
    },
  };
  const plan = buildAndroidPoC(finding, { context: context() });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.deepEqual(plan.commands[0].argv, ["logcat", "-c"]);
  assert.equal(plan.commands[1].argv[0], "shell");
  assert.match(plan.commands[1].argv[1], /^logcat -s SpoonerAndroid -d -t 500 \| grep 'page: POC_REMOTE_SCRIPT_EXECUTED'$/);
});

test("TLS proxy check requires state-changing approval instead of skipping on authorization", async () => {
  const result = await runAndroidTlsProxyCheck({
    reviewId: "review-tls-proxy",
    packageName: "com.example.app",
    allowStateChanging: false,
  });
  assert.equal(result.status, "skipped");
  assert.match(result.reason, /enable state-changing verification/i);
  assert.doesNotMatch(result.reason, /Written authorization|Written permission/i);
});

test("uses apksigner for modern APK signing certificates", () => {
  const finding = {
    title: "APK is signed with the Android debug certificate",
    impact: "",
    evidence: [],
    proof_of_concept: {
      type: "manual",
      code: "apksigner verify --print-certs <apk>\n# v1-only fallback: keytool -printcert -jarfile <apk>",
      status: "ready_for_manual_validation",
      safety: "read_only",
      expected_vulnerable: "The certificate subject contains CN=Android Debug.",
    },
  };
  const plan = buildAndroidPoC(finding, { context: context() });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.equal(plan.commands[0].kind, "tool");
  assert.deepEqual(plan.commands[0].argv, ["apksigner", "verify", "--print-certs", "<APK_PATH>"]);
  assert.deepEqual(plan.expect.stdout_contains, ["CN=Android Debug"]);
});

test("keeps adb backup as an executable command", () => {
  const finding = {
    title: "Android application backup is enabled",
    evidence: [],
    proof_of_concept: { type: "manual", code: "adb backup -f app.ab com.example.app", safety: "state_changing" },
  };
  const plan = buildAndroidPoC(finding, { context: context(), allowStateChanging: true });
  assert.equal(plan.dropped_backup, false);
  assert.equal(plan.commands[0].argv.join(" "), "backup -f app.ab com.example.app");
  assert.equal(plan.expect.file_exists, true);
  assert.equal(plan.expect.exit_code, 0);
});

test("decodes host-shell quoting before sending adb shell commands", () => {
  const command = "adb shell 'am start -n com.sample.mobile/com.sample.mobile.DiagnosticsActivity --es host \"; id\"'";
  const parsed = parseAdbCode(command);
  assert.deepEqual(parsed[0].argv, ["shell", 'am start -n com.sample.mobile/com.sample.mobile.DiagnosticsActivity --es host "; id"']);
  const sql = parseAdbCode("adb shell 'content query --uri \"content://x/y\" --where \"x'\\'' OR '\\''1'\\''='\\''1'\\''-- -\"'");
  assert.equal(sql[0].argv[1], 'content query --uri "content://x/y" --where "x\' OR \'1\'=\'1\'-- -"');
});

test("command-injection and blind-SQL PoCs use output expectations that survive setup commands", () => {
  const commandInjection = {
    title: "Command injection through exported activity extra host",
    impact: "The exported activity executed shell metacharacters supplied in the host extra.",
    proof_of_concept: {
      type: "adb",
      code: "adb shell 'am start -n com.example/.Diagnostics --es host \"; id\"'\nadb shell 'uiautomator dump --compressed /sdcard/w.xml >/dev/null; cat /sdcard/w.xml'",
    },
  };
  const commandPlan = buildAndroidPoC(commandInjection, { context: context() });
  assert.ok(commandPlan.expect.stdout_contains.includes("uid="));
  assert.ok(!commandPlan.expect.stdout_contains.includes("No result found."));

  const blindSql = {
    title: "Blind boolean-based SQL injection in exported content provider",
    impact: "The true condition returns rows and the false condition returns none.",
    proof_of_concept: {
      type: "adb",
      code: "adb shell 'content query --uri \"content://x/y\" --where \"1=1\"'\nadb shell 'content query --uri \"content://x/y\" --where \"1=2\"'",
    },
  };
  const sqlPlan = buildAndroidPoC(blindSql, { context: context() });
  assert.ok(sqlPlan.expect.stdout_contains.includes("Row:"));
  assert.ok(!(sqlPlan.expect.stdout_not_contains || []).includes("No result found."));
});

test("resolves the shared_preferences <file> placeholder from runtime evidence", () => {
  const finding = {
    title: "Authentication or secret state stored in shared preferences",
    impact: "Secrets are stored in shared preferences.",
    evidence: [{
      excerpt: "--- /data/data/com.example/shared_prefs/other.xml\n<map />\n--- /data/data/com.example/shared_prefs/lab_prefs.xml\n<string name=\"token\">secret</string>\n",
    }],
    proof_of_concept: {
      type: "adb",
      safety: "state_changing",
      code: "adb shell \"cat /data/data/com.example/shared_prefs/<file>.xml\"",
    },
  };
  const plan = buildAndroidPoC(finding, { context: context(), allowStateChanging: true });
  assert.ok(plan.commands.some((command) => command.argv.join(" ").includes("lab_prefs.xml")));
});

test("unresolved external placeholders are skipped instead of executed literally", () => {
  const finding = {
    title: "Exported deep link loads attacker-controlled URLs into a WebView",
    impact: "Attacker page can call the JavaScript bridge.",
    evidence: [],
    proof_of_concept: {
      type: "adb",
      code: "adb shell am start -a android.intent.action.VIEW -n com.example.app/.DeepLinkActivity -d 'app://open?url=<ATTACKER_PAGE_URL>'",
      steps: ["Host the bridge-calling page at <ATTACKER_PAGE_URL>."],
      status: "needs_environment_details",
    },
  };
  const plan = buildAndroidPoC(finding, { context: context(), allowStateChanging: true });
  assert.match(plan.skip, /ATTACKER_PAGE_URL/);
  assert.deepEqual(plan.missing, ["ATTACKER_PAGE_URL"]);
});

test("UI-driven command-injection PoCs require uid/gid output and automate input and tap", () => {
  const finding = {
    title: "OS command executed with user-controlled input",
    impact: "The app runs a shell command built from input text.",
    evidence: [],
    proof_of_concept: {
      type: "adb",
      code: "adb shell am start -n com.example.app/.DiagnosticsActivity",
      status: "ready_for_manual_validation",
      safety: "read_only",
      expected_vulnerable: "The output contains uid=... produced by the appended id command.",
      steps: [
        "Launch DiagnosticsActivity.",
        "Enter 127.0.0.1;id in the host field.",
        "Tap Run test and observe the output.",
      ],
      request: {
        commands: [{ argv: ["shell", "am", "start", "-n", "com.example.app/.DiagnosticsActivity"] }],
        expect: { exit_code: 0 },
      },
    },
  };
  const plan = buildAndroidPoC(finding, { context: context(), allowStateChanging: true });
  assert.ok(plan.expect.stdout_contains.includes("uid="));
  assert.ok(plan.expect.stdout_contains.includes("gid="));
  assert.equal(plan.expect.stdout_nonempty, undefined);
  assert.ok(plan.commands.some((command) => command.ui_input === "127.0.0.1;id"));
  assert.ok(plan.commands.some((command) => command.tap_action === true));
});

test("malformed escaped content-query SQL payload is repaired with a valid predicate", () => {
  const finding = {
    title: "Exported LabProvider concatenates caller-controlled selection into raw SQL",
    impact: "A crafted selection bypasses the name filter to read all accounts.",
    evidence: [],
    proof_of_concept: {
      type: "adb",
      code: "adb shell content query --uri content://com.example.app.provider/accounts --where \"\\'OR\\'1=\\'1\"",
      status: "ready_for_manual_validation",
      request: {
        commands: [{
          argv: ["shell", "content", "query", "--uri", "content://com.example.app.provider/accounts", "--where", "\\'OR\\'1=\\'1"],
        }],
        expect: { exit_code: 0, stdout_contains: ["Alice private account"] },
      },
    },
  };
  const plan = buildAndroidPoC(finding, { context: context(), allowStateChanging: true });
  assert.ok(plan.commands, JSON.stringify(plan));
  assert.equal(plan.commands[0].argv.at(-1), "' OR 1=1 --");
});

test("runs structured adb commands from a manual PoC with no code string", () => {
  const finding = {
    id: "FN-27",
    title: "List permissions requested by the installed APK",
    proof_of_concept: {
      type: "manual",
      code: "",
      status: "ready_for_manual_validation",
      safety: "read_only",
      request: {
        command: [{ argv: ["shell", "dumpsys", "package", "com.example.app"] }],
        commands: [{ argv: ["shell", "dumpsys", "package", "com.example.app"] }],
      },
    },
  };
  const plan = buildAndroidPoC(finding, { context: { apk: { package: "com.example.app" } } });
  assert.ok(!plan.skip);
  assert.deepEqual(plan.commands[0].argv, ["shell", "dumpsys", "package", "com.example.app"]);
});
