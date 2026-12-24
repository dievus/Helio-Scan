import assert from "node:assert/strict";
import test from "node:test";
import { applyAndroidScanResults, buildTestEnvironment, consolidateAndroidFindings } from "../src/dynamic/android-suite.js";
import { binderReplyReturnedData } from "../src/dynamic/binder-reply.js";
import { runtimeImpactProfile } from "../src/review/runtime-severity.js";

test("records harness build changes and their effect on the findings", () => {
  const modules = [
    {
      id: "bypass",
      label: "Application defenses",
      kind: "frida",
      status: "confirmed",
      install_method: "install-multiple",
      install_actions: [
        "Patched AndroidManifest.xml: extractNativeLibs=false → true.",
        "Re-signed 4 split APK(s) with the runner's lab key.",
        "Uninstalled the previously installed package because its signature differed from the test build.",
        "Installed the uploaded build with adb install-multiple; the installer package was spoofed as com.android.vending.",
      ],
      environment: {
        device_mode: "emulator",
        api_level: 34,
        rooted: true,
        frida: true,
        installer_spoofed: "com.android.vending",
      },
      observations: [
        { type: "bypass.emulatorCheck", bypassed: true },
        { type: "pairip.licenseSuppressed", bypassed: true },
      ],
    },
  ];

  const environment = buildTestEnvironment(modules, null);
  assert.equal(environment.ran, true);
  assert.equal(environment.modified, true);
  assert.equal(environment.device_mode, "emulator");
  assert.equal(environment.api_level, 34);
  assert.equal(environment.rooted, true);
  assert.equal(environment.frida, true);
  assert.ok(environment.actions.some((action) => /extractNativeLibs/.test(action)));
  assert.ok(environment.actions.some((action) => /Re-signed/.test(action)));
  assert.ok(environment.actions.some((action) => /spoofed/.test(action)));
  assert.ok(environment.caveats.some((caveat) => /production-signed artifact/.test(caveat)));
  assert.ok(environment.caveats.some((caveat) => /bypass or PairIP/.test(caveat)));
});

test("keeps a preinstalled build note but does not call it modified", () => {
  const environment = buildTestEnvironment([
    {
      id: "components",
      kind: "commands",
      status: "confirmed",
      install_method: "preinstalled",
      install_actions: ["Used the package already installed on the device; the harness did not install or modify the uploaded build."],
      environment: { device_mode: "external", api_level: 33, rooted: false, frida: false },
    },
  ], null);
  assert.equal(environment.ran, true);
  assert.equal(environment.modified, false);
  assert.equal(environment.install_method, "preinstalled");
  assert.equal(environment.actions.length, 1);
});

test("does not claim Frida loaded when the spawn command failed", () => {
  const environment = buildTestEnvironment([
    {
      id: "bypass",
      kind: "frida",
      status: "inconclusive",
      install_method: "install-multiple",
      commands: [{
        id: "bypass",
        argv: ["frida", "-U", "-f", "com.example.app", "-q", "-t", "30"],
        stdout: "Failed to spawn: unexpectedly timed out while waiting for app to launch",
        stderr: "",
        exit_code: 1,
      }],
      environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
    },
  ], { partial: { apk: { native_abis: ["arm64-v8a"] } } });
  assert.equal(environment.frida, false);
  assert.ok(environment.actions.some((action) => /attempted but did not attach/.test(action)));
  assert.ok(environment.modifications.some((item) => /extractNativeLibs/.test(item)));
  assert.ok(environment.modifications.some((item) => /re-signed/i.test(item)));
});

test("does not turn a Frida unpinning hook into a pinning bypass finding", () => {
  const document = { findings: [], summary: {} };
  const result = applyAndroidScanResults({
    document,
    modules: [{
      id: "ssl_pinning",
      label: "SSL/TLS pinning bypass",
      kind: "frida",
      status: "confirmed",
      observations: [
        { type: "tls.trustManagerBypass" },
        { type: "tls.trustManagerBypass" },
      ],
      environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
    }],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  assert.equal(result.added, 0);
  assert.equal((document.findings || []).length, 0);
  assert.equal(document.test_environment.frida, true);
  assert.ok(document.test_environment.actions.some((action) => /TLS inspection used a user CA/.test(action)));
});

test("consolidates repeated runtime findings with the same module root cause", () => {
  const document = { findings: [], summary: {} };
  const module = {
    id: "telephony",
    label: "Telephony and device identifiers",
    kind: "frida",
    status: "confirmed",
    reason: "Telephony identifier calls observed.",
    observations: [{ type: "telephony.androidId" }],
    environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
  };
  applyAndroidScanResults({
    document,
    modules: [module],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  const firstCount = document.findings.length;
  applyAndroidScanResults({
    document,
    modules: [module],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  assert.equal(firstCount, 1);
  assert.equal(document.findings.length, 1);
  assert.match(document.findings[0].title, /Telephony/i);
});

test("attaches the environment to the document and to Android runtime findings", () => {
  const document = {
    findings: [
      {
        id: "ME-1",
        title: "Runtime check",
        source: "android_scan",
        sources: ["android_scan"],
        dynamic_validation: { kind: "android_scan", status: "confirmed", module: "bypass" },
      },
    ],
    summary: {},
  };
  applyAndroidScanResults({
    document,
    modules: [{
      id: "bypass",
      status: "skipped",
      install_actions: ["Installed the uploaded build with adb install-multiple; the installer package was spoofed as com.android.vending."],
      environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
    }],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  assert.equal(document.test_environment.ran, true);
  assert.equal(document.test_environment.modified, true);
  const finding = document.findings[0];
  assert.equal(finding.test_environment.modified, true);
});

test("merges per-component export rows into their root-cause summary", () => {
  const findings = [
    {
      id: "FN-04",
      severity: "high",
      status: "confirmed",
      source: "llm",
      title: "First-party cleaner activities are exported with no permission or intent filter",
      evidence: [{ path: "apk-facts/AndroidManifest.xml", line_start: 32, excerpt: "summary" }],
    },
    {
      id: "FN-22",
      severity: "medium",
      status: "confirmed",
      source: "deterministic",
      title: "Exported activity MainActivity accepts external intents",
      evidence: [{ path: "AndroidManifest.xml", line_start: 74, excerpt: "MainActivity" }],
    },
    {
      id: "FN-23",
      severity: "medium",
      status: "confirmed",
      source: "deterministic",
      title: "Exported activity BatteryActivity accepts external intents",
      evidence: [{ path: "AndroidManifest.xml", line_start: 76, excerpt: "BatteryActivity" }],
    },
  ];
  const removed = consolidateAndroidFindings(findings);
  assert.equal(removed, 2);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "FN-04");
  assert.ok(findings[0].evidence.some((item) => /MainActivity/.test(item.excerpt)));
  assert.ok(findings[0].evidence.some((item) => /BatteryActivity/.test(item.excerpt)));
});

test("does not turn a Play requirements observation into a finding", () => {
  const document = { findings: [], summary: {} };
  applyAndroidScanResults({
    document,
    modules: [{
      id: "play_requirements",
      label: "Google Play requirements",
      kind: "frida",
      status: "confirmed",
      observations: [{ type: "play.installer" }, { type: "play.integrity" }],
      environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
    }],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  assert.equal(document.findings.length, 0);
});

test("does not create a PairIP licence bypass finding from hooks installed alone", () => {
  const document = { findings: [], summary: {} };
  applyAndroidScanResults({
    document,
    modules: [{
      id: "bypass",
      label: "Root/emulator defense bypass",
      kind: "frida",
      status: "confirmed",
      observations: [{ type: "pairip.hooksInstalled", hooks: 1, package: "com.example.app" }],
      environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
    }],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  assert.equal((document.findings || []).some((finding) => /PairIP/i.test(String(finding.title || ""))), false);
});

test("creates a PairIP licence bypass finding only after a suppressed response", () => {
  const document = { findings: [], summary: {} };
  applyAndroidScanResults({
    document,
    modules: [{
      id: "bypass",
      label: "Root/emulator defense bypass",
      kind: "frida",
      status: "confirmed",
      observations: [
        { type: "pairip.hooksInstalled", hooks: 1, package: "com.example.app" },
        { type: "pairip.licenseSuppressed", bypassed: true, package: "com.example.app" },
      ],
      environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
    }],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  const finding = (document.findings || []).find((item) => /PairIP/i.test(String(item.title || "")));
  assert.ok(finding);
  assert.equal(finding.status, "confirmed");
  assert.equal(finding.dynamic_validation?.status, "confirmed");
});

test("removes a stale PairIP bypass finding when this run only installed hooks", () => {
  const stale = {
    id: "FN-09",
    severity: "medium",
    status: "confirmed",
    source: "android_scan",
    sources: ["android_scan"],
    title: "PairIP license verification bypassed",
    dynamic_validation: { kind: "android_scan", status: "confirmed", module: "telephony" },
  };
  const document = { findings: [stale], summary: {} };
  applyAndroidScanResults({
    document,
    modules: [{
      id: "telephony",
      label: "Telephony and device identifiers",
      kind: "frida",
      status: "not_reproduced",
      observations: [{ type: "pairip.hooksInstalled", hooks: 1 }],
      environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
    }],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  assert.equal((document.findings || []).some((finding) => /PairIP/i.test(String(finding.title || ""))), false);
});

test("removes a stale crash finding after a clean crash sweep", () => {
  const stale = {
    id: "FN-05",
    severity: "high",
    status: "confirmed",
    source: "android_scan",
    sources: ["android_scan"],
    title: "Application crashes during Android runtime testing",
    dynamic_validation: {
      kind: "android_scan",
      status: "confirmed",
      module: "storage",
      modules: ["storage", "crashes", "bypass"],
      crash_excerpt: "Process crashed: Illegal instruction",
    },
  };
  const document = { findings: [stale], summary: {} };
  applyAndroidScanResults({
    document,
    modules: [
      {
        id: "storage",
        label: "Application storage inspection",
        kind: "frida",
        status: "confirmed",
        observations: [{ type: "storage.secret" }],
        environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
      },
      {
        id: "crashes",
        label: "Crash and ANR sweep",
        kind: "commands",
        status: "not_reproduced",
        commands: [{ id: "crashes", argv: ["shell", "monkey"], stdout: "Events injected: 200", exit_code: 0 }],
        environment: { device_mode: "emulator", api_level: 34, rooted: true, frida: true },
      },
    ],
    review: { android_scan: { status: "completed", device_mode: "emulator", api_level: 34 } },
  });
  assert.equal((document.findings || []).some((finding) => /crashes during Android runtime testing/i.test(String(finding.title || ""))), false);
});


test("Binder exception replies are not counted as returned application data", () => {
  const transaction = {
    code: 11,
    data_returned: true,
    exception: "java.lang.IllegalStateException: Bad magic number for Bundle: 0x49004c",
    reply_excerpt: "....%...B.a.d. .m.a.g.i.c. .n.u.m.b.e.r. .f.o.r. .B.u.n.d.l.e.:. .0.x.4.9.0.0.4.c.......",
  };
  assert.equal(binderReplyReturnedData(transaction), false);
  assert.equal(binderReplyReturnedData({ code: 1, data_returned: true, reply_excerpt: "....s.e.c.r.e.t...." }), true);

  const validation = {
    status: "confirmed",
    reason: "Helper bound to exported service and received rejected transactions only.",
    operation: "probe_service",
    observations: [{
      type: "component.helper_service",
      operation: "probe_service",
      status: "confirmed",
      component: { kind: "service", name: "com.example.app.AutoService" },
      probe: { bound: true, descriptor: "androidx.car.app.ICarApp", transactions: [transaction] },
      effect: { type: "data_returned", transactions: [transaction] },
    }],
  };
  const finding = { title: "Exported service AutoService is bindable by other apps", impact: "Exported service is bindable.", severity: "low" };
  assert.equal(runtimeImpactProfile(finding, validation), null);

  const document = { findings: [finding], summary: {} };
  const module = {
    id: "components",
    label: "Exported component reachability",
    kind: "commands",
    status: "confirmed",
    observations: [{
      kind: "helper_apk",
      type: "component.helper_service",
      status: "confirmed",
      operation: "probe_service",
      component: { kind: "service", name: "com.example.app.AutoService" },
      probe: validation.observations[0].probe,
      effect: validation.observations[0].effect,
      reason: "Bound to standard Android Auto service; no application data returned.",
      command_id: "component-helper:0:probe",
    }],
    commands: [{ id: "component-helper:0:probe", kind: "helper", command: "helper probe", exit_code: 0, stdout: "bound=true" }],
  };
  applyAndroidScanResults({ document, modules: [module], target: "android://local-emulator" });
  const updated = document.findings.find((item) => /AutoService/.test(String(item.title || "")));
  assert.equal(updated.severity, "low");
  assert.equal(updated.impact_status, "access");
  assert.match(String(updated.impact_reason || ""), /reachable|reachability/i);
});
