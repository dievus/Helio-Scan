import assert from "node:assert/strict";
import test from "node:test";

import {
  androidScanHttpConfirmation,
  condenseAndroidUiOutput,
  dynamicCandidatePlan,
  environmentBlockers,
  helperCallbackSuffix,
  isAndroidTlsProxyPoc,
  isSyntheticBasicPoc,
  sanitizeUiText,
} from "../src/review/verify.js";

// Pure gate matching the verify.js scanFallback constraints without launching runners.
function canUseScanFallback(finding, resultStatus = "not_reproduced") {
  if (resultStatus === "confirmed") return false;
  if (finding.android_scan_validation?.status !== "confirmed") return false;
  if (finding.android_scan_validation?.scope !== "direct") return false;
  if (!finding.android_scan_validation?.module) return false;
  const module = String(finding.android_scan_validation.module);
  const evidencePaths = (Array.isArray(finding.evidence) ? finding.evidence : [])
    .map((item) => String(item?.path || ""));
  const pathMatches = evidencePaths.some((item) => item === `android-scan/${module}` || item.startsWith(`android-scan/${module}/`));
  const titleHint = `${finding.title || ""} ${finding.impact || ""}`;
  const classMatches = new RegExp(module.replace(/[_-]/g, "[-_]?"), "i").test(titleHint)
    || /injection|component|webview|storage|bypass|pinning/i.test(`${module} ${titleHint}`);
  return pathMatches && classMatches;
}

test("androidScanHttpConfirmation reuses android-scan IDOR proof for HTTP PoCs", () => {
  const validation = androidScanHttpConfirmation({
    dynamic_validation: {
      kind: "android_scan",
      status: "confirmed",
      runner: "android",
      module: "idor",
    },
  });
  assert.equal(validation?.module, "idor");
  assert.equal(androidScanHttpConfirmation({
    dynamic_validation: { kind: "android_scan", status: "inconclusive", module: "idor" },
  }), null);
});

test("dynamicCandidatePlan keeps every queued candidate in order without duplicates", () => {
  const plan = dynamicCandidatePlan([
    { id: "FN-12", severity: "low", title: "Unrestricted Content Provider Exported Without Permission" },
    { id: "FN-02", severity: "high", title: "Content provider SQL injection" },
    { id: "FN-12", severity: "low", title: "Duplicate" },
    { severity: "medium", title: "Missing id" },
  ]);
  assert.deepEqual(plan, [
    { id: "FN-12", severity: "low", title: "Unrestricted Content Provider Exported Without Permission" },
    { id: "FN-02", severity: "high", title: "Content provider SQL injection" },
  ]);
});

test("authorization preconditions are not treated as missing environment setup", () => {
  const blockers = environmentBlockers({
    preconditions: [
      "Written authorization to intercept traffic for the test environment.",
      "A rooted test device or emulator where a test CA can be installed as a system trust anchor.",
      "Authorized testing only.",
    ],
  });
  assert.deepEqual(blockers, [
    "A rooted test device or emulator where a test CA can be installed as a system trust anchor.",
  ]);
});

test("pinning findings with proxy steps use the Android TLS proxy check", () => {
  const poc = {
    type: "manual",
    title: "Test for certificate pinning with an authorized TLS intercepting proxy",
    code: "# Replace <PROXY_HOST> with the authorized test proxy address.",
    expected_vulnerable: "The app completes TLS through the proxy and accepts the system-trusted test CA.",
  };
  assert.equal(isAndroidTlsProxyPoc({ title: "No certificate pinning or network security configuration is declared" }, poc), true);
  assert.equal(isAndroidTlsProxyPoc({ title: "Exported activity accepts external intents" }, poc), false);
});

test("helper callback wording distinguishes launch status from target data", () => {
  const launch = {
    evidence: {
      exfil: { body: { probe: { operation: "start_activity", started: true } } },
      capture_kind: "probe_status",
    },
  };
  assert.match(helperCallbackSuffix(launch), /probe-status callback; the payload contains no target data/);
  assert.doesNotMatch(helperCallbackSuffix(launch), /exfiltrated/i);
  const data = {
    evidence: {
      exfil: { body: { probe: { operation: "query_provider", rows: 1, excerpt: "_id=1" } } },
      capture_kind: "target_data",
    },
  };
  assert.match(helperCallbackSuffix(data), /target-derived data/);
});

test("scanFallback requires direct scope, module, and matching evidence path", () => {
  assert.equal(canUseScanFallback({
    title: "SQL injection",
    android_scan_validation: { status: "confirmed", module: "injection" },
    evidence: [{ path: "android-scan/injection", runtime: true }],
  }), false);

  assert.equal(canUseScanFallback({
    title: "SQL injection",
    android_scan_validation: { status: "confirmed", scope: "direct", module: "injection" },
    evidence: [{ path: "android-scan/injection", runtime: true }],
  }), true);

  assert.equal(canUseScanFallback({
    title: "SQL injection",
    android_scan_validation: { status: "confirmed", scope: "direct", module: "injection" },
    evidence: [{ path: "android-scan/webview", runtime: true }],
  }), false);
});


test("synthetic generic PoCs are excluded from dynamic verification", () => {
  assert.equal(isSyntheticBasicPoc({
    proof_of_concept: { type: "manual", synthetic: true },
  }), true);
  assert.equal(isSyntheticBasicPoc({
    proof_of_concept: {
      type: "manual",
      title: "Validate: Heavy Tracker Footprint",
      notes: ["Generated deterministically from static evidence; no runner execution is offered."],
    },
  }), true);
  assert.equal(isSyntheticBasicPoc({
    proof_of_concept: {
      type: "adb",
      title: "Validate activity SplashActivity",
      notes: ["A successful launch or bind confirms reachability only; impact still requires handler analysis."],
    },
  }), false);
});

test("raw Android UI hierarchy is reduced to readable UI text", () => {
  const xml = `<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0"><node text="" class="android.widget.FrameLayout" package="cn.xender"><node text="Before using XENDER" class="android.widget.TextView" /><node text="AGREE AND CONTINUE" class="android.widget.TextView" /></node></hierarchy>`;
  const summary = sanitizeUiText(`The helper APK confirmed the start activity behavior. Captured UI: ${xml}`);
  assert.match(summary, /Before using XENDER/);
  assert.match(summary, /AGREE AND CONTINUE/);
  assert.doesNotMatch(summary, /<hierarchy|<node/);
  const condensed = condenseAndroidUiOutput(xml);
  assert.match(condensed, /Captured UI text:/);
  assert.doesNotMatch(condensed, /<hierarchy|<node/);
});
