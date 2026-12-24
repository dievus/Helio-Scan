import assert from "node:assert/strict";
import test from "node:test";

import { applyAndroidScanResults } from "../src/dynamic/android-suite.js";
import { applyClaimChecks } from "../src/review/claim-check.js";
import { applyImpactGate } from "../src/review/impact.js";
import { applyClassSeverity } from "../src/review/severity.js";

function document(findings) {
  return { findings, summary: { counts: {} } };
}

test("mono.absent does not confirm a managed-hook finding", () => {
  const doc = document([]);
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "mono_hooks",
      label: "Mono / .NET managed hooks",
      kind: "frida",
      status: "confirmed",
      reason: "1 risky runtime event observed: mono.absent.",
      observations: [{ type: "mono.absent" }],
      commands: [],
    }],
  });
  assert.equal(doc.findings.some((finding) => /mono/i.test(finding.title)), false);
});

test("harness bypass events are not an application defect", () => {
  const doc = document([]);
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "bypass",
      label: "Application defenses",
      kind: "frida",
      status: "confirmed",
      reason: "49 risky runtime events",
      observations: [
        { type: "bypass.emulatorCheck", bypassed: true },
        { type: "tls.sslContextBypass", bypassed: true },
        { type: "bypass.fridaCheck", bypassed: true },
      ],
      commands: [],
    }],
  });
  assert.equal(doc.findings.some((finding) => /defenses can be bypassed/i.test(finding.title)), false);
});

test("pinning validation keeps its own reason and is not confirmed by cleartext", () => {
  const doc = document([{
    id: "LO-01",
    severity: "low",
    status: "needs_validation",
    title: "Certificate pinning is not implemented",
    impact: "Pinning indicators were not detected.",
    evidence: [{ path: "upload.zip", excerpt: "pinning: false", claim: "No pinning indicator." }],
  }]);
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "network",
      label: "Network",
      kind: "network",
      status: "confirmed",
      reason: "Captured 3 requests. GET http://example.test/api/envelopes: HTTP 200 with the captured credential, HTTP 401 without it.",
      cleartext_count: 3,
      tls_failures: 1,
      url_secret_count: 0,
      observations: [{ type: "proxy.request", cleartext: true, host: "example.test" }],
      exchanges: [{ url: "http://example.test/api/envelopes" }],
      commands: [],
    }],
  });
  const pinning = doc.findings.find((finding) => /pinning is not implemented/i.test(finding.title));
  assert.equal(pinning.dynamic_validation.status, "inconclusive");
  assert.equal(pinning.android_scan_validation.status, "inconclusive");
  assert.match(pinning.android_scan_validation.reason, /pin certificates|pinning was not observed|could not be evaluated/i);
  assert.doesNotMatch(pinning.android_scan_validation.reason, /captured credential/i);
  assert.notEqual(pinning.status, "confirmed");
});

test("FLAG_SECURE observations stay one inconclusive verdict", () => {
  const doc = document([]);
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "screenshot",
      label: "Screenshot protection",
      kind: "frida",
      status: "confirmed",
      reason: "1 risky runtime event observed: screenshot.activity.",
      observations: [{ type: "screenshot.activity", secure: false, activity: "MainActivity" }],
      commands: [],
    }],
  });
  const finding = doc.findings.find((item) => /FLAG_SECURE/i.test(item.title));
  assert.ok(finding);
  assert.equal(finding.dynamic_validation.status, "inconclusive");
  assert.equal(finding.android_scan_validation.status, "inconclusive");
  assert.equal(finding.dynamic_validation.reason, finding.android_scan_validation.reason);
  assert.notEqual(finding.status, "confirmed");
});

test("an activity launch does not confirm a security impact", () => {
  const doc = document([{
    id: "ME-01",
    severity: "medium",
    status: "needs_validation",
    title: "Exported activity TlsActivity accepts external intents",
    impact: "The activity is exported.",
    component: { name: "com.example.TlsActivity" },
    evidence: [{ path: "AndroidManifest.xml", excerpt: "exported=true", claim: "TlsActivity is exported." }],
  }]);
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "components",
      label: "Components",
      kind: "commands",
      status: "confirmed",
      reason: "4 succeeded of 4 commands.",
      commands: [{
        label: "activity com.example.TlsActivity",
        status: "confirmed",
        argv: ["shell", "am start -n com.example/.TlsActivity"],
        exit_code: 0,
        stdout: "",
      }],
      observations: [],
    }],
  });
  const finding = doc.findings.find((item) => /TlsActivity/i.test(item.title));
  assert.equal(finding.dynamic_validation.status, "inconclusive");
  assert.match(finding.dynamic_validation.reason, /does not prove a security impact/);
  assert.equal(doc.findings.some((item) => /Exported activities can be launched/i.test(item.title)), false);
  assert.notEqual(finding.status, "confirmed");
});

test("a rejected object replay is attached as not confirmed", () => {
  const doc = document([{
    id: "HI-02",
    severity: "high",
    status: "needs_validation",
    title: "Envelope retrieval relies on a caller-supplied envelope ID without client-side ownership verification",
    impact: "The caller supplies the envelope id.",
    evidence: [{ path: "DocumentViewerActivity.java", excerpt: "getEnvelope(id)", claim: "Caller supplies the id." }],
  }]);
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "api_calls",
      label: "API calls",
      kind: "frida",
      status: "confirmed",
      reason: "requests observed",
      observations: [
        { type: "api.idor_candidate", method: "GET", url: "http://host.docker.internal:8100/api/envelopes/3" },
        { type: "api.idor_result", status: "protected", method: "GET", url: "http://host.docker.internal:8100/api/envelopes/3" },
      ],
      commands: [],
    }],
  });
  const finding = doc.findings.find((item) => /envelope ID/i.test(item.title));
  assert.equal(finding.dynamic_validation.status, "not_reproduced");
  assert.match(finding.dynamic_validation.reason, /rejected/);
  assert.equal(doc.findings.some((item) => /Potential IDOR|IDOR confirmed/i.test(item.title)), false);
});

test("an observed object request is attached to the ownership finding", () => {
  const doc = document([{
    id: "HI-01",
    severity: "high",
    status: "needs_validation",
    title: "Envelope retrieval relies on a caller-supplied envelope ID without client-side ownership verification",
    impact: "The caller supplies the envelope id.",
    evidence: [{ path: "DocumentViewerActivity.java", excerpt: "getEnvelope(id)", claim: "Caller supplies the id." }],
  }]);
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "api_calls",
      label: "API calls",
      kind: "frida",
      status: "confirmed",
      reason: "requests observed",
      observations: [{ type: "api.idor_candidate", method: "GET", url: "http://host.docker.internal:8100/api/envelopes/3" }],
      commands: [],
    }],
  });
  const finding = doc.findings.find((item) => /envelope ID/i.test(item.title));
  assert.equal(finding.dynamic_validation.status, "inconclusive");
  assert.match(finding.dynamic_validation.reason, /envelopes\/3/);
  assert.match(finding.dynamic_validation.reason, /not confirmed/);
  assert.equal(doc.findings.some((item) => /Potential IDOR/i.test(item.title)), false);
});

test("runtime shared preferences are not treated as a string-table inference", () => {
  const finding = {
    id: "LO-02",
    severity: "high",
    status: "confirmed",
    title: "Authentication or secret state stored in shared preferences",
    impact: "The app stores a session token in shared preferences.",
    evidence: [{
      path: "android-scan/storage_deep",
      excerpt: '<string name="session_token">[REDACTED]</string>',
      claim: "Shared preferences output.",
      runtime: true,
    }],
    dynamic_validation: { status: "confirmed", reason: "Preference file contained a session token." },
  };
  const { counts } = applyImpactGate([finding]);
  assert.notEqual(finding.impact_status, "theoretical");
  assert.notEqual(finding.severity, "low");
  assert.ok(counts.demonstrated >= 1 || finding.impact_status === "demonstrated" || finding.impact_status === "potential");
});

test("a credential replay differential stays demonstrated", () => {
  const finding = {
    id: "CR-01",
    severity: "critical",
    status: "confirmed",
    title: "Captured session credential replays outside the app",
    impact: "GET /api/envelopes: HTTP 200 with the captured credential, HTTP 401 without it.",
    evidence: [{ path: "android-scan/network", excerpt: "HTTP 200", claim: "Replay accepted.", runtime: true }],
  };
  applyImpactGate([finding], {
    dynamicResults: [{
      id: "CR-01",
      status: "confirmed",
      reason: "GET http://example.test/api/envelopes: HTTP 200 with the captured credential, HTTP 401 without it.",
      stdout: "exit 0\ncommand succeeded",
    }],
  });
  assert.equal(finding.impact_status, "demonstrated");
  assert.equal(finding.severity, "critical");
});

test("absence of pinning is the claim, not a contradiction", () => {
  const findings = [{
    id: "LO-03",
    severity: "low",
    status: "needs_validation",
    title: "Certificate pinning is not implemented",
    impact: "The package does not show pinning indicators.",
    evidence: [{ path: "apk-facts/apk-facts.json", excerpt: "certificate_pinning false", claim: "No pinning signal." }],
  }];
  applyClaimChecks(findings, { apk: { flags: {}, dex: { api_hits: {} } } });
  const claim = findings[0].claims.find((item) => item.id === "tls_pinning");
  assert.equal(claim.statement, "Certificate pinning is not configured.");
  assert.equal(claim.verdict, "supported");
});

test("documentation wording is not a file-upload class", () => {
  const finding = {
    severity: "medium",
    status: "needs_validation",
    title: "Sensitive value found: embedded-flag",
    impact: "The secret scanner detected a value in a file uploaded for review.",
    recommendation: "Remove it.",
  };
  assert.equal(applyClassSeverity(finding), null);
  assert.equal(finding.severity, "medium");
});

test("shared preference proof reads the captured file and does not launch the app", () => {
  const doc = document([]);
  applyAndroidScanResults({
    document: doc,
    review: { apk: { package: "com.sample.app" } },
    modules: [{
      id: "storage_deep",
      label: "Deep local storage",
      kind: "commands",
      status: "confirmed",
      commands: [
        { id: "storage_deep:launch", argv: ["shell", "monkey", "-p", "com.sample.app", "1"], stdout: "monkey" },
        {
          id: "storage_deep:prefs",
          argv: ["shell", "sh", "-c", "cat"],
          stdout: "--- /data/data/com.sample.app/shared_prefs/sample_prefs.xml\n<map>\n <string name=\"token\">[REDACTED:JWT]</string>\n</map>",
        },
      ],
    }],
  });
  const finding = doc.findings.find((item) => /shared preferences/i.test(item.title));
  assert.ok(finding);
  assert.match(finding.proof_of_concept.code, /run-as com\.sample\.app cat \/data\/data\/com\.sample\.app\/shared_prefs\/sample_prefs\.xml/);
  assert.equal(/monkey|<file>|sed -i/.test(finding.proof_of_concept.code), false);
  assert.equal(finding.dynamic_validation.commands.some((command) => /monkey/.test(JSON.stringify(command.argv || []))), false);
});
