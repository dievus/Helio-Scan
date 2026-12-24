import assert from "node:assert/strict";
import test from "node:test";

import { applyAndroidScanResults } from "../src/dynamic/android-suite.js";
import { applyImpactGate } from "../src/review/impact.js";
import { applyRuntimeConfirmation } from "../src/review/runtime-severity.js";

test("confirmed provider withdrawal upgrades a QA-capped low finding to critical", () => {
  const finding = {
    id: "FN-48",
    severity: "low",
    status: "confirmed",
    title: "Exported LabProvider withdrawal call lacks caller authentication and account ownership checks",
    impact: "Any app can invoke call(\"withdraw\") with an arbitrary accountId and amount and update the balance.",
    evidence: [{ path: "LabProvider.java", excerpt: "call(\"withdraw\")" }],
    qa_flags: ["negative-claim"],
    qa_reason: "Negative claim.",
    qa: { status: "needs_validation", severity: "low", flags: ["negative-claim"] },
    severity_capped: true,
    severity_capped_reason: "Final QA limited severity.",
    severity_adjudication: {
      previous: "high",
      severity: "critical",
      effect: "unauthenticated_state_change",
      basis: "Exported provider performs a caller-driven change to sensitive state.",
    },
    severity_adjudicated: true,
    evidence: [{ path: "LabProvider.java", excerpt: "withdraw" }],
  };
  const validation = {
    status: "confirmed",
    reason: "The helper APK invoked the exported provider method with the caller-supplied extras.",
    helper: { package_name: "com.helioscan.probe.p1" },
    helper_spec: { operation: "call_provider", action: "withdraw" },
    observations: [{
      operation: "call_provider",
      called: true,
      ok: true,
      method: "withdraw",
      result: { ok: true, owner: "alice", balance: 4999, flag: "FLAG{withdraw}" },
    }],
    exfil: {
      body: {
        operation: "call_provider",
        helper_package: "com.helioscan.probe.p1",
        probe: {
          operation: "call_provider",
          called: true,
          ok: true,
          method: "withdraw",
          result: { ok: true, owner: "alice", balance: 4999, flag: "FLAG{withdraw}" },
        },
      },
    },
  };
  const result = applyRuntimeConfirmation(finding, validation);
  assert.equal(result.changed, true);
  assert.equal(finding.severity, "critical");
  assert.equal(finding.impact_status, "demonstrated");
  assert.equal(finding.severity_capped, false);
  assert.equal(finding.qa_flags, undefined);
  assert.deepEqual(finding.qa.flags, []);
});

test("confirmed provider SQL data return and Binder key disclosure are upgraded from runtime evidence", () => {
  const queryFinding = {
    id: "FN-18",
    severity: "medium",
    status: "confirmed",
    title: "Exported LabProvider concatenates caller-controlled selection into raw SQL",
    impact: "Any app can query the exported provider with a crafted selection and read all account rows.",
    severity_original: "high",
    severity_capped: true,
  };
  applyRuntimeConfirmation(queryFinding, {
    status: "confirmed",
    reason: "The helper APK queried the exported provider and received 3 rows. The helper result was exfiltrated to HelioScan.",
    observations: [{
      operation: "query_provider",
      rows: 3,
      columns: ["_id", "owner", "details"],
      excerpt: "_id=1 | owner=alice | details=secret",
    }],
  });
  assert.equal(queryFinding.severity, "critical");
  assert.equal(queryFinding.severity_capped, false);
  assert.equal(queryFinding.severity_original, "critical");

  const serviceFinding = {
    id: "FN-22",
    severity: "medium",
    status: "confirmed",
    title: "Exported SampleKeyService lets any app read device key preferences",
    impact: "Any installed app can bind to the service and retrieve device keys.",
    severity_original: "high",
    severity_capped: true,
  };
  applyRuntimeConfirmation(serviceFinding, {
    status: "confirmed",
    reason: "The helper APK bound to and invoked the exported service. The helper result was exfiltrated to HelioScan.",
    observations: [{
      operation: "probe_service",
      bound: true,
      transactions: [{ code: 1, reply_size: 40, data_returned: true, reply_excerpt: "vault-key-9137" }],
    }],
  });
  assert.equal(serviceFinding.severity, "high");
  assert.equal(serviceFinding.severity_capped, false);
});

test("confirmed WebView bridge file read is critical", () => {
  const finding = {
    id: "FN-21",
    severity: "medium",
    status: "confirmed",
    title: "DocumentBridge.readFile exposes arbitrary local file reads to page JavaScript",
    impact: "A page in the preview WebView can read app-private shared preferences.",
    qa_flags: ["effect-unproven"],
  };
  applyRuntimeConfirmation(finding, {
    status: "confirmed",
    reason: "The helper APK launched the exported activity with the hosted URL; the attacker page executed JavaScript and readFile() returned 1 app-private file.",
    attacker_page: {
      result: {
        bridge_present: true,
        methods: ["getToken", "readFile"],
        files: [{ path: "/data/data/com.example/shared_prefs/lab_prefs.xml", content: "<map><string name=\"api_key\">secret</string></map>" }],
      },
    },
  });
  assert.equal(finding.severity, "critical");
  assert.equal(finding.impact_status, "demonstrated");
  assert.equal(finding.qa_flags, undefined);
});

test("Android scan helper observations confirm the finding and preserve proof output", () => {
  const finding = {
    id: "FN-01",
    severity: "low",
    status: "confirmed",
    title: "Exported LabProvider withdrawal call lacks caller authentication",
    impact: "Any app can invoke call(\"withdraw\") and update the balance.",
    component: { name: "com.example.app.LabProvider" },
    evidence: [{ path: "LabProvider.java", excerpt: "call(\"withdraw\")" }],
    qa_flags: ["negative-claim"],
    severity_capped: true,
    severity_original: "medium",
    claims: [{ id: "artifact_fact", kind: "artifact", statement: "Exported.", verdict: "supported" }],
    claim_verdict: "supported",
  };
  const document = { findings: [finding], summary: { counts: {} } };
  const observation = {
    kind: "helper_apk",
    type: "component.helper_provider_call",
    status: "confirmed",
    reason: "The helper APK confirmed the call provider behavior. Exfiltrated to HelioScan.",
    finding_id: "FN-01",
    operation: "call_provider",
    component: { kind: "provider", name: "com.example.app.LabProvider" },
    helper: { package_name: "com.helioscan.probe.p123", helper_id: "helper-1" },
    helper_spec: { operation: "call_provider", action: "withdraw", target_component: "com.example.app/com.example.app.LabProvider" },
    probe: { operation: "call_provider", called: true, ok: true, method: "withdraw", result: { ok: true, owner: "alice", balance: 4999 } },
    exfil: {
      body: {
        operation: "call_provider",
        probe: { operation: "call_provider", called: true, ok: true, method: "withdraw", result: { ok: true, owner: "alice", balance: 4999 } },
      },
    },
    proof_command: "helper app com.helioscan.probe.p123 (separate UID) → call_provider → provider com.example.app.LabProvider",
    output: "call(withdraw) ok=true\nresult: {\"balance\":4999,\"ok\":true,\"owner\":\"alice\"}",
    command_id: "component-helper:0:probe",
  };
  applyAndroidScanResults({
    document,
    modules: [{
      id: "components",
      label: "Exported component reachability",
      kind: "commands",
      status: "confirmed",
      reason: "1 succeeded of 1 command. Helper APK probes: 1 run, 1 confirmed.",
      commands: [],
      observations: [observation],
    }],
  });
  const updatedFinding = document.findings.find((item) => item.component?.name === "com.example.app.LabProvider")
    || document.findings[0];
  assert.equal(updatedFinding.severity, "critical");
  assert.equal(updatedFinding.status, "confirmed");
  assert.equal(updatedFinding.impact_status, "demonstrated");
  assert.equal(updatedFinding.android_scan_validation.status, "confirmed");
  assert.equal(updatedFinding.android_scan_validation.module, "components");
  assert.equal(updatedFinding.android_scan_validation.helper.package_name, "com.helioscan.probe.p123");
  assert.match(updatedFinding.android_scan_validation.output, /call\(withdraw\) ok=true/);
  assert.match(updatedFinding.android_scan_validation.proof_command, /separate UID/);
  assert.equal(updatedFinding.qa_flags, undefined);
  assert.ok(updatedFinding.evidence.some((item) => item.runtime && /call\(withdraw\)/.test(item.excerpt)));
});

test("impact gate preserves severity backed by a persisted confirmed runtime validation", () => {
  const finding = {
    id: "FN-48",
    severity: "critical",
    severity_original: "critical",
    status: "confirmed",
    title: "Exported LabProvider withdrawal call",
    impact: "Any app can update the balance through the exported provider.",
    dynamic_validation: {
      status: "confirmed",
      runner: "android",
      reason: "The helper APK invoked the exported provider method. The helper result was exfiltrated to HelioScan.",
    },
  };
  applyImpactGate([finding]);
  assert.equal(finding.severity, "critical");
  assert.equal(finding.impact_status, "demonstrated");
  assert.equal(finding.severity_capped, false);
});
