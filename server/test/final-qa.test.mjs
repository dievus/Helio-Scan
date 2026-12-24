import assert from "node:assert/strict";
import test from "node:test";

import { applyFinalQa } from "../src/review/final-qa.js";

function finding(overrides = {}) {
  return {
    id: "FN-01",
    severity: "medium",
    status: "confirmed",
    confidence: "high",
    title: "Finding",
    impact: "Impact.",
    evidence: [{ path: "apk-facts/AndroidManifest.xml", excerpt: "android:exported=\"true\"", claim: "Manifest fact." }],
    claims: [],
    ...overrides,
  };
}

test("negative pinning claim is not confirmed by a pinning mention", () => {
  const item = finding({
    title: "TLS pinning is not implemented",
    impact: "Traffic can be intercepted.",
    evidence: [{ path: "apk-facts/apk-facts.json", excerpt: "\"certificate_pinning\": true", claim: "Pinning inventory." }],
    claims: [{ id: "tls_pinning", kind: "config_effect", verdict: "supported", statement: "Certificate pinning is configured." }],
  });
  const summary = applyFinalQa([item]);
  assert.equal(item.status, "needs_validation");
  assert.equal(item.severity, "low");
  assert.ok(item.qa_flags.includes("negative-claim"));
  assert.ok(item.qa_flags.includes("pinning-polarity-mismatch"));
  assert.equal(summary.flagged, 1);
});

test("inventory and co-occurrence findings become informational leads", () => {
  const item = finding({
    title: "Build properties co-occur with key derivation APIs",
    impact: "Potential predictable key.",
    evidence: [{ path: "classes.dex", excerpt: "Build.MODEL; SecretKeyFactory", claim: "DEX strings." }],
    claims: [{ id: "cooccurrence", kind: "cooccurrence", verdict: "unverified", statement: "Co-occurrence only." }],
  });
  applyFinalQa([item]);
  assert.equal(item.status, "needs_validation");
  assert.equal(item.severity, "low");
  assert.equal(item.informational, true);
  assert.ok(item.qa_flags.includes("inventory-only"));
});

test("collection claim needs a path, not a permission declaration", () => {
  const item = finding({
    title: "Location, microphone, and nearby-radio collection run with background services",
    impact: "The app collects location and audio data.",
    evidence: [{ path: "apk-facts/AndroidManifest.xml", excerpt: "ACCESS_FINE_LOCATION", claim: "Permission declared." }],
    claims: [{ id: "data_collection", kind: "capability", verdict: "supported", statement: "The app collects data." }],
  });
  applyFinalQa([item]);
  assert.equal(item.status, "needs_validation");
  assert.equal(item.severity, "medium");
  assert.ok(item.qa_flags.includes("effect-unproven"));
});

test("supported and unsupported evidence claims are surfaced", () => {
  const item = finding({
    title: "Key material signals are present",
    impact: "No secret value was extracted.",
    claims: [
      { id: "keystore_material", kind: "capability", verdict: "supported", statement: "AndroidKeyStore is used." },
      { id: "evidence:AndroidKeyStore", kind: "artifact", verdict: "unsupported", statement: "Evidence proves AndroidKeyStore." },
    ],
  });
  applyFinalQa([item]);
  assert.equal(item.status, "needs_validation");
  assert.ok(item.qa_flags.includes("claim-evidence-contradiction"));
});

test("empty proof objects do not keep a confirmed status", () => {
  const item = finding({
    title: "Exported component exposes data",
    impact: "Data can be read.",
    evidence: [{ path: "classes.dex", excerpt: "exported", claim: "DEX match." }],
    proof_of_concept: { type: "manual", title: "Manual", steps: [] },
  });
  applyFinalQa([item]);
  assert.equal(item.status, "needs_validation");
  assert.ok(item.qa_flags.includes("proof-empty"));
});

test("runtime confirmation wins over static QA heuristics", () => {
  const item = finding({
    title: "TLS pinning is not implemented",
    impact: "Traffic can be intercepted.",
    dynamic_validation: { status: "confirmed", runner: "android", scope: "direct", module: "ssl_pinning" },
  });
  applyFinalQa([item]);
  assert.equal(item.status, "confirmed");
  assert.equal(item.qa_flags, undefined);
});

test("a direct manifest artifact remains confirmed", () => {
  const item = finding({
    title: "Android application backup is enabled",
    impact: "Application data may be included in backups.",
    evidence: [{ path: "apk-facts/AndroidManifest.xml", excerpt: "android:allowBackup=\"true\"", claim: "Manifest permits backup." }],
  });
  applyFinalQa([item]);
  assert.equal(item.status, "confirmed");
  assert.equal(item.severity, "medium");
});

test("signature-protected exports are downgraded", () => {
  const item = finding({
    title: "Exported service is reachable without permission",
    impact: "Other apps can bind the service.",
    evidence: [{ path: "apk-facts/AndroidManifest.xml", excerpt: "com.example.SyncService", claim: "Service is exported." }],
  });
  const apk = {
    components: { services: [{ name: "com.example.SyncService", exported: true, permission: "com.example.SIGNATURE" }] },
    permissions: [{ name: "com.example.SIGNATURE", protection_level: "signature" }],
  };
  applyFinalQa([item], { apk });
  assert.equal(item.status, "needs_validation");
  assert.equal(item.severity, "low");
  assert.ok(item.qa_flags.includes("permission-signature"));
});

test("unresolved resource IDs cannot support a confirmed claim", () => {
  const item = finding({
    title: "FileProvider path rules are exposed",
    impact: "Arbitrary files may be shared.",
    evidence: [{ path: "apk-facts/AndroidManifest.xml", excerpt: "android:resource=\"@7F110003\"", claim: "Path rules unresolved." }],
  });
  applyFinalQa([item]);
  assert.equal(item.status, "needs_validation");
  assert.equal(item.severity, "low");
  assert.ok(item.qa_flags.includes("resource-unresolved"));
});

test("source-backed hardcoded secrets keep high severity", () => {
  const item = finding({
    severity: "high",
    source: "opengrep",
    title: "AWS Access Key ID Value detected.",
    impact: "A hardcoded AWS access key is present in application source.",
    evidence: [{ path: "owasp/sat/agoat/CloudServicesActivity.java", excerpt: "AKIAIOSFODNN7EXAMPLE", claim: "Static-analysis rule matched source." }],
    claims: [{ id: "hardcoded_secret", kind: "capability", verdict: "supported", statement: "AWS key is hardcoded." }],
  });
  applyFinalQa([item]);
  assert.equal(item.severity, "high");
  assert.equal(item.status, "confirmed");
});

test("manifest-only exported components are validation leads, not confirmed", () => {
  const item = finding({
    severity: "medium",
    title: "Exported service DownloadInvoiceService is bindable by other apps",
    impact: "The service is exported without permission.",
    evidence: [{ path: "AndroidManifest.xml", excerpt: "android:exported=\"true\"", claim: "Manifest fact." }],
  });
  applyFinalQa([item]);
  assert.equal(item.status, "needs_validation");
  assert.ok(item.qa_flags.includes("export-not-exercised"));
});

test("source-backed logging and shared preferences are not downgraded by effect wording", () => {
  const logging = finding({
    source: "deterministic",
    rule_id: "det.source.logging_sensitive",
    title: "Sensitive data written to application logs",
    impact: "A logging call writes credentials. Logs are collected by crash tooling and readable through adb.",
    evidence: [{ path: "owasp/sat/agoat/InsecureLoggingActivity.java", excerpt: "Log.i(\"Info:\", str);", claim: "Source sink." }],
  });
  const preferences = finding({
    source: "deterministic",
    rule_id: "det.source.shared_preferences_secret",
    title: "Sensitive value stored in shared preferences",
    impact: "Authentication state is written to shared preferences that can be read on a rooted device.",
    evidence: [{ path: "owasp/sat/agoat/InsecureStorageSharedPrefs.java", excerpt: "putString(\"password\", value)", claim: "Source sink." }],
  });
  applyFinalQa([logging, preferences]);
  assert.equal(logging.status, "confirmed");
  assert.equal(preferences.status, "confirmed");
});
