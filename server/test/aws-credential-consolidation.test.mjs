import assert from "node:assert/strict";
import test from "node:test";
import { consolidateSimilarFindings } from "../src/review/findings.js";

test("AWS access key, secret key, and DEX duplicate become one high finding", () => {
  const findings = [
    { id: "FN-02", severity: "high", title: "AWS Access Key ID Value detected.", source: "opengrep", evidence: [{ path: "CloudServicesActivity.java", excerpt: "private final String aws_access_key_id = \"AKIA...\";" }] },
    { id: "FN-03", severity: "medium", title: "AWS Secret Access Key detected", source: "opengrep", evidence: [{ path: "CloudServicesActivity.java", excerpt: "private final String aws_secret_access_key = \"secret\";" }] },
    { id: "FN-11", severity: "low", title: "Potential credentials embedded in APK resources and DEX strings", source: "deterministic", evidence: [{ path: "classes2.dex", excerpt: "secret:AWS access key" }] },
  ];
  const removed = consolidateSimilarFindings(findings);
  assert.equal(removed, 2);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "high");
  assert.match(findings[0].title, /Hardcoded AWS credentials/);
});

test("confirmed source rule is primary over a needs-validation duplicate", () => {
  const findings = [
    { id: "FN-01", severity: "medium", status: "needs_validation", title: "Detected MD5 hash algorithm", source: "opengrep", evidence: [{ path: "AccessControlIssue1Activity.java", line_start: 21, excerpt: "MessageDigest.getInstance(\"MD5\")" }] },
    { id: "FN-02", severity: "medium", status: "confirmed", rule_id: "det.source.weak_crypto", title: "Weak cryptographic algorithm or mode is used", source: "deterministic", evidence: [{ path: "AccessControlIssue1Activity.java", line_start: 21, excerpt: "MessageDigest.getInstance(\"MD5\")" }] },
  ];
  consolidateSimilarFindings(findings);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].status, "confirmed");
  assert.match(findings[0].title, /Weak cryptographic/);
});

test("WebView JavaScript inventory merges into the source-backed finding", () => {
  const findings = [
    { id: "FN-01", severity: "medium", status: "confirmed", rule_id: "det.source.webview_javascript", title: "WebView JavaScript is enabled", source: "deterministic", evidence: [{ path: "XSSActivity.java", excerpt: "setJavaScriptEnabled(true)" }] },
    { id: "FN-02", severity: "low", status: "needs_validation", title: "APK enables JavaScript in WebView", source: "deterministic", evidence: [{ path: "classes.dex", excerpt: "setJavaScriptEnabled" }] },
  ];
  const removed = consolidateSimilarFindings(findings);
  assert.equal(removed, 1);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "medium");
  assert.equal(findings[0].status, "confirmed");
});
