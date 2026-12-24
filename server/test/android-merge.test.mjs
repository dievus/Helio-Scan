import assert from "node:assert/strict";
import test from "node:test";
import { mergeAndNumber } from "../src/review/analyze.js";

function finding(overrides = {}) {
  return {
    id: "DET-01",
    severity: "medium",
    status: "confirmed",
    title: "Finding",
    impact: "Impact.",
    recommendation: "Fix it.",
    verification: "It is fixed.",
    evidence: [{ path: "classes.dex", line_start: 1, excerpt: "api" }],
    ...overrides,
  };
}

test("source-backed WebView sink replaces a DEX inventory finding with the same issue class", () => {
  const apk = finding({
    title: "APK enables JavaScript in WebView",
    status: "needs_validation",
    evidence: [{ path: "classes2.dex", line_start: 69938, excerpt: "api:webview_javascript" }],
  });
  const source = finding({
    title: "WebView JavaScript is enabled",
    source_validated: true,
    rule_id: "det.source.webview_javascript",
    evidence: [{ path: "owasp/sat/agoat/XSSActivity.java", line_start: 13, excerpt: "setJavaScriptEnabled(true)" }],
  });
  const { findings } = mergeAndNumber([apk, source], []);
  const merged = findings.find((item) => /WebView JavaScript is enabled/i.test(item.title));
  assert.ok(merged);
  assert.equal(merged.status, "confirmed");
  assert.equal(merged.source_validated, true);
  assert.equal(merged.evidence.length, 2);
});

test("WebView navigation and unsanitized HTML stay separate from JavaScript enablement", () => {
  const findings = [
    finding({ title: "APK enables JavaScript in WebView", evidence: [{ path: "classes.dex", line_start: 1 }] }),
    finding({ title: "WebView loads a user-controlled URL", source_validated: true, severity: "high", evidence: [{ path: "UrlActivity.java", line_start: 17 }] }),
    finding({ title: "WebView renders unsanitized external content", source_validated: true, severity: "high", evidence: [{ path: "QrActivity.java", line_start: 28 }] }),
  ];
  const merged = mergeAndNumber(findings, []).findings;
  assert.equal(merged.length, 3);
  assert.ok(merged.some((item) => /user-controlled URL/i.test(item.title)));
  assert.ok(merged.some((item) => /unsanitized external content/i.test(item.title)));
});
