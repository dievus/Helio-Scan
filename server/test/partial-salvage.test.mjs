import test from "node:test";
import assert from "node:assert/strict";
import { extractCompleteFindings, extractTaggedFindings, salvagePartialDocument, stripTaggedFindings } from "../src/review/partial.js";

test("extracts complete finding objects from a truncated response", () => {
  const text = `{"findings": [
    {"title":"One","severity":"high","impact":"impact","recommendation":"fix","evidence":[{"path":"a.js","line_start":1,"excerpt":"x"}]},
    {"title":"Two","severity":"low","impact":"impact {with braces}","recommendation":"fix","evidence":[{"path":"b.js","line_start":2}]},
    {"title":"Three","severity":"medium","impact":"cut off here`;
  const findings = extractCompleteFindings(text);
  assert.deepEqual(findings.map((finding) => finding.title), ["One", "Two"]);
  const document = salvagePartialDocument(text, { project: "Demo" });
  assert.equal(document.findings.length, 2);
  assert.match(document.summary.subtitle, /Partial AI review/);
});

test("returns null when no complete finding object survived", () => {
  assert.equal(salvagePartialDocument('{"findings":[{"title":"Only', { project: "Demo" }), null);
  assert.equal(salvagePartialDocument("", { project: "Demo" }), null);
});

test("accepts a complete JSON document unchanged", () => {
  const document = { findings: [{ title: "One", impact: "i", recommendation: "r", evidence: [] }] };
  assert.deepEqual(salvagePartialDocument(JSON.stringify(document), {}), document);
});

test("does not extract nested proof_of_concept objects as findings", () => {
  const text = `{"findings":[{"title":"Real finding","severity":"high","impact":"impact","recommendation":"fix","evidence":[{"path":"a.js","line_start":1}],"proof_of_concept":{"type":"adb","title":"Verify installed package permissions","impact":"check","safety":"read_only","request":{"commands":[{"argv":["shell","id"]}]}}}]}`;
  const findings = extractCompleteFindings(text);
  assert.deepEqual(findings.map((finding) => finding.title), ["Real finding"]);
});


test("extracts incremental helioscan-finding blocks and strips them from the final report", () => {
  const finding = {
    title: "Incremental issue",
    severity: "high",
    evidence: [{ path: "a.js", line_start: 1, excerpt: "x", claim: "a" }],
  };
  const finalDocument = { metadata: {}, summary: {}, findings: [finding] };
  const streamed = `<helioscan-finding>${JSON.stringify(finding)}</helioscan-finding>\n${JSON.stringify(finalDocument)}`;
  assert.deepEqual(extractTaggedFindings(streamed).map((item) => item.title), ["Incremental issue"]);
  assert.deepEqual(JSON.parse(stripTaggedFindings(streamed)), finalDocument);
});
