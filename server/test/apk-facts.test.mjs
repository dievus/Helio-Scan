import test from "node:test";
import assert from "node:assert/strict";
import { deterministicApkDispositions, buildApkFacts } from "../src/review/apk-facts.js";
import { mergeDeterministicDispositions } from "../src/review/disposition.js";

const apk = { package: "com.example.app" };

function finding(overrides = {}) {
  return {
    id: "ME-01",
    status: "needs_validation",
    severity: "medium",
    title: "APK references clipboard APIs",
    rule_id: "det.apk.clipboard",
    evidence: [{
      path: "classes.dex",
      line_start: 14328,
      line_end: 14328,
      excerpt: "classes.dex\t#14328\tapi:clipboard=ClipboardManager",
      claim: "DEX references clipboard APIs.",
      artifact: true,
    }],
    ...overrides,
  };
}

test("confirms a literal artifact claim from decoded APK evidence", () => {
  const dispositions = deterministicApkDispositions([finding()], apk);
  assert.equal(dispositions.length, 1);
  assert.equal(dispositions[0].verdict, "confirmed");
  assert.equal(dispositions[0].basis, "static_artifact");
  assert.equal(dispositions[0].supporting_evidence.length, 2);
  assert.match(dispositions[0].supporting_evidence[0], /apk-facts\/apk-facts\.json#det\.apk\.clipboard/);
});

test("grounds a capability finding instead of pretending evidence is missing", () => {
  const [disposition] = deterministicApkDispositions([finding({
    id: "HI-03",
    rule_id: "det.apk.contacts",
    title: "APK reads the contacts database",
    evidence: [{
      path: "classes.dex",
      line_start: 14657,
      excerpt: "classes.dex\t#14657\tapi:contacts_read=ContactsContract",
      claim: "DEX references contacts provider APIs.",
      artifact: true,
    }],
  })], apk);
  assert.equal(disposition.verdict, "needs_validation");
  assert.equal(disposition.basis, "static_artifact");
  assert.match(disposition.reason, /data flow|runtime path/i);
  assert.match(disposition.reason, /ContactsContract/);
});

test("confirms an exported manifest component with no component permission", () => {
  const [disposition] = deterministicApkDispositions([{
    id: "HI-06",
    status: "needs_validation",
    title: "Exported activity com.example.SecretActivity is reachable without permission",
    evidence: [{
      path: "AndroidManifest.xml",
      line_start: 144,
      excerpt: '<activity android:name="com.example.SecretActivity" android:exported="true">',
      claim: "Exported activity is reachable by explicit component without a permission.",
      artifact: true,
    }],
  }], apk);
  assert.equal(disposition.verdict, "confirmed");
  assert.equal(disposition.confidence, "high");
  assert.equal(disposition.supporting_evidence[0], "apk-facts/AndroidManifest.xml");
});

test("does not invent dispositions without APK facts", () => {
  assert.deepEqual(deterministicApkDispositions([finding()], null), []);
  assert.equal(buildApkFacts(null), null);
});

test("deterministic proof replaces a non-answer but not a real AI verdict", () => {
  const deterministic = deterministicApkDispositions([finding()], apk);
  const replaced = mergeDeterministicDispositions([{
    id: "ME-01",
    verdict: "needs_validation",
    confidence: "low",
    basis: "insufficient_evidence",
    reason: "The working directory is empty.",
  }], deterministic);
  assert.equal(replaced[0].verdict, "confirmed");
  assert.equal(replaced[0].basis, "static_artifact");

  const aiConfirmed = mergeDeterministicDispositions([{
    id: "ME-01",
    verdict: "confirmed",
    confidence: "high",
    basis: "direct_code_path",
    reason: "The clipboard value reaches a remote sink.",
    supporting_evidence: ["src/ClipboardSync.java:10-20"],
    counterevidence: ["src/ClipboardSync.java:1-9: no allowlist or sanitizer was found."],
  }], deterministic);
  assert.equal(aiConfirmed[0].basis, "direct_code_path");

  const aiCountered = mergeDeterministicDispositions([{
    id: "ME-01",
    verdict: "false_positive",
    confidence: "high",
    basis: "mitigating_control",
    reason: "A wrapper blocks non-app callers.",
    counterevidence: ["src/ClipboardGuard.java:1-30"],
  }], deterministic);
  assert.equal(aiCountered[0].verdict, "false_positive");
});

test("confirms credential findings from decoded secret hits", () => {
  const [disposition] = deterministicApkDispositions([{
    id: "CR-05",
    severity: "critical",
    status: "needs_validation",
    title: "Hardcoded token, API key, and crypto key in app resources",
    evidence: [],
  }], {
    package: "com.example.app",
    dex: {
      secret_hits: [
        { kind: "token", path: "res/values/strings.xml", line: 5, preview: "GI***7d", confidence: "high" },
        { kind: "api-key", path: "res/values/strings.xml", line: 7, preview: "GI***02", confidence: "high" },
      ],
    },
  });
  assert.equal(disposition.verdict, "confirmed");
  assert.equal(disposition.confidence, "high");
  assert.equal(disposition.supporting_evidence[0], "apk-facts/secret-hits.txt");
  assert.match(disposition.reason, /res\/values\/strings\.xml:5/);
});

test("reports high-value assets by path in the facts digest", () => {
  const facts = buildApkFacts({
    file_entries: { entries: [
      { path: "assets/pricing_algorithm.txt", size: 221 },
      { path: "assets/private_model.json", size: 248 },
      { path: "assets/unrelated.txt", size: 10 },
    ] },
    dex: { secret_hits: [] },
  });
  assert.deepEqual(facts.high_value_assets.map((item) => item.path), [
    "assets/pricing_algorithm.txt",
    "assets/private_model.json",
  ]);
});
