import assert from "node:assert/strict";
import test from "node:test";
import { adjudicateSeverities } from "../src/review/severity-adjudication.js";

test("a source-backed AWS key is a credential, not an exported capability", () => {
  const finding = {
    id: "FN-01",
    source: "opengrep",
    severity: "high",
    status: "confirmed",
    title: "AWS Access Key ID Value detected.",
    impact: "A hardcoded AWS access key is present in application source.",
    evidence: [{ path: "owasp/sat/agoat/CloudServicesActivity.java", excerpt: "AKIAIOSFODNN7EXAMPLE", claim: "Static-analysis rule matched source." }],
  };
  adjudicateSeverities({ findings: [finding], sourceRoot: null, repo: null });
  assert.equal(finding.severity, "high");
  assert.notEqual(finding.severity_adjudication?.effect, "exported_capability");
});
