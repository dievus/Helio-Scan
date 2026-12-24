import assert from "node:assert/strict";
import test from "node:test";
import { renderReport } from "../../review-kit/templates/report.mjs";

test("HTML report highlights Vault SEC markers in evidence and credential inventory", () => {
  const html = renderReport({
    findings: {
      metadata: { repository: "fixture", commit: "deadbeef", reviewed_at: "2026-12-23T00:00:00.000Z", template_version: "1", scope: ["app.js"] },
      summary: { release_recommendation: "Fix before release.", narrative: "Fixture.", top_actions: ["Rotate token."] },
      strengths: [],
      residual_risks: [],
      checks: [],
      findings: [{
        id: "FN-01",
        severity: "high",
        category: "security",
        title: "Token stored in plaintext",
        impact: "Token exposed.",
        recommendation: "Encrypt token.",
        effort: "S",
        owner: "app",
        verification: "Token is encrypted.",
        confidence: "high",
        status: "confirmed",
        evidence: [{ path: "app.js", line_start: 1, line_end: 1, excerpt: 'AuthToken: "[VAULT:SEC-02]"', claim: "Token storage." }],
      }],
    },
    context: {
      vault_entries: [{ placeholder: "[VAULT:SEC-02]", kind: "jwt", preview: "ey****", source: "android-scan", path: "/data/data/app/files/token.json" }],
    },
  });
  assert.match(html, /<mark class="vault-marker">\[VAULT:SEC-02\]<\/mark>/);
  assert.match(html, /\.vault-marker\s*\{[^}]*background:\s*#ffe500/s);
});
