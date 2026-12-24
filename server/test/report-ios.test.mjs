import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-ios-report-"));
const workspacesDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-ios-report-ws-"));
process.env.DATA_DIR = dataDir;
process.env.WORKSPACES_DIR = workspacesDir;
process.env.REVIEW_KIT_DIR = path.resolve(here, "../../review-kit");

const { analyzeIos, iosFindings, iosSummary } = await import("../src/review/ios.js");
const { mastgIosForFinding, mastgIosStaticCoverage } = await import("../src/dynamic/mastg-ios.js");
const { renderReport } = await import("../../review-kit/templates/report.mjs");

test("renders an iOS assessment and iOS MASTG coverage", async () => {
  const ios = await analyzeIos({ filePath: path.resolve(here, "../../demo/ios/HelioScan-Demo-Vulnerable.ipa"), timeoutMs: 60000 });
  const findings = iosFindings({ ios }, dataDir, {}).map((finding, index) => ({
    ...finding,
    id: `IOS-${index + 1}`,
    mastg: [],
  }));
  for (const finding of findings) {
    finding.mastg = mastgIosForFinding(finding);
    finding.masvs = ["MASVS-STORAGE-1"];
  }
  const coverage = { platform: "ios", tests: mastgIosStaticCoverage(findings) };
  const html = renderReport({
    findings: {
      metadata: { repository: "iOS demo", reviewed_at: "2026-11-10", scope: ["iOS bundle metadata"], template_version: "1.0.0" },
      summary: { release_recommendation: "no-go", narrative: "iOS demo narrative", top_actions: ["Fix ATS"] },
      findings,
      strengths: ["The package includes certificate pinning."],
      residual_risks: [],
      checks: [{ name: "iOS static assessment", status: "passed", summary: "11 files" }],
      limitations: ["No iOS dynamic runner is available."],
      mastg_coverage: coverage,
    },
    context: {
      project: "iOS demo",
      generated_at: "2026-11-10T00:00:00.000Z",
      ios: { ...ios, summary: iosSummary(ios) },
    },
  });
  assert.match(html, /iOS assessment/);
  assert.match(html, /App Transport Security/);
  assert.match(html, /com\.helioscan\.vulnerable/);
  assert.match(html, /OWASP MASTG coverage/);
  assert.match(html, /iOS code review mapped/);
  assert.match(html, /Not available \(no iOS runner\)/);
  assert.match(html, /iOS assessment is static|No iOS dynamic runner/);
});

test("maps iOS findings to current MASTG tests without Android IDs", () => {
  const finding = {
    title: "App Transport Security allows arbitrary insecure loads",
    impact: "Cleartext HTTP is allowed.",
    recommendation: "Remove NSAllowsArbitraryLoads.",
    evidence: [{ excerpt: "NSAllowsArbitraryLoads = true", claim: "ATS is relaxed." }],
  };
  const tests = mastgIosForFinding(finding).map((item) => item.id);
  assert.ok(tests.includes("MASTG-TEST-0217"));
  assert.ok(tests.includes("MASTG-TEST-0233"));
  assert.equal(tests.some((id) => /^MASTG-TEST-00(0[1-9]|[1-4][0-9])/.test(id)), false);
});
