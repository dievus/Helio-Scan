#!/usr/bin/env node
/**
 * Re-run claim-level validation against an existing review and regenerate its
 * findings.json and report.html.
 *
 * Usage:
 *   node server/scripts/recheck-findings.mjs <review-id>
 *
 * Intended to run inside the API container, where config.dataDir and the review
 * workspace are already mounted. The original findings file is backed up first.
 */
import fs from "node:fs";
import path from "node:path";
import { config, reviewDir } from "../src/config.js";
import { store } from "../src/store.js";
import { applyClaimChecks, claimCheckSummaryText, enforceClaimStatus } from "../src/review/claim-check.js";
import { applyFindingQuality } from "../src/review/finding-quality.js";
import { refreshSummary, renumberDocument, sanitizeSummaryReferences } from "../src/review/findings.js";
import { renderHtmlReport } from "../src/review/report.js";

const id = process.argv[2];
if (!id) {
  console.error("usage: node server/scripts/recheck-findings.mjs <review-id>");
  process.exit(2);
}

const dir = reviewDir(id);
const findingsFile = path.join(dir, "findings.json");
const contextFile = path.join(dir, "context.json");
if (!fs.existsSync(findingsFile)) {
  console.error(`findings.json not found for ${id}`);
  process.exit(1);
}
const document = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
const context = fs.existsSync(contextFile) ? JSON.parse(fs.readFileSync(contextFile, "utf8")) : {};
const findings = Array.isArray(document.findings) ? document.findings : [];

const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
const backup = `${findingsFile}.bak-${timestamp}`;
fs.copyFileSync(findingsFile, backup);
const contextBackup = fs.existsSync(contextFile) ? `${contextFile}.bak-${timestamp}` : null;
if (contextBackup) fs.copyFileSync(contextFile, contextBackup);

const summary = applyClaimChecks(findings, {
  apk: context.apk || null,
  sourceRoot: path.join(dir, "_decompiled", "sources"),
});
const quality = applyFindingQuality(findings, { repo: dir });
enforceClaimStatus(findings);
console.log(`Evidence quality: ${JSON.stringify(quality)}`);

// The old detector treated any networkSecurityConfig or X509TrustManager as
// pinning. Re-evaluate the defense claim against the source and correct the
// report check so it does not repeat the false positive.
const pinningProbe = {
  title: "Certificate pinning",
  impact: "The application uses certificate pinning.",
  status: "confirmed",
  evidence: [],
};
applyClaimChecks([pinningProbe], {
  apk: context.apk || null,
  sourceRoot: path.join(dir, "_decompiled", "sources"),
});
const pinningSupported = Array.isArray(pinningProbe.claims)
  && pinningProbe.claims.some((claim) => claim.id === "tls_pinning" && claim.verdict === "supported");
if (!pinningSupported) {
  for (const check of Array.isArray(document.checks) ? document.checks : []) {
    if (!/application defenses/i.test(String(check?.name || ""))) continue;
    check.summary = String(check.summary || "")
      .replace(/,\s*certificate pinning/i, "")
      .replace(/certificate pinning,\s*/i, "")
      .replace(/\bDetected (\d+) defense signal/, (match, count) => `Detected ${Math.max(0, Number(count) - 1)} defense signal`);
  }
  if (context.apk?.defenses) {
    context.apk.defenses.certificate_pinning = false;
    context.apk.defenses.signals = (Array.isArray(context.apk.defenses.signals) ? context.apk.defenses.signals : [])
      .filter((signal) => !/pinning/i.test(String(signal)));
    context.apk.defenses.native = (Array.isArray(context.apk.defenses.native) ? context.apk.defenses.native : [])
      .filter((signal) => !/pinning/i.test(String(signal)));
    fs.writeFileSync(contextFile, `${JSON.stringify(context, null, 2)}\n`, "utf8");
  }
}

refreshSummary(document);
sanitizeSummaryReferences(document);
renumberDocument(document);
refreshSummary(document);
sanitizeSummaryReferences(document);

const counts = { critical: 0, high: 0, medium: 0, low: 0 };
for (const finding of findings) {
  if (finding.false_positive) continue;
  if (counts[finding.severity] != null) counts[finding.severity] += 1;
}
const preview = findings.slice(0, 12).map((finding) => ({
  id: finding.id,
  severity: finding.severity,
  title: finding.title,
  status: finding.status,
}));

fs.writeFileSync(findingsFile, `${JSON.stringify(document, null, 2)}\n`, "utf8");
const rendered = renderHtmlReport({ reviewDir: dir, document, context });
try {
  store.update(id, {
    counts,
    confirmed_counts: document.summary?.confirmed_counts || null,
    validation_counts: document.summary?.validation_counts || null,
    requires_validation_count: document.summary?.requires_validation_count || 0,
    findings_preview: preview,
    false_positive_count: findings.filter((finding) => finding.false_positive).length,
    report_updated_at: new Date().toISOString(),
    report_path: path.relative(config.dataDir, rendered.reportPath),
  });
} catch (error) {
  console.warn(`Store update skipped: ${String(error?.message || error)}`);
}

console.log(`Rechecked ${id}`);
console.log(`Backup: ${backup}`);
console.log(`Claim validation: ${claimCheckSummaryText(summary)}`);
console.log(`Statuses: ${JSON.stringify(findings.reduce((acc, finding) => {
  const key = finding.false_positive ? "false_positive" : finding.status || "unknown";
  acc[key] = (acc[key] || 0) + 1;
  return acc;
}, {}))}`);
console.log(`Report: ${rendered.reportPath}`);
