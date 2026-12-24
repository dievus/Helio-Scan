#!/usr/bin/env node
/**
 * Re-apply the evidence-quality gate to existing reviews.
 *
 * Usage:
 *   node scripts/reclassify-findings.mjs <review-id>
 *   node scripts/reclassify-findings.mjs --all
 *
 * This does not redo AI dispositions or claim checks. It only normalizes
 * YARA, pattern-only, and non-production evidence findings, then regenerates
 * the summary and report. Original findings are backed up.
 */
import fs from "node:fs";
import path from "node:path";
import { config, reviewDir } from "../src/config.js";
import { store } from "../src/store.js";
import { applyFindingQuality } from "../src/review/finding-quality.js";
import { enforceClaimStatus } from "../src/review/claim-check.js";
import { refreshSummary, renumberDocument, sanitizeSummaryReferences } from "../src/review/findings.js";
import { renderHtmlReport } from "../src/review/report.js";

const args = process.argv.slice(2);
const all = args.includes("--all");
const id = args.find((value) => value && value !== "--all");
if (!all && !id) {
  console.error("usage: node scripts/reclassify-findings.mjs <review-id> | --all");
  process.exit(2);
}

const reviews = all ? (Array.isArray(store.list?.()) ? store.list() : []) : [store.get(id)];
const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
let changed = 0;

for (const review of reviews) {
  if (!review || review.status !== "completed") continue;
  const dir = reviewDir(review.id);
  const findingsFile = path.join(dir, "findings.json");
  const contextFile = path.join(dir, "context.json");
  if (!fs.existsSync(findingsFile)) continue;

  const document = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
  const findings = Array.isArray(document.findings) ? document.findings : [];
  const context = fs.existsSync(contextFile) ? JSON.parse(fs.readFileSync(contextFile, "utf8")) : {};
  const quality = applyFindingQuality(findings, { repo: dir });
enforceClaimStatus(findings);
  const total = quality.yara + quality.falsePositive + quality.downgraded + quality.nonProduction;
  if (!total) continue;

  const backup = `${findingsFile}.bak-${timestamp}`;
  fs.copyFileSync(findingsFile, backup);
  refreshSummary(document);
  sanitizeSummaryReferences(document);
  renumberDocument(document);
  refreshSummary(document);
  sanitizeSummaryReferences(document);

  fs.writeFileSync(findingsFile, `${JSON.stringify(document, null, 2)}\n`, "utf8");
  const rendered = renderHtmlReport({ reviewDir: dir, document, context });
  const counts = document.summary?.counts || {};
  const preview = document.findings.slice(0, 12).map((finding) => ({
    id: finding.id,
    severity: finding.severity,
    title: finding.title,
    status: finding.status,
  }));
  try {
    store.update(review.id, {
      counts,
      confirmed_counts: document.summary?.confirmed_counts || null,
      validation_counts: document.summary?.validation_counts || null,
      requires_validation_count: document.summary?.requires_validation_count || 0,
      false_positive_count: document.findings.filter((finding) => finding.false_positive).length,
      findings_preview: preview,
      report_updated_at: new Date().toISOString(),
      report_path: path.relative(config.dataDir, rendered.reportPath),
    });
  } catch (error) {
    console.warn(`[${review.id}] store update skipped: ${String(error?.message || error)}`);
  }
  changed += 1;
  console.log(`[${review.id}] ${JSON.stringify(quality)} -> ${document.summary?.confirmed_counts?.high || 0} confirmed high, ${document.summary?.requires_validation_count || 0} require validation`);
}

console.log(`Reclassified ${changed} review(s).`);
