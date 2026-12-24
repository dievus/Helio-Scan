import fs from "node:fs";
import { applyReportPolicy } from "./core/report-policy.js";
import path from "node:path";
import { renderReport } from "../../../review-kit/templates/report.mjs";
import { applyFinalQa } from "./final-qa.js";
import { buildPatchFile, buildPocPack, ensureBasicPocs, isSyntheticBasicPoc } from "./enrich.js";
import { renumberDocument } from "./findings.js";
import { backfillBackgrounds } from "./background.js";
import { backfillFindingDetails } from "./finding-details.js";
import { scrubDocument, scrubTextGeneric } from "../secrets/firewall.js";
import { sanitizeDocument } from "./terminology.js";
import { highlightVaultMarkersMarkdown } from "../present/vault-marker.js";

function diffFromEdits(edits) {
  return edits.map((edit) => {
    const original = String(edit.original || "").split(/\r?\n/);
    const replacement = String(edit.replacement || "").split(/\r?\n/);
    const start = Number(edit.line_start) || 1;
    return [
      `diff --git a/${edit.path} b/${edit.path}`,
      `--- a/${edit.path}`,
      `+++ b/${edit.path}`,
      `@@ -${start},${original.length} +${start},${replacement.length} @@`,
      ...original.map((line) => `-${line}`),
      ...replacement.map((line) => `+${line}`),
    ].join("\n");
  }).join("\n");
}

export function ensureRemediationDiffs(document) {
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    const remediation = finding?.remediation;
    if (!remediation || remediation.kind !== "patch" || remediation.diff) continue;
    if (Array.isArray(remediation.edits) && remediation.edits.length) {
      remediation.diff = diffFromEdits(remediation.edits);
    }
  }
}

function safeText(value, secretIndex) {
  const text = String(value || "");
  return secretIndex ? scrubDocument(text, secretIndex, { source: "artifact" }) : scrubTextGeneric(text);
}



const POC_TYPES = new Set(["http", "adb", "browser", "manual"]);
const POC_SAFETY = new Set(["read_only", "state_changing", "destructive"]);
const POC_STATUSES = new Set(["ready_for_manual_validation", "needs_environment_details", "omitted_for_safety"]);
const POC_CONFIDENCES = new Set(["high", "medium", "low"]);

// A PoC supplied by enrichment or a rule can be missing the fields the report
// validator requires. Normalize them before writing so one malformed proof
// cannot fail an otherwise valid review.
export function normalizeProofOfConceptFields(document) {
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    if (finding?.proof_of_concept && isSyntheticBasicPoc(finding)) {
      delete finding.proof_of_concept;
      continue;
    }
    const poc = finding?.proof_of_concept;
    if (!poc || typeof poc !== "object" || Array.isArray(poc)) continue;
    if (!POC_TYPES.has(poc.type)) poc.type = "manual";
    if (!String(poc.title || "").trim()) poc.title = `Validate: ${finding.title || "finding"}`;
    if (!POC_SAFETY.has(poc.safety)) poc.safety = "read_only";
    if (!POC_STATUSES.has(poc.status)) poc.status = "ready_for_manual_validation";
    if (!POC_CONFIDENCES.has(poc.confidence)) poc.confidence = POC_CONFIDENCES.has(finding.confidence) ? finding.confidence : "medium";
  }
  return document;
}

// The SAST engine can return a valid source finding that a later merge or
// policy pass drops entirely. Keep the engine's source-backed findings in the
// document; the normal QA still decides their status and severity.
export function restoreSastFindings(document, context) {
  const sastFindings = Array.isArray(context?.sast?.findings) ? context.sast.findings : [];
  if (!sastFindings.length || !Array.isArray(document?.findings)) return 0;
  let added = 0;
  for (const candidate of sastFindings) {
    if (!candidate?.title || candidate.false_positive) continue;
    const candidateEvidence = Array.isArray(candidate.evidence) ? candidate.evidence : [];
    const exists = document.findings.some((finding) => {
      if (String(finding?.title || "") === String(candidate.title)) return true;
      const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
      return candidateEvidence.some((item) => evidence.some((existing) => (
        existing?.path === item?.path && Number(existing?.line_start || 1) === Number(item?.line_start || 1)
      )));
    });
    if (exists) continue;
    document.findings.push({ ...candidate, source: candidate.source || "opengrep" });
    added += 1;
  }
  if (added) renumberDocument(document);
  return added;
}

export function writeFindingsArtifacts({ reviewDir, document, context, secretIndex = null }) {
  restoreSastFindings(document, context);
  normalizeProofOfConceptFields(document);
  ensureRemediationDiffs(document);
  applyReportPolicy(document);
  fs.mkdirSync(reviewDir, { recursive: true });
  sanitizeDocument(document);
  const safeDocument = scrubDocument(document, secretIndex, { source: "artifact" });
  const safeContext = scrubDocument(context, secretIndex, { source: "artifact" });
  if (Array.isArray(safeDocument.findings)) {
    safeDocument.qa = applyFinalQa(safeDocument.findings, { apk: safeContext?.apk || null });
  }
  // Older contexts did not persist the opengrep source/scanned-file counts.
  // Backfill from the collected SAST summary so regenerated reports do not
  // claim that a decompiled-APK scan read zero files.
  if (safeContext?.deterministic_coverage?.opengrep && safeContext.sast) {
    const opengrep = safeContext.deterministic_coverage.opengrep;
    if (!opengrep.source) opengrep.source = safeContext.sast.source || null;
    if (!Number(opengrep.scanned_files)) opengrep.scanned_files = Number(safeContext.sast.scanned_files) || 0;
  }
  backfillBackgrounds(safeDocument);
  const findingsPath = path.join(reviewDir, "findings.json");
  const contextPath = path.join(reviewDir, "context.json");
  fs.writeFileSync(findingsPath, `${JSON.stringify(safeDocument, null, 2)}\n`, "utf8");
  fs.writeFileSync(contextPath, `${JSON.stringify(safeContext, null, 2)}\n`, "utf8");
  return { findingsPath, contextPath };
}

export function writeEnrichmentArtifacts({ reviewDir, document, context, secretIndex = null }) {
  normalizeProofOfConceptFields(document);
  ensureRemediationDiffs(document);
  const safeDocument = scrubDocument(document, secretIndex, { source: "artifact" });
  const findings = Array.isArray(safeDocument?.findings) ? safeDocument.findings : [];
  ensureBasicPocs(findings, context);
  const patch = buildPatchFile(findings);
  const hasPocs = findings.some((finding) => finding.proof_of_concept);
  const patchesPath = patch.trim() ? path.join(reviewDir, "remediation.patch") : null;
  const pocsPath = hasPocs ? path.join(reviewDir, "poc-pack.md") : null;
  if (patchesPath) fs.writeFileSync(patchesPath, `${safeText(patch, secretIndex).trim()}\n`, "utf8");
  if (pocsPath) {
    const markdown = highlightVaultMarkersMarkdown(safeText(buildPocPack(findings, context), secretIndex).trim());
    fs.writeFileSync(pocsPath, `${markdown}\n`, "utf8");
  }
  return { patchesPath, pocsPath };
}

export function renderHtmlReport({ reviewDir, document, context, secretIndex = null }) {
  restoreSastFindings(document, context);
  normalizeProofOfConceptFields(document);
  ensureRemediationDiffs(document);
  applyReportPolicy(document);
  sanitizeDocument(document);
  const safeDocument = scrubDocument(document, secretIndex, { source: "artifact" });
  const safeContext = scrubDocument(context, secretIndex, { source: "artifact" });
  if (Array.isArray(safeDocument.findings)) {
    safeDocument.qa = applyFinalQa(safeDocument.findings, { apk: safeContext?.apk || null });
  }
  if (safeContext?.deterministic_coverage?.opengrep && safeContext.sast) {
    const opengrep = safeContext.deterministic_coverage.opengrep;
    if (!opengrep.source) opengrep.source = safeContext.sast.source || null;
    if (!Number(opengrep.scanned_files)) opengrep.scanned_files = Number(safeContext.sast.scanned_files) || 0;
  }
  backfillBackgrounds(safeDocument);
  const reportPath = path.join(reviewDir, "report.html");
  const reportName = safeContext?.project || safeDocument?.metadata?.repository || "Repository";
  const dynamicReview = Boolean(
    context?.android_scan
    || context?.web_scan
    || (Array.isArray(context?.dynamic_history) && context.dynamic_history.length)
    || (Array.isArray(safeDocument.findings)
      && safeDocument.findings.some((finding) => finding?.dynamic_validation || finding?.android_scan_validation)),
  );
  const reportDocument = {
    ...safeDocument,
    summary: {
      ...(safeDocument.summary || {}),
      title: `${reportName} ${dynamicReview ? "Static and Dynamic Security Review" : "Static Security Review"}`,
    },
  };
  const html = renderReport({ findings: reportDocument, context: safeContext });
  fs.writeFileSync(reportPath, html, "utf8");
  return { reportPath };
}

export function writeReviewArtifacts({ reviewDir, document, context, secretIndex = null }) {
  const paths = writeFindingsArtifacts({ reviewDir, document, context, secretIndex });
  const report = renderHtmlReport({ reviewDir, document, context, secretIndex });
  return { ...paths, ...report };
}
