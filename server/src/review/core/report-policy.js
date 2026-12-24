import { enforceClaimConsistency, capExportedComponentFindings } from "../findings.js";

// Report-level invariants. These are deliberately machine-checkable and are
// used by the finalization stage so a report cannot be written with broken
// numbering, impossible severities/statuses, or an unsupported confirmed claim.
const SEVERITIES = new Set(["critical", "high", "medium", "low", "informational"]);
const STATUSES = new Set(["confirmed", "partially_confirmed", "needs_validation", "false_positive", "accepted"]);
const EXPORTED_COMPONENT = /^(?:Exported|exported) (?:deep-link )?(?:activity|service|receiver|content provider)|is reachable without permission|is bindable by other apps|accepts external (?:intents|broadcasts|URIs)|is accessible without permission/i;

// AI output and streamed live findings can contain valid-looking labels that
// are outside the report schema (for example "Hygiene" or "info"). Normalize
// them at every boundary that can introduce a finding into the final report.
export const FINDING_CATEGORIES = Object.freeze([
  "security",
  "reliability",
  "privacy",
  "performance",
  "maintainability",
  "dependencies",
  "malware",
  "build",
  "testing",
  "other",
]);

const CATEGORY_SET = new Set(FINDING_CATEGORIES);
const CATEGORY_ALIASES = new Map([
  ["hygiene", "maintainability"],
  ["quality", "maintainability"],
  ["code-quality", "maintainability"],
  ["codequality", "maintainability"],
  ["dependency", "dependencies"],
  ["deps", "dependencies"],
  ["sec", "security"],
]);
const SEVERITY_SET = new Set(["critical", "high", "medium", "low"]);

export function normalizeFindingCategory(value, fallback = "other") {
  const normalized = String(value ?? "").trim().toLowerCase().replace(/[\s_]+/g, "-");
  if (!normalized) return fallback;
  if (CATEGORY_SET.has(normalized)) return normalized;
  return CATEGORY_ALIASES.get(normalized) || fallback;
}

export function normalizeFindingSeverity(value, fallback = "medium") {
  const raw = String(value ?? "").trim().toLowerCase();
  if (raw === "info" || raw === "informational") return "low";
  if (raw === "moderate") return "medium";
  return SEVERITY_SET.has(raw) ? raw : fallback;
}

export function validateReport(document) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  const issues = [];
  const seenIds = new Set();
  findings.forEach((finding, index) => {
    const title = String(finding?.title || "untitled");
    const expected = `FN-${String(index + 1).padStart(2, "0")}`;
    if (!finding) {
      issues.push(`finding ${index + 1} is empty`);
      return;
    }
    if (finding.id !== expected) issues.push(`id ${finding.id || "missing"} is not ${expected} at position ${index + 1}`);
    if (finding.id && seenIds.has(finding.id)) issues.push(`duplicate id ${finding.id}`);
    if (finding.id) seenIds.add(finding.id);
    if (!SEVERITIES.has(String(finding.severity || ""))) issues.push(`${finding.id || title} has invalid severity ${finding.severity}`);
    if (!STATUSES.has(String(finding.status || ""))) issues.push(`${finding.id || title} has invalid status ${finding.status}`);
    if (finding.status === "confirmed" && String(finding.claim_verdict || "") === "unsupported") {
      issues.push(`${finding.id || title} is confirmed with an unsupported claim`);
    }
    if (finding.dynamic_validation?.scanFallback === true && finding.dynamic_validation?.status === "confirmed") {
      // Informational marker for operators; not an error. Keep visibility in
      // the report policy result so UI/logs can surface scan-backed confirmations.
      finding.dynamic_validation.scan_fallback_noted = true;
    }
    const runtimeConfirmed = [finding.dynamic_validation, finding.android_scan_validation]
      .some((validation) => validation && String(validation.status || "").toLowerCase() === "confirmed");
    if (EXPORTED_COMPONENT.test(title) && !runtimeConfirmed && ["critical", "high"].includes(String(finding.severity || ""))) {
      issues.push(`${finding.id || title} is an exported component rated ${finding.severity}`);
    }
    if (finding.baseline) issues.push(`${finding.id || title} is an internal baseline check but appears in findings`);
  });
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    if (!finding || finding.false_positive || finding.status === "accepted") continue;
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
  }
  const summaryCounts = document?.summary?.counts;
  if (summaryCounts && JSON.stringify(summaryCounts) !== JSON.stringify(counts)) {
    issues.push(`summary counts ${JSON.stringify(summaryCounts)} do not match active findings ${JSON.stringify(counts)}`);
  }
  return { ok: issues.length === 0, issues, counts };
}

function normalizeTitle(value) {
  return String(value || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

// The findings list streams live while the report is being written. A later
// merge, consolidation, or dedupe pass must not silently drop something the
// user already saw. Re-add any missing live-only finding as needs_validation
// and mark it so the report can explain where it came from.
export function reconcileLiveFindings(document, liveFindings = []) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  if (!Array.isArray(liveFindings) || !liveFindings.length) return { restored: 0 };
  const present = new Set(findings.map((finding) => normalizeTitle(finding?.title)));
  const evidencePaths = new Set(
    findings.flatMap((finding) => (Array.isArray(finding?.evidence) ? finding.evidence : []).map((item) => String(item?.path || ""))),
  );
  let restored = 0;
  for (const live of liveFindings) {
    if (!live || live.false_positive || live.status === "accepted") continue;
    const key = normalizeTitle(live.title);
    if (!key || present.has(key)) continue;
    const liveEvidence = Array.isArray(live.evidence)
      ? live.evidence.filter((item) => item && typeof item === "object")
      : [];
    // A live candidate without concrete evidence (for example a nested PoC
    // object that leaked into the stream) cannot be promoted into the report.
    // Restoring it fails schema validation for the entire run.
    if (!liveEvidence.length) continue;
    const livePaths = liveEvidence
      .map((item) => String(item?.path || ""))
      .filter(Boolean);
    // A consolidation may have kept the evidence but renamed the finding.
    if (livePaths.length && livePaths.some((file) => evidencePaths.has(file))) continue;
    // Live findings are candidates emitted before final validation. They may
    // lack the required report fields or carry free-form values from the model
    // (for example category "Hygiene"). Restore them as needs_validation with
    // normalized schema values instead of failing the whole report.
    const restoredFinding = {
      recommendation: "Validate the live finding and remediate the affected code path.",
      effort: "M",
      owner: "Security",
      verification: "Re-test the affected behavior after remediation.",
      confidence: "low",
      category: "security",
      impact: String(live.impact || live.title || "Live finding restored for validation."),
      background: "This finding was streamed during analysis and restored after a later merge would have dropped it. It requires validation.",
      ...live,
      evidence: liveEvidence,
      live_restored: true,
    };
    restoredFinding.severity = normalizeFindingSeverity(restoredFinding.severity, "medium");
    restoredFinding.category = normalizeFindingCategory(restoredFinding.category, "security");
    restoredFinding.effort = ["S", "M", "L"].includes(String(restoredFinding.effort)) ? String(restoredFinding.effort) : "M";
    restoredFinding.confidence = ["low", "medium", "high"].includes(String(restoredFinding.confidence).toLowerCase())
      ? String(restoredFinding.confidence).toLowerCase()
      : "low";
    // A streamed candidate was not part of final validation. Never restore it
    // as confirmed even when the intermediate model output claimed that.
    restoredFinding.status = "needs_validation";
    if (!String(restoredFinding.impact || "").trim()) restoredFinding.impact = String(restoredFinding.title || "Live finding restored for validation.");
    if (!String(restoredFinding.recommendation || "").trim()) restoredFinding.recommendation = "Validate the live finding and remediate the affected code path.";
    if (!String(restoredFinding.owner || "").trim()) restoredFinding.owner = "Security";
    if (!String(restoredFinding.verification || "").trim()) restoredFinding.verification = "Re-test the affected behavior after remediation.";
    findings.push(restoredFinding);
    present.add(key);
    for (const file of livePaths) evidencePaths.add(file);
    restored += 1;
  }
  return { restored };
}

export function applyReportPolicy(document, { validate = false } = {}) {
  enforceClaimConsistency(document);
  capExportedComponentFindings(document);
  return validate ? validateReport(document) : { ok: true, issues: [], counts: null };
}
