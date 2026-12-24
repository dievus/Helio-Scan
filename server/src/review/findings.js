import { attachCvssScores } from "./cvss.js";
import { applyImpactGate } from "./impact.js";
import { applyClassSeverity } from "./severity.js";
import { splitMixedFindings } from "./split-findings.js";

const FINDING_PREFIX = "FN";
const RANK = { critical: 0, high: 1, medium: 2, low: 3 };

function findingIdAt(index) {
  return `${FINDING_PREFIX}-${String(index).padStart(2, "0")}`;
}

function remapText(value, idMap) {
  if (typeof value !== "string") return value;
  return value.replace(/\b(?:CR|HI|ME|LO|FN)-\d{2}\b/gi, (match) => idMap.get(match.toUpperCase()) || match);
}

// Findings are created and merged by several lanes. Re-number after the final
// merge so the ID prefix always matches the current severity and the report
// order is deterministic.
export function refreshSummary(document) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  // A review that executed PoCs or a device scan is not "static" only.
  const executed = findings.some((finding) => finding?.dynamic_validation || finding?.android_scan_validation);
  if (executed && typeof document?.summary?.title === "string") {
    document.summary.title = document.summary.title.replace(/\bStatic\s+(Application\s+)?Security Review\b/i, "Security Review");
  }
  const active = findings.filter((finding) => !finding.false_positive && finding.status !== "accepted");
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of active) {
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
  }
  const confirmed = active.filter((finding) => finding.status === "confirmed");
  const validation = active.filter((finding) => finding.status !== "confirmed");
  const countsFor = (list) => {
    const result = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const finding of list) {
      if (result[finding.severity] != null) result[finding.severity] += 1;
    }
    return result;
  };
  const confirmedCounts = countsFor(confirmed);
  const validationCounts = countsFor(validation);
  const confirmedCriticalHigh = confirmedCounts.critical + confirmedCounts.high;
  const validationCriticalHigh = validationCounts.critical + validationCounts.high;
  const dismissed = findings.filter((finding) => finding.false_positive).length;
  const partial = findings.filter((finding) => finding.status === "partially_confirmed").length;
  const sorted = [...active].sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9));
  const top = sorted[0];
  const topRisks = sorted.slice(0, 3);
  const repo = document.metadata?.repository
    || String(document.summary?.title || "").replace(/\s+Static Security Review$/i, "")
    || "Repository";
  const apkCheck = (Array.isArray(document.checks) ? document.checks : []).find((check) => /Android APK assessment/i.test(String(check?.name || "")));
  const packageName = String(apkCheck?.summary || "").match(/\bAPK\s+([^\s·]+)/)?.[1] || null;
  const isApk = Boolean(packageName) || /android/i.test(String(document.metadata?.stack || ""));
  const dynamicConfirmed = active.filter((finding) => {
    if (finding.status !== "confirmed") return false;
    const validation = finding.dynamic_validation || finding.android_scan_validation || {};
    return validation.status === "confirmed";
  }).length;
  const dynamicNotReproduced = active.filter((finding) => {
    const validation = finding.dynamic_validation || finding.android_scan_validation || {};
    return validation.status === "not_reproduced";
  }).length;
  const categoryCounts = new Map();
  for (const finding of active) {
    const category = String(finding.category || "security").toLowerCase();
    categoryCounts.set(category, (categoryCounts.get(category) || 0) + 1);
  }
  const categories = [...categoryCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([category]) => category)
    .join(", ");
  const enrichment = document.enrichment || {};
  const enrichmentNote = Number(enrichment.pocs_ready) > 0
    ? ` ${enrichment.pocs_ready} proof-of-concept${enrichment.pocs_ready === 1 ? " is" : "s are"} ready for manual validation${Number(enrichment.pocs_needs_details) ? ` and ${enrichment.pocs_needs_details} need${enrichment.pocs_needs_details === 1 ? "s" : ""} environment details` : ""}.`
    : "";
  const aiCheck = (Array.isArray(document.checks) ? document.checks : []).find((check) => /code review/i.test(String(check?.name || "")));
  const aiFailed = Boolean(document.metadata?.review_degraded || document.metadata?.review_error
    || (aiCheck && String(aiCheck.status || "").toLowerCase() === "failed"));
  const dismissedNote = dismissed
    ? ` ${dismissed} finding${dismissed === 1 ? " was" : "s were"} dismissed as ${dismissed === 1 ? "a " : ""}false positive${dismissed === 1 ? "" : "s"}.`
    : "";
  const validationNote = validation.length
    ? ` Requires validation: ${validation.length} finding${validation.length === 1 ? "" : "s"} (${validationCounts.critical} critical, ${validationCounts.high} high, ${validationCounts.medium} medium, ${validationCounts.low} low); these are not counted as confirmed.`
    : "";
  const confirmedNote = ` Confirmed: ${confirmed.length} finding${confirmed.length === 1 ? "" : "s"} (${confirmedCounts.critical} critical, ${confirmedCounts.high} high, ${confirmedCounts.medium} medium, ${confirmedCounts.low} low).`;
  const partialNote = partial
    ? ` ${partial} finding${partial === 1 ? " is" : "s are"} partially confirmed: the core artifact is supported, but one or more effect claims could not be verified statically.`
    : "";
  const subject = isApk && packageName ? `${repo} was reviewed as an Android package (${packageName})` : `${repo} was reviewed`;
  const runtimeNote = dynamicConfirmed || dynamicNotReproduced
    ? ` Runtime validation confirmed ${dynamicConfirmed} finding${dynamicConfirmed === 1 ? "" : "s"}${dynamicNotReproduced ? ` and did not reproduce ${dynamicNotReproduced}` : ""}.`
    : "";
  document.counts = counts;
  const summary = document.summary || (document.summary = {});
  summary.release_recommendation = confirmedCounts.critical
    ? "no-go"
    : confirmedCounts.high
      ? "conditional no-go"
      : validationCriticalHigh
        ? "no-go pending validation"
        : counts.medium
          ? "conditional"
          : "go";
  summary.narrative = `${subject}. The review identified ${active.length} active finding${active.length === 1 ? "" : "s"}: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, and ${counts.low} low.${confirmedNote}${validationNote}${runtimeNote}${topRisks.length ? ` The most urgent confirmed or unvalidated issues are ${topRisks.map((finding) => `${finding.id} (${finding.severity}${finding.status === "confirmed" ? "" : ", requires validation"}): ${finding.title}`).join("; ")}.` : ""}${categories ? ` The main risk areas are ${categories}.` : ""}${enrichmentNote}${aiFailed ? " The AI review did not complete; findings are based on deterministic checks and runtime validation." : ""}${dismissedNote}${partialNote}`;
  summary.bottom_line = confirmedCriticalHigh
    ? `Address the ${confirmedCriticalHigh} confirmed critical/high finding${confirmedCriticalHigh === 1 ? "" : "s"} before deploying.${validationCriticalHigh ? ` ${validationCriticalHigh} critical/high finding${validationCriticalHigh === 1 ? "" : "s"} still require validation and are not counted as confirmed.` : ""}${top ? ` Start with ${top.id}: ${top.title}.` : ""}${dismissedNote}`
    : validationCriticalHigh
      ? `No confirmed critical/high findings remain, but ${validationCriticalHigh} critical/high finding${validationCriticalHigh === 1 ? "" : "s"} require validation before release.${dismissedNote}`
      : counts.medium
        ? `No release-blocking confirmed findings were identified; address the ${counts.medium} medium-risk item${counts.medium === 1 ? "" : "s"} and review the limitations.${dismissedNote}`
        : `No active findings remain; review the limitations and residual risks before relying on this result.${dismissedNote}`;
  summary.top_actions = sorted.slice(0, 5).map((finding) => {
    const action = String(finding.recommendation || finding.title || "Review the finding.").replace(/\s+/g, " ").trim();
    return `${finding.id}: ${action.length > 240 ? `${action.slice(0, 240).replace(/\s+\S*$/, "")}…` : action}`;
  });
  if (validationCriticalHigh) {
    const ids = validation
      .filter((finding) => ["critical", "high"].includes(finding.severity))
      .map((finding) => finding.id)
      .join(", ");
    summary.top_actions.unshift(`Validate ${validationCriticalHigh} critical/high finding${validationCriticalHigh === 1 ? "" : "s"} that require validation (${ids}) before release.`);
    summary.top_actions = summary.top_actions.slice(0, 5);
  }
  sanitizeSummaryReferences(document);
  if (!summary.top_actions.length) summary.top_actions = ["Review the limitations and residual risks before relying on this result."];
  summary.counts = counts;
  summary.baseline_count = Array.isArray(document.baseline_checks) ? document.baseline_checks.length : findings.filter((finding) => finding.baseline).length;
  summary.confirmed_counts = confirmedCounts;
  summary.validation_counts = validationCounts;
  summary.requires_validation_count = validation.length;
  summary.partial_count = partial;
  return counts;
}

const SUMMARY_ID_RE = /\b(?:CR|HI|ME|LO|FN)-\d{2}\b/g;

function actionWords(value) {
  return new Set(
    String(value || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, " ")
      .split(" ")
      .filter((word) => word.length >= 4 && !["with", "from", "that", "this", "into", "when", "where", "have", "were", "will", "should", "must", "before", "after", "every", "existing"].includes(word)),
  );
}

function actionMatchesFinding(action, finding) {
  const actionText = actionWords(action);
  const titleText = actionWords(finding?.title);
  let overlap = 0;
  for (const word of titleText) {
    if (actionText.has(word)) overlap += 1;
  }
  return overlap >= 2;
}

/**
 * Drop or strip finding IDs that do not exist, and remove top actions that
 * cite a real ID but describe a different finding. This prevents the report
 * summary from claiming "HI-02" for a TLS fix or "HI-04" for key removal.
 */
export function sanitizeSummaryReferences(document) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  const byId = new Map(findings.map((finding) => [String(finding.id || "").toUpperCase(), finding]));
  const summary = document?.summary;
  if (!summary || typeof summary !== "object") return { corrected: 0, removedActions: 0 };

  let corrected = 0;
  const cleanText = (value) => {
    if (typeof value !== "string" || !value) return value;
    let next = value.replace(/\s*\((?:CR|HI|ME|LO|FN)-\d{2}(?:\s*,\s*(?:CR|HI|ME|LO|FN)-\d{2})*\)/g, (match) => {
      const ids = match.match(SUMMARY_ID_RE) || [];
      if (ids.every((id) => byId.has(id.toUpperCase()))) return match;
      corrected += 1;
      return "";
    });
    next = next.replace(SUMMARY_ID_RE, (id) => {
      if (byId.has(id.toUpperCase())) return id;
      corrected += 1;
      return "";
    });
    return next.replace(/\s{2,}/g, " ").trim();
  };

  for (const key of ["title", "subtitle", "bottom_line", "narrative"]) {
    summary[key] = cleanText(summary[key]);
  }

  let removedActions = 0;
  if (Array.isArray(summary.top_actions)) {
    const kept = [];
    for (const action of summary.top_actions) {
      const value = String(action || "");
      const ids = [...value.matchAll(SUMMARY_ID_RE)].map((match) => match[0].toUpperCase());
      if (ids.length && !ids.every((id) => byId.has(id) && actionMatchesFinding(value, byId.get(id)))) {
        removedActions += 1;
        continue;
      }
      kept.push(cleanText(value));
    }
    summary.top_actions = kept.filter(Boolean).slice(0, 5);
    // Never leave the executive summary without an action. A model can cite
    // an ID with an unrelated recommendation, and removing every mismatched
    // action must not turn a valid report into a validation failure.
    if (!summary.top_actions.length) {
      const finding = findings.find((item) => item?.status !== "accepted") || findings[0] || null;
      const recommendation = String(finding?.recommendation || "").trim();
      summary.top_actions = [recommendation
        ? `${finding.id}: ${recommendation}`
        : "Review the findings, limitations, and residual risks before relying on this result."];
    }
  }
  return { corrected, removedActions };
}

/**
 * Renumbering a stored report also has to move the IDs recorded by the
 * dynamic verification results, otherwise the Dynamic verification panel
 * links results to findings that no longer exist.
 */
/**
 * A recalibrated severity can make the stored bottom line stale ("no
 * release-blocking findings" while a critical finding now exists). Replace
 * only that contradiction; otherwise keep the written summary.
 */
/**
 * The written narrative embeds the counts that were true when the model wrote
 * it. After the gate changes severities those numbers go stale ("0 high" next
 * to a high finding). Rewrite only the count phrases, keeping the prose.
 */
export function reconcileSummaryCounts(document) {
  const summary = document?.summary;
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  if (!summary || typeof summary !== "object") return false;
  const text = String(summary.narrative || "");
  if (!text) return false;
  const active = findings.filter((f) => !f.false_positive && String(f.status || "") !== "accepted");
  const confirmed = active.filter((f) => String(f.status || "") === "confirmed");
  const validation = active.filter((f) => String(f.status || "") !== "confirmed");
  const countsFor = (list) => {
    const result = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const finding of list) if (result[finding.severity] != null) result[finding.severity] += 1;
    return result;
  };
  const phrase = (counts) => `${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, and ${counts.low} low`;
  const countPhrase = (count) => `${count} ${count === 1 ? "finding" : "findings"}`;
  const confirmedPhrase = `Confirmed: ${countPhrase(confirmed.length)} (${phrase(countsFor(confirmed))})`;
  const validationPhrase = `Requires validation: ${countPhrase(validation.length)} (${phrase(countsFor(validation))})`;
  const rank = { critical: 0, high: 1, medium: 2, low: 3 };
  const scoreOf = (finding) => {
    const cvss = finding?.cvss || {};
    const entry = cvss.v40 || cvss.v31 || cvss.v2 || null;
    const score = Number(entry?.score);
    return Number.isFinite(score) ? score : -1;
  };
  const top = [...active]
    .sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9) || scoreOf(b) - scoreOf(a) || String(a.id).localeCompare(String(b.id)))
    .slice(0, 3);
  const topPhrase = top.map((finding) => {
    const state = String(finding.status || "") === "confirmed" ? "" : ", requires validation";
    return `${finding.id} (${finding.severity}${state}): ${finding.title}`;
  }).join("; ");
  let next = text
    .replace(/(identified\s+)\d+\s+active findings?:\s*\d+ critical, \d+ high, \d+ medium, and \d+ low/i,
      `$1${active.length} active ${active.length === 1 ? "finding" : "findings"}: ${phrase(countsFor(active))}`)
    .replace(/Confirmed:\s*\d+ findings?\s*\(\d+ critical, \d+ high, \d+ medium, (?:and\s+)?\d+ low\)/i, confirmedPhrase)
    .replace(/Requires validation:\s*\d+ findings?\s*\(\d+ critical, \d+ high, \d+ medium, (?:and\s+)?\d+ low\)/i, validationPhrase);
  // Keep the structured tallies aligned with the prose. These fields drive the
  // review page and report header; leaving them at their pre-recalibration
  // values would show "0 critical confirmed" beside a critical finding.
  const previousTallies = JSON.stringify([
    summary.counts,
    summary.confirmed_counts,
    summary.validation_counts,
    summary.requires_validation_count,
    summary.partial_count,
    summary.release_recommendation,
  ]);
  const activeCounts = countsFor(active);
  const confirmedCounts = countsFor(confirmed);
  const validationCounts = countsFor(validation);
  const dismissed = findings.filter((finding) => finding?.false_positive).length;
  const dismissedNote = dismissed
    ? ` ${dismissed} finding${dismissed === 1 ? " was" : "s were"} dismissed as ${dismissed === 1 ? "a " : ""}false positive${dismissed === 1 ? "" : "s"}.`
    : "";
  next = next.replace(/ \d+ findings? (?:was|were) dismissed as false positives?\./i, dismissedNote);
  summary.counts = activeCounts;
  summary.confirmed_counts = confirmedCounts;
  summary.validation_counts = validationCounts;
  summary.requires_validation_count = validation.length;
  summary.partial_count = active.filter((finding) => finding.status === "partially_confirmed").length;
  summary.release_recommendation = confirmedCounts.critical
    ? "no-go"
    : confirmedCounts.high
      ? "conditional no-go"
      : (validationCounts.critical + validationCounts.high)
        ? "no-go pending validation"
        : activeCounts.medium
          ? "conditional"
          : "go";
  if (top.length) {
    next = next.replace(/The most urgent confirmed or unvalidated issues are [\s\S]*?\.\s+(?=The main risk areas)/i,
      `The most urgent confirmed or unvalidated issues are ${topPhrase}. `);
  }
  if (next !== text) {
    summary.narrative = next;
    return true;
  }
  const tallyChanged = previousTallies !== JSON.stringify([
    summary.counts,
    summary.confirmed_counts,
    summary.validation_counts,
    summary.requires_validation_count,
    summary.partial_count,
    summary.release_recommendation,
  ]);
  return tallyChanged;
}

export function reconcileImpactSummary(document) {
  const summary = document?.summary;
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  if (!summary || typeof summary !== "object") return false;
  const active = findings.filter((finding) => !finding?.false_positive && finding?.status !== "accepted");
  const confirmed = active.filter((finding) => finding?.status === "confirmed");
  const validation = active.filter((finding) => finding?.status !== "confirmed");
  const countsFor = (list) => {
    const result = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const finding of list) if (result[finding?.severity] != null) result[finding.severity] += 1;
    return result;
  };
  const counts = countsFor(active);
  const confirmedCounts = countsFor(confirmed);
  const validationCounts = countsFor(validation);
  const confirmedCriticalHigh = confirmedCounts.critical + confirmedCounts.high;
  const validationCriticalHigh = validationCounts.critical + validationCounts.high;
  const dismissed = findings.filter((finding) => finding?.false_positive).length;
  const dismissedNote = dismissed
    ? ` ${dismissed} finding${dismissed === 1 ? " was" : "s were"} dismissed as ${dismissed === 1 ? "a " : ""}false positive${dismissed === 1 ? "" : "s"}.`
    : "";
  const top = [...active].sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9))[0];
  const expected = confirmedCriticalHigh
    ? `Address the ${confirmedCriticalHigh} confirmed critical/high finding${confirmedCriticalHigh === 1 ? "" : "s"} before deploying.${validationCriticalHigh ? ` ${validationCriticalHigh} critical/high finding${validationCriticalHigh === 1 ? "" : "s"} still require validation and are not counted as confirmed.` : ""}${top ? ` Start with ${top.id}: ${top.title}.` : ""}${dismissedNote}`
    : validationCriticalHigh
      ? `No confirmed critical/high findings remain, but ${validationCriticalHigh} critical/high finding${validationCriticalHigh === 1 ? "" : "s"} require validation before release.${dismissedNote}`
      : counts.medium
        ? `No release-blocking confirmed findings were identified; address the ${counts.medium} medium-risk item${counts.medium === 1 ? "" : "s"} and review the limitations.${dismissedNote}`
        : `No active findings remain; review the limitations and residual risks before relying on this result.${dismissedNote}`;
  if (summary.bottom_line === expected) return false;
  summary.bottom_line = expected;
  return true;
}

export function remapDynamicIds(dynamic, idMap) {
  if (!dynamic || typeof dynamic !== "object" || !idMap?.size) return false;
  let changed = false;
  const walk = (list) => {
    for (const item of Array.isArray(list) ? list : []) {
      if (!item || typeof item !== "object") continue;
      const next = idMap.get(String(item.id || "").toUpperCase());
      if (next && next !== item.id) {
        item.id = next;
        changed = true;
      }
    }
  };
  walk(dynamic.results);
  return changed;
}

function validationRank(finding) {
  const status = String(finding?.status || "");
  return status && !["confirmed", "accepted"].includes(status) ? 1 : 0;
}

// A confirmed finding must have every claim it makes supported. If even one
// claim was rejected or left unverified, the finding is partial or pending,
// never fully confirmed.
export function enforceClaimConsistency(document) {
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    if (!finding || finding.false_positive) continue;
    const claims = Array.isArray(finding.claims) ? finding.claims : [];
    if (!claims.length) {
      // A deterministic confirmed fact still needs an explicit claim so the
      // report never shows "confirmed" with an empty claim-validation table.
      if (finding.status === "confirmed") {
        finding.claims = [{
          id: "artifact_fact",
          kind: "artifact",
          statement: "The cited artifact directly supports the finding.",
          verdict: "supported",
          reason: "Direct artifact evidence.",
        }];
        finding.claim_verdict = "supported";
      }
      continue;
    }
    const nonSupported = claims.filter((claim) => claim && claim.verdict && claim.verdict !== "supported");
    if (!nonSupported.length) {
      finding.claim_verdict = "supported";
      continue;
    }
    const supported = claims.some((claim) => claim && claim.verdict === "supported");
    finding.claim_verdict = supported
      ? "partial"
      : (nonSupported.some((claim) => claim.verdict === "unsupported") ? "unsupported" : "unverified");
    if (finding.status === "confirmed") {
      finding.status = supported ? "partially_confirmed" : "needs_validation";
      finding.requires_validation = true;
    }
  }
}

export function renumberDocument(document) {
  const findings = Array.isArray(document?.findings) ? document.findings : null;
  if (!findings?.length) return new Map();
  // Merge the same root cause across static, dynamic, and dependency lanes
  // before numbering. Duplicate rows inflated the headline count and made the
  // report look less authoritative.
  splitMixedFindings(findings);
  const aliases = dedupeFindingsByRootCause(findings);
  // Give each issue class the same severity floor regardless of which lane
  // produced it, then let the impact gate decide whether the impact is
  // demonstrated. Without this, an RCE from a deterministic rule could be
  // rated lower than a configuration finding from the AI lane.
  for (const finding of findings) applyClassSeverity(finding);
  // The impact gate can lower a severity (for example high to medium). IDs
  // encode severity, so apply the gate and the calibrated scores first and
  // number the findings from the final severity. Numbering first left IDs such
  // as "HI-04" attached to a medium finding.
  applyImpactGate(findings);
  attachCvssScores(findings, { refresh: true });
  const scoreOf = (finding) => {
    const cvss = finding?.cvss || {};
    const entry = cvss.v40 || cvss.v31 || cvss.v2 || null;
    const score = Number(entry?.score);
    return Number.isFinite(score) ? score : -1;
  };
  // Number in linear severity order across the whole list. The triage UI
  // groups confirmed and validation findings separately, so IDs intentionally
  // stay severity-first rather than restarting in each visible section.
  findings.sort((a, b) => {
    const dismissed = Number(Boolean(a.false_positive)) - Number(Boolean(b.false_positive));
    if (dismissed) return dismissed;
    const severity = (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9);
    if (severity) return severity;
    return scoreOf(b) - scoreOf(a)
      || String(a.id || "").localeCompare(String(b.id || ""));
  });
  const idMap = new Map();
  const newIdByOld = new Map();
  let index = 0;
  for (const finding of findings) {
    // Number findings once, in report order. Severity is shown as its own
    // badge, so the ID stays stable when a later stage adjudicates severity.
    index += 1;
    const nextId = findingIdAt(index);
    if (finding.id) {
      newIdByOld.set(String(finding.id).toUpperCase(), nextId);
      if (String(finding.id).toUpperCase() !== nextId) idMap.set(String(finding.id).toUpperCase(), nextId);
    }
    finding.id = nextId;
  }
  for (const [removedId, primaryOldId] of aliases) {
    const target = newIdByOld.get(String(primaryOldId).toUpperCase()) || primaryOldId;
    if (removedId !== target) idMap.set(String(removedId).toUpperCase(), target);
  }
  if (idMap.size) {
    for (const finding of findings) remapFindingReferences(finding, idMap);
  }
  // Remove causal claims that are not supported by the cited finding. This
  // prevents text such as "plugin upload is reachable via JWT/command
  // injection" when neither cited finding enables the upload.
  if (findings.length) {
    const byId = new Map(findings.map((finding) => [String(finding.id).toUpperCase(), finding]));
    for (const finding of findings) {
      for (const key of ["impact", "background", "recommendation", "verification"]) {
        if (typeof finding[key] === "string") finding[key] = sanitizeCausalReferences(finding[key], finding, byId);
      }
      if (Array.isArray(finding.notes)) finding.notes = finding.notes.map((item) => sanitizeCausalReferences(item, finding, byId));
    }
  }
  if (idMap.size && document.summary && typeof document.summary === "object") {
    for (const key of ["title", "subtitle", "bottom_line", "narrative"]) {
      if (typeof document.summary[key] === "string") document.summary[key] = remapText(document.summary[key], idMap);
    }
    if (Array.isArray(document.summary.top_actions)) {
      document.summary.top_actions = document.summary.top_actions.map((item) => remapText(item, idMap));
    }
  }
  return idMap;
}

export function rootCauseKey(finding) {
  if (!finding) return null;
  const title = String(finding.title || "").toLowerCase();
  const text = `${finding.title || ""} ${finding.impact || ""} ${finding.recommendation || ""} ${(finding.cwe || []).join(" ")}`.toLowerCase();
  const evidencePath = (finding.evidence || []).find((item) => item?.path)?.path || "";
  let endpoint = evidencePath.replace(/\\/g, "/").toLowerCase();
  try {
    const url = new URL(evidencePath);
    endpoint = url.pathname.replace(/\/+$/, "").toLowerCase() || "/";
  } catch { /* source path */ }
  const has = (pattern) => pattern.test(text);
  const endpointOr = (fallback) => endpoint || fallback;

  if (/jquery/.test(title)) return "component:jquery";
  if (/bootstrap/.test(title)) return "component:bootstrap";
  if (/lodash/.test(title)) return "component:lodash";
  if (/container base image|base image.*old patch|old patch tag/.test(title)) return "component:base-image";

  if (has(/network security config.*trusts? user-installed|trusts? user-installed (?:ca|certificate)/i)) return "android:user-ca-trust";
  if (has(/password reset.*(predict|token|response)|reset token|reset-token|makeResetToken|parseResetToken/i)) return "reset-token";
  if (has(/cookie.*(missing|security flags)|missing security flags/)) {
    // Framework temp-data and antiforgery cookies are not session credentials.
    if (/cookietempdataprovider|tempdata|antiforgery|requestverification|xsrf/i.test(text) && !/auth|session|login|remember/i.test(text)) return null;
    return "auth-cookie-flags";
  }
  if (has(/\bunsigned\b.*\bcookie\b|\bauth(?:entication)? cookie\b.*unsigned|base64 json|client-side state/)) return "auth-cookie";
  if (has(/default (admin|administrative|credential)|default credentials|admin\/admin/)) return "default-credentials";
  if (has(/jwt.*(alg.?none|none algorithm)|alg.?none accepted/)) return "jwt-alg-none";
  if (/weak jwt|jwt signing secret|signing secret/.test(title) || (/jwt/.test(title) && /secret/.test(title))) return "jwt-weak-secret";
  if (has(/cors/)) return "cors";
  if (has(/security headers|content-security-policy is absent|missing.*headers/)) return "security-headers";
  if (has(/profile.*(card|api.?key|data exposure)|api endpoint exposes sensitive fields|base64.*card/)) return "profile-exposure";
  if (has(/audit.*(missing|no audit)|no audit.*(failed|admin)|audit table lacks|not audited|missing audit/)) return "audit-logging";
  if (has(/avatar.*(allowlist|bypass)|allowlist bypass.*ssrf/)) return "ssrf-allowlist";
  if (has(/csv formula|csv injection|csv export/)) return "csv-injection";
  if (has(/host header|password.?reset poisoning/)) return "host-header";
  if (has(/x-original-url|acl rewrite/)) return "auth-bypass:acl";
  if (has(/x-admin/)) return "auth-bypass:x-admin";
  if (has(/stack.?trace|verbose error/)) return "debug-error";
  if (has(/html injection|unsafe html/)) return "xss:html-injection";
  if (has(/\bmfa\b|multi-factor/)) return "mfa-bypass";
  if (has(/rate.?limit|lockout/)) return "rate-limit";
  if (has(/markpaid|mark.*paid/)) return "markpaid";
  if (has(/price|unit price|negative total|bank transfer|gift.?card/)) return "price-tampering";
  if (has(/state-changing action is accepted over get|state-changing.*\bget\b/)) return "csrf";
  if (has(/blind|boolean|time.?based/) && has(/sql/)) return "sql-injection:blind";
  if (/login/.test(title) && has(/sql/)) return "sql-injection:login";
  if (/ticket search|support search/.test(title) && has(/sql/)) return "sql-injection:support-search";
  if (/admin ticket|second.?order/.test(title) && has(/sql/)) return "sql-injection:admin-ticket";
  if (/order lookup|orders\/status|blind sql/.test(title)) return "sql-injection:order-lookup";
  if (/product search|products\/search/.test(title) && has(/sql/)) return "sql-injection:product-search";
  if (has(/ticket search|support search|support\/search/) && has(/sql/)) return "sql-injection:support-search";
  if (has(/admin ticket|second.?order/) && has(/sql/)) return "sql-injection:admin-ticket";
  if (has(/order lookup|orders\/status|blind sql/)) return "sql-injection:order-lookup";
  if (has(/sql injection|sqli|sql error|string-built query|raw sql/)) {
    if (/login|accountcontroller/i.test(title)) return "sql-injection:login";
    if (/apiorders|order lookup|orders\/status|blind sql/i.test(title) || /\/api\/orders\/status/.test(endpoint)) return "sql-injection:order-lookup";
    if (/apiproducts|product search/i.test(title)) return "sql-injection:product-search";
    if (/admincontroller|admin ticket|second.?order/i.test(title)) return "sql-injection:admin-ticket";
    if (/supportcontroller|support search|support\/search|sql error triggered by q/i.test(title) || /\/support\/search/.test(endpoint)) return "sql-injection:support-search";
    return `sql-injection:${endpointOr("generic")}`;
  }
  if (has(/command injection|os command|shell command|command execution/)) {
    if (/ping|diagnostic/.test(`${text} ${endpoint}`) || /\/admin\/ping/.test(endpoint)) return "command-injection:ping";
    return `command-injection:${endpointOr("generic")}`;
  }
  if (has(/unsigned assembly|assembly\.load/)) return "rce:unsigned-assembly";
  if (has(/shell script|remote download|curl.*\|.*sh|unsigned update|downloaded update/)) return "supply-chain:shell-script";
  if (has(/typenamehandling|type handler|\$type|deserializ/)) return "deserialization:typenamehandling";
  if (has(/xxe|external entity/)) return "xxe:xml-import";
  if (has(/path traversal|directory traversal|documents\/raw/)) return "path-traversal:documents-raw";
  if (has(/unrestricted.*upload|arbitrary.*upload|html upload/)) return "upload:unrestricted";
  if (has(/dom.*xss|innerhtml/)) return "xss:dom";
  if (has(/stored.*xss/)) return "xss:stored";
  if (has(/unescaped razor|cross-site scripting/)) {
    if (/ticket|comment|body|stored/i.test(text)) return "xss:stored";
    if (/search|query|reflected/i.test(text)) return "xss:reflected";
    return `xss:${endpointOr("generic")}`;
  }
  if (has(/reflected.*xss|\bxss\b/)) return `xss:${endpointOr("reflected")}`;
  if (has(/open redirect/)) return "open-redirect";
  if (has(/csrf|cross-site request forgery|anti-forgery|antiforgery/)) return "csrf";
  if (has(/ssrf|server-side request forgery/)) return `ssrf:${endpointOr("generic")}`;
  if (has(/mass.?assign|over-posting|role field/)) return "mass-assignment";
  if (has(/idor|object-level|ownership|invoice.*(view|download)|document.*download|vault.*reveal/)) {
    if (/invoice/.test(text)) return "idor:invoice";
    if (/document/.test(text)) return "idor:document";
    if (/vault/.test(text)) return "idor:vault";
    if (/ticket/.test(text)) return "idor:support-ticket";
    return `idor:${endpointOr("generic")}`;
  }
  if (has(/mass.?assign|over-posting|role field/)) return "mass-assignment";
  if (has(/coupon/)) return "coupon";
  if (has(/gift card|gift-card/)) return "gift-card";
  if (has(/refund/)) return "refund-fail-open";
  if (has(/mfa/)) return "mfa-bypass";
  if (has(/password policy|weak password/)) return "password-policy";
  if (has(/log injection|written to logs|logs? without encoding|user-controlled values.*logs/)) return "log-injection";
  if (has(/logs? .*exposed|exposed.*logs?|audit logfile|audit\/logs|logs served|plaintext credentials.*log|plaintext passwords.*log|passwords.*logged|log directory|credentials.*logged|request bodies.*log/)) return "log-exposure";
  if (has(/audit.*purge|destructive endpoint.*purge|unauthenticated access to .*purge/)) return "audit-purge";
  if (has(/unauthenticated access to .*export|export.*without authentication/)) return "export-unauth";
  if (has(/debug.*config|configuration.*exposed|debug endpoint/)) return "debug-config";
  if (has(/environment.*exposed|exposed.*environment|audit\/environment/)) return "environment-exposure";
  if (has(/admin.*users|user directory/)) return "admin-users";
  if (has(/swagger|openapi|api documentation/)) return "swagger-exposure";
  if (has(/directory browsing|directory listing|upload directory|uploads\//)) return "directory-browsing";
  if (has(/profile api|profile.*(card|api.?key|sensitive)/)) return "profile-exposure";
  if (has(/admin export|x-admin.*export/)) return "admin-export";
  if (has(/support export|unauthenticated.*export|export.*without authentication/)) return "export-unauth";
  if (has(/container.*root|runs as root/)) return "container-root";
  if (has(/cleartext|http.*(served|exposure)/)) return "transport-cleartext";
  if (has(/certificate validation|tls validation disabled/)) return "tls-validation";
  if (has(/\bmd5\b|unsalted md5/)) return "weak-crypto:md5";
  if (has(/aes.?ecb|ciphermode\.ecb/)) return "weak-crypto:aes-ecb";
  if (has(/weak crypt|unsalted/)) return "weak-crypto";
  if (has(/dependency advisory: newtonsoft|newtonsoft.*(12\.0\.3|outdated)/)) return "dependency:newtonsoft";
  if (has(/outdated jquery|vulnerable jquery/)) return "component:jquery";
  if (has(/outdated bootstrap|vulnerable bootstrap/)) return "component:bootstrap";
  if (has(/outdated lodash|vulnerable lodash/)) return "component:lodash";
  if (has(/subresource integrity|missing sri/)) return "sri";
  if (has(/host header|password.?reset poisoning/)) return "host-header";
  if (has(/clickjacking|can be framed/) && !has(/frame-ancestors/)) return "clickjacking";
  if (has(/banner disclosed|server or framework banner/)) return "banner";
  if (has(/sensitive value found/)) {
    const identity = finding.fingerprint || finding.evidence?.[0]?.excerpt?.slice(0, 100) || finding.title || "";
    return `secret:${identity}`;
  }
  return null;
}

function rootCauseTitleScore(finding) {
  const text = `${finding.title || ""} ${finding.impact || ""}`.toLowerCase();
  let score = 0;
  if (/sql injection|command injection|ssrf|xxe|idor|default credentials|unsigned|bypass|rce|deserialization/.test(text)) score += 4;
  if (/path traversal|cors|markpaid|mass assignment|coupon|price|refund|mfa|reset token|log/.test(text)) score += 2;
  if (finding.source === "web_scan" || finding.dynamic_validation?.kind === "web_scan") score += 2;
  if (finding.source === "deterministic" || finding.source === "owasp-coverage") score += 1;
  return score;
}

// Merge the same root cause across static, dynamic, and dependency lanes. The
// report previously showed separate rows for a source finding, its runtime
// reproduction, and a second scanner's wording of the same defect.
export function dedupeFindingsByRootCause(findings) {
  if (!Array.isArray(findings)) return new Map();
  const groups = new Map();
  for (const finding of findings) {
    if (!finding || finding.false_positive) continue;
    const key = rootCauseKey(finding);
    if (!key) continue;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(finding);
  }
  const aliases = new Map();
  let removed = 0;
  for (const group of groups.values()) {
    if (group.length < 2) continue;
    group.sort((a, b) => {
      const severity = (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9);
      if (severity) return severity;
      const status = (finding) => finding.status === "confirmed" ? 0 : 1;
      if (status(a) !== status(b)) return status(a) - status(b);
      return rootCauseTitleScore(b) - rootCauseTitleScore(a);
    });
    const primary = group[0];
    for (const duplicate of group.slice(1)) {
      const evidence = Array.isArray(primary.evidence) ? primary.evidence : [];
      const seen = new Set(evidence.map((item) => `${item?.path}|${item?.line_start}|${item?.line_end}|${item?.excerpt}`));
      for (const item of Array.isArray(duplicate.evidence) ? duplicate.evidence : []) {
        const key = `${item?.path}|${item?.line_start}|${item?.line_end}|${item?.excerpt}`;
        if (seen.has(key)) continue;
        seen.add(key);
        evidence.push(item);
      }
      primary.evidence = evidence.slice(0, 12);
      primary.sources = [...new Set([primary.source, ...(primary.sources || []), duplicate.source, ...(duplicate.sources || [])].filter(Boolean))];
      if (primary.sources.length > 1) primary.source = "both";
      if (duplicate.source_validated) primary.source_validated = true;
      if ((RANK[duplicate.severity] ?? 9) < (RANK[primary.severity] ?? 9)) primary.severity = duplicate.severity;
      if (duplicate.status === "confirmed") primary.status = "confirmed";
      if (!primary.proof_of_concept && duplicate.proof_of_concept) primary.proof_of_concept = duplicate.proof_of_concept;
      if ((!Array.isArray(primary.data_dumps) || !primary.data_dumps.length) && Array.isArray(duplicate.data_dumps) && duplicate.data_dumps.length) primary.data_dumps = duplicate.data_dumps;
      if (!primary.dynamic_validation && duplicate.dynamic_validation) primary.dynamic_validation = duplicate.dynamic_validation;
      if (!primary.remediation && duplicate.remediation) primary.remediation = duplicate.remediation;
      primary.wstg = [...new Set([...(primary.wstg || []), ...(duplicate.wstg || [])])];
      primary.owasp = [...new Set([...(primary.owasp || []), ...(duplicate.owasp || [])])];
      primary.cwe = [...new Set([...(primary.cwe || []), ...(duplicate.cwe || [])])];
      if (duplicate.id && primary.id) aliases.set(String(duplicate.id).toUpperCase(), String(primary.id).toUpperCase());
      const index = findings.indexOf(duplicate);
      if (index >= 0) {
        findings.splice(index, 1);
        removed += 1;
      }
    }
  }
  return aliases;
}

function sanitizeCausalReferences(text, finding, byId) {
  if (typeof text !== "string" || !text) return text;
  return text.replace(/\b(?:via|through|using|by)\s+((?:CR|HI|ME|LO|FN)-\d{2}(?:\s*(?:,|\/|and)\s*(?:CR|HI|ME|LO|FN)-\d{2})*)/gi, (match) => {
    const ids = match.match(/(?:CR|HI|ME|LO|FN)-\d{2}/g) || [];
    const related = ids.map((id) => byId.get(String(id).toUpperCase())).filter(Boolean);
    if (!related.length) return match;
    const current = `${finding.title || ""} ${finding.impact || ""}`.toLowerCase();
    const keywords = ["auth", "login", "session", "upload", "plugin", "access", "admin", "sql", "command", "ssrf", "xxe", "deserial", "cookie", "jwt", "redirect", "file", "idor", "rewrite", "header", "proxy", "ticket", "invoice", "document", "vault", "log"];
    const relevant = related.some((item) => {
      const target = `${item.title || ""} ${item.impact || ""}`.toLowerCase();
      return keywords.some((keyword) => current.includes(keyword) && target.includes(keyword));
    });
    if (relevant) return match;
    // If the removed cause was an access-control/rewrite finding, point at it;
    // otherwise drop the unsupported causal claim entirely.
    const access = related.find((item) => /access|authorization|rewrite|admin|bypass/i.test(`${item.title || ""} ${item.impact || ""}`));
    return access ? `via ${access.id}` : "";
  }).replace(/\s{2,}/g, " ").replace(/\s+([.,;])/g, "$1").trim();
}

function remapFindingReferences(finding, idMap) {
  if (!finding || !idMap.size) return;
  for (const key of ["title", "impact", "background", "recommendation", "verification"]) {
    if (typeof finding[key] === "string") finding[key] = remapText(finding[key], idMap);
  }
  if (Array.isArray(finding.notes)) finding.notes = finding.notes.map((item) => remapText(item, idMap));
  if (finding.proof_of_concept && typeof finding.proof_of_concept === "object") {
    for (const key of ["title", "code", "expected_vulnerable", "expected_fixed"]) {
      if (typeof finding.proof_of_concept[key] === "string") finding.proof_of_concept[key] = remapText(finding.proof_of_concept[key], idMap);
    }
    if (Array.isArray(finding.proof_of_concept.steps)) finding.proof_of_concept.steps = finding.proof_of_concept.steps.map((item) => remapText(item, idMap));
  }
}

function findingConsolidationKey(finding) {
  if (!finding) return null;
  const title = String(finding.title || "").trim().replace(/\s+/g, " ").toLowerCase();
  if (!title) return null;
  const source = String(finding.source || (Array.isArray(finding.sources) ? finding.sources[0] : "") || "").toLowerCase();
  const rule = String(finding.rule_id || finding.rule || "").trim().toLowerCase();
  const credentialText = `${title} ${finding.impact || ""} ${(finding.evidence || []).map((item) => item?.excerpt || "").join(" ")}`;
  if (/\bAWS\b|aws_access|aws_secret/i.test(credentialText)
    && /credential|access key|secret|key/i.test(credentialText)) {
    return "credential:aws";
  }
  if (/md5|sha-?1|\bdes\b|\brc4\b|\becb\b|weak crypt/i.test(`${title} ${finding.impact || ""}`)) {
    return "crypto:weak";
  }
  if (/webview javascript is enabled|enables javascript in webview|javascript is enabled in a webview/i.test(`${title} ${finding.impact || ""}`)) {
    return "webview:javascript";
  }
  if (/secret/i.test(source)) {
    // Group the same credential value across multiple files and lines into one
    // finding. Distinct values remain separate.
    const identity = String(finding.fingerprint || "").trim()
      || String(finding.evidence?.[0]?.excerpt || "").slice(0, 160);
    return `${source}|${rule}|${title}|${identity}`;
  }
  if (rule) return `rule|${rule}|${title}`;
  if (/opengrep|sast|semgrep|codeql/.test(`${source} ${(finding.sources || []).join(" ")}`)) return `sast|${title}`;
  return `${source}|${title}`;
}

// A single root cause can appear in many files (for example one ReDoS rule at
// eight call sites). Keep one finding and attach every affected location as
// evidence instead of inflating the report with one row per line.
export function consolidateSimilarFindings(findings) {
  if (!Array.isArray(findings)) return 0;
  const groups = new Map();
  for (const finding of findings) {
    const key = findingConsolidationKey(finding);
    if (!key) continue;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(finding);
  }
  let removed = 0;
  for (const [groupKey, group] of groups.entries()) {
    if (group.length < 2) continue;
    group.sort((a, b) => (
      Number(Boolean(a.false_positive)) - Number(Boolean(b.false_positive))
      || (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9)
      || (a.status === "confirmed" ? 0 : a.status === "partially_confirmed" ? 1 : 2)
        - (b.status === "confirmed" ? 0 : b.status === "partially_confirmed" ? 1 : 2)
    ));
    const primary = group[0];
    const allDismissed = group.every((item) => item.false_positive);
    const evidence = Array.isArray(primary.evidence) ? primary.evidence : [];
    const locations = new Map();
    for (const item of evidence) {
      if (item?.path) locations.set(`${item.path}:${item.line_start || 1}`, item);
    }
    for (const duplicate of group.slice(1)) {
      for (const item of Array.isArray(duplicate.evidence) ? duplicate.evidence : []) {
        const key = item?.path ? `${item.path}:${item.line_start || 1}` : null;
        if (key && locations.has(key)) continue;
        if (key) locations.set(key, item);
        evidence.push(item);
      }
      primary.sources = [...new Set([...(primary.sources || []), ...(duplicate.sources || []), duplicate.source].filter(Boolean))];
      if ((RANK[duplicate.severity] ?? 9) < (RANK[primary.severity] ?? 9)) primary.severity = duplicate.severity;
      if (duplicate.source_validated) primary.source_validated = true;
      if (!primary.proof_of_concept && duplicate.proof_of_concept) primary.proof_of_concept = duplicate.proof_of_concept;
      if (!primary.dynamic_validation && duplicate.dynamic_validation) primary.dynamic_validation = duplicate.dynamic_validation;
      if (!primary.remediation && duplicate.remediation) primary.remediation = duplicate.remediation;
      primary.occurrences = (Number(primary.occurrences) || 1) + (Number(duplicate.occurrences) || 1);
      const index = findings.indexOf(duplicate);
      if (index >= 0) {
        findings.splice(index, 1);
        removed += 1;
      }
    }
    primary.evidence = evidence.slice(0, 30);
    primary.affected_locations = [...locations.values()]
      .slice(0, 30)
      .map((item) => ({ path: item.path, line_start: item.line_start || 1, line_end: item.line_end || item.line_start || 1 }));
    primary.occurrences = primary.affected_locations.length || primary.occurrences || 1;
    primary.false_positive = allDismissed ? true : false;
    if (groupKey === "credential:aws") {
      primary.title = "Hardcoded AWS credentials in application source";
      primary.severity = "high";
      primary.impact = "AWS access key ID and secret access key are hardcoded in the application. Anyone who obtains the APK can extract and use them until the keys are rotated.";
      primary.recommendation = "Remove the keys from the APK, rotate them immediately, and load credentials from a server-side secret store.";
    }
    if (groupKey === "crypto:weak") {
      primary.title = "Weak cryptographic algorithm or mode is used";
      primary.severity = "medium";
      primary.impact = "Application source selects a weak cipher mode or digest. MD5, SHA-1, DES, RC4, and ECB are unsuitable for protecting credentials or sensitive data.";
      primary.recommendation = "Use AES-GCM with a Keystore-backed key and SHA-256 or stronger for integrity.";
    }
    if (groupKey === "webview:javascript") {
      primary.title = "WebView JavaScript is enabled";
      primary.severity = "medium";
      primary.impact = "JavaScript is enabled in a WebView. If the WebView loads attacker-controlled content, script execution runs in the application context.";
      primary.recommendation = "Only enable JavaScript for trusted, bundled content and validate every URL before loading it.";
    }
  }
  return removed;
}

// Exported components are reachability evidence unless a sensitive action is
// demonstrated. Never let an AI aggregate promote a launcher or SDK export to
// high/critical, and drop duplicate aggregate exports when the deterministic
// per-component findings already cover them.
export function capExportedComponentFindings(document) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  for (const finding of findings) {
    if (!/^(?:Exported|exported) (?:deep-link )?(?:activity|service|receiver|content provider)|is reachable without permission|is bindable by other apps|accepts external (?:intents|broadcasts|URIs)|is accessible without permission/i.test(String(finding?.title || ""))) continue;
    // A confirmed runtime proof demonstrates an actual effect; keep its grade.
    const runtime = [finding?.dynamic_validation, finding?.android_scan_validation]
      .some((validation) => validation && String(validation.status || "").toLowerCase() === "confirmed");
    if (runtime) continue;
    if (["critical", "high"].includes(String(finding.severity || ""))) finding.severity = "medium";
  }
  return findings;
}

export function dropDuplicateAggregateExports(document) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  const deterministic = findings.filter((finding) => /^Exported/i.test(String(finding?.title || ""))
    && !/llm|openai|opencode|agent|\bai\b/i.test([...(finding.sources || []), finding.source || ""].join(" ")));
  if (!deterministic.length) return findings;
  for (let index = findings.length - 1; index >= 0; index -= 1) {
    const finding = findings[index];
    const sources = [...(finding?.sources || []), finding?.source || ""].join(" ");
    if (/^Exported/i.test(String(finding?.title || "")) && /llm|openai|opencode|agent|\bai\b/i.test(sources)) {
      findings.splice(index, 1);
    }
  }
  return findings;
}
