import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { databaseEnabled, querySync, safeJsonStringify } from "./db/index.js";
import { syncOccurrenceValidation } from "./library.js";

const FEEDBACK_FILE = path.join(config.dataDir, "feedback.json");
const DISPOSITIONS = new Set(["true_positive", "false_positive", "accepted_risk", "needs_validation"]);
const SCOPES = new Set(["instance", "project", "rule"]);
const CONFIDENCE = new Set(["low", "medium", "high"]);
const SUPPRESSION_DAYS = 90;

function nowIso() {
  return new Date().toISOString();
}

function readJson() {
  try {
    const data = JSON.parse(fs.readFileSync(FEEDBACK_FILE, "utf8"));
    return {
      outcomes: data?.outcomes && typeof data.outcomes === "object" ? data.outcomes : {},
      events: Array.isArray(data?.events) ? data.events : [],
      suppressions: Array.isArray(data?.suppressions) ? data.suppressions : [],
    };
  } catch {
    return { outcomes: {}, events: [], suppressions: [] };
  }
}

function writeJson(data) {
  fs.mkdirSync(config.dataDir, { recursive: true });
  const temp = `${FEEDBACK_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(data, null, 2)}\n`, "utf8");
  fs.renameSync(temp, FEEDBACK_FILE);
}

function clean(value, max = 1000) {
  return String(value ?? "").trim().slice(0, max);
}

function normalizeContext(value) {
  return String(value ?? "")
    .replace(/\s+/g, " ")
    .replace(/\b\d+\b/g, "#")
    .trim()
    .slice(0, 600);
}

export function ruleIdForFinding(finding) {
  return clean(
    finding?.rule_id
    || finding?.ruleId
    || finding?.rule
    || finding?.detector
    || finding?.title
    || finding?.category
    || "unknown-rule",
    160,
  );
}

export function fingerprintFinding(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence[0] || {} : {};
  const context = normalizeContext(evidence.excerpt || finding?.description || finding?.impact || "");
  const source = [
    ruleIdForFinding(finding),
    finding?.category || "",
    evidence.path || finding?.proof_of_concept?.injection_point?.source_file || "",
    normalizeContext(finding?.proof_of_concept?.injection_point?.parameter || ""),
    context,
  ].join("\u0000");
  return `fp_${crypto.createHash("sha256").update(source).digest("hex").slice(0, 32)}`;
}

const SIMILARITY_STOPWORDS = new Set([
  "android", "application", "app", "permission", "permissions", "exported", "component",
  "components", "activity", "activities", "service", "services", "receiver", "receivers",
  "provider", "providers", "content", "security", "privacy", "support", "supports", "without",
  "installed", "install", "expose", "exposes", "exposed", "protection", "documented", "purpose",
  "limited", "missing", "present", "relies", "defined", "externally", "addresses", "versions",
  "version", "file", "files", "data", "native", "bridge", "webview", "logging", "strings",
]);

function usefullSourcePath(value) {
  const text = clean(value).toLowerCase();
  if (!text) return false;
  if (/(?:^|\/)(?:base|split_config[^/]*)\.apk$|androidmanifest\.xml$|classes\d*\.dex$|^assets\/|^res\//i.test(text)) return false;
  return /\.(?:js|jsx|ts|tsx|mjs|cjs|py|rb|php|java|kt|kts|go|cs|swift|m|mm|c|cc|cpp|h|hpp|xml|json|ya?ml)$/i.test(text);
}

function meaningfulTerms(text) {
  return [...new Set(
    String(text || "")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((word) => word.length >= 5 && !SIMILARITY_STOPWORDS.has(word)),
  )];
}

export function similarFindings(finding, findings = [], limit = 5) {
  if (!finding) return [];
  const targetFingerprint = fingerprintFinding(finding);
  const targetRule = clean(finding.rule_id || finding.ruleId || finding.rule || finding.detector || "").toLowerCase();
  const targetCwe = clean(finding.cwe).toLowerCase();
  const targetPath = clean(finding.evidence?.[0]?.path).toLowerCase();
  const targetWords = new Set(meaningfulTerms(`${finding.title || ""} ${finding.description || ""} ${finding.impact || ""}`));
  return (Array.isArray(findings) ? findings : [])
    .filter((candidate) => candidate && candidate.id && candidate.id !== finding.id && !candidate.false_positive)
    .map((candidate) => {
      let score = 0;
      const reasons = [];
      if (fingerprintFinding(candidate) === targetFingerprint) {
        score += 6;
        reasons.push("same fingerprint");
      }
      const candidateRule = clean(candidate.rule_id || candidate.ruleId || candidate.rule || candidate.detector || "").toLowerCase();
      if (targetRule && candidateRule && candidateRule === targetRule) {
        score += 3;
        reasons.push("same rule");
      }
      if (targetCwe && clean(candidate.cwe).toLowerCase() === targetCwe) {
        score += 2;
        reasons.push("same CWE");
      }
      const candidatePath = clean(candidate.evidence?.[0]?.path).toLowerCase();
      if (usefullSourcePath(targetPath) && usefullSourcePath(candidatePath)
        && (candidatePath === targetPath || candidatePath.split("/").slice(0, -1).join("/") === targetPath.split("/").slice(0, -1).join("/"))) {
        score += 2;
        reasons.push("same source file or directory");
      }
      const shared = meaningfulTerms(`${candidate.title || ""} ${candidate.description || ""} ${candidate.impact || ""}`)
        .filter((word) => targetWords.has(word));
      if (shared.length >= 2) {
        score += Math.min(2, shared.length - 1);
        reasons.push(`specific shared terms: ${shared.slice(0, 3).join(", ")}`);
      }
      return {
        id: candidate.id,
        title: candidate.title || candidate.id,
        severity: candidate.severity || "medium",
        status: candidate.status || null,
        false_positive: Boolean(candidate.false_positive),
        score,
        reasons,
      };
    })
    .filter((candidate) => candidate.score >= 4 && candidate.reasons.length > 0)
    .sort((left, right) => right.score - left.score || left.id.localeCompare(right.id))
    .slice(0, Math.max(1, Math.min(10, limit)));
}

export function normalizeFeedbackInput(body = {}) {
  const disposition = clean(body.disposition, 40).toLowerCase();
  if (!DISPOSITIONS.has(disposition)) {
    throw Object.assign(new Error("Disposition must be true_positive, false_positive, accepted_risk, or needs_validation."), { status: 400 });
  }
  const scope = clean(body.scope || "instance", 20).toLowerCase();
  if (!SCOPES.has(scope)) {
    throw Object.assign(new Error("Scope must be instance, project, or rule."), { status: 400 });
  }
  const confidence = clean(body.confidence || "medium", 20).toLowerCase();
  if (!CONFIDENCE.has(confidence)) {
    throw Object.assign(new Error("Confidence must be low, medium, or high."), { status: 400 });
  }
  const reasonCode = clean(body.reason_code, 80).toLowerCase() || null;
  if (disposition === "false_positive" && !reasonCode) {
    throw Object.assign(new Error("A reason code is required for a false positive."), { status: 400 });
  }
  return {
    disposition,
    reason_code: reasonCode,
    scope,
    confidence,
    note: clean(body.note, 2000) || null,
  };
}

function evidenceSnapshot(finding) {
  return {
    evidence: Array.isArray(finding?.evidence) ? finding.evidence.slice(0, 3) : [],
    cwe: finding?.cwe || null,
    owasp: finding?.owasp || null,
    dynamic_validation: finding?.dynamic_validation || null,
  };
}

function outcomeRecord({ review, finding, user, input }) {
  const now = nowIso();
  return {
    org_id: review.org_id || null,
    project_id: review.project_id || null,
    review_id: review.id,
    finding_id: finding.id,
    fingerprint: fingerprintFinding(finding),
    rule_id: ruleIdForFinding(finding),
    title: clean(finding.title || finding.id, 300),
    severity: clean(finding.severity || "medium", 20),
    category: clean(finding.category || "", 120),
    dynamic_status: clean(finding.dynamic_validation?.status || finding.status || "", 40) || null,
    disposition: input.disposition,
    reason_code: input.reason_code,
    scope: input.scope,
    confidence: input.confidence,
    note: input.note,
    reviewer_id: user?.id || null,
    reviewer_name: user?.name || user?.email || null,
    evidence: evidenceSnapshot(finding),
    created_at: now,
    updated_at: now,
  };
}

function recordEventDb(outcome, event, detail = {}) {
  querySync(
    `INSERT INTO finding_feedback_events
       (id, org_id, project_id, review_id, finding_id, fingerprint, rule_id, event, detail, actor_id, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,now())`,
    [
      crypto.randomUUID(),
      outcome.org_id,
      outcome.project_id,
      outcome.review_id,
      outcome.finding_id,
      outcome.fingerprint,
      outcome.rule_id,
      event,
      safeJsonStringify(detail),
      outcome.reviewer_id,
    ],
  );
}

function recordEventJson(data, outcome, event, detail = {}) {
  data.events.push({
    id: crypto.randomUUID(),
    ...outcome,
    event,
    detail,
    created_at: nowIso(),
  });
  data.events = data.events.slice(-5000);
}

function suppressionFor(outcome) {
  if (outcome.disposition !== "false_positive") return null;
  return {
    id: crypto.randomUUID(),
    org_id: outcome.org_id,
    project_id: outcome.project_id,
    review_id: outcome.review_id,
    fingerprint: outcome.fingerprint,
    rule_id: outcome.rule_id,
    scope: outcome.scope,
    reason_code: outcome.reason_code,
    note: outcome.note,
    created_by: outcome.reviewer_id,
    created_at: nowIso(),
    expires_at: new Date(Date.now() + SUPPRESSION_DAYS * 24 * 60 * 60 * 1000).toISOString(),
  };
}

export function recordFindingFeedback({ review, finding, user, body }) {
  const input = normalizeFeedbackInput(body);
  const outcome = outcomeRecord({ review, finding, user, input });
  const suppression = suppressionFor(outcome);
  if (databaseEnabled()) {
    querySync(
      `INSERT INTO finding_outcomes
         (org_id, project_id, review_id, finding_id, fingerprint, rule_id, title, severity, category,
          dynamic_status, disposition, reason_code, scope, confidence, note, reviewer_id, reviewer_name,
          evidence, created_at, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::jsonb,$19,$19)
       ON CONFLICT (review_id, finding_id) DO UPDATE SET
         fingerprint = EXCLUDED.fingerprint,
         rule_id = EXCLUDED.rule_id,
         title = EXCLUDED.title,
         severity = EXCLUDED.severity,
         category = EXCLUDED.category,
         dynamic_status = EXCLUDED.dynamic_status,
         disposition = EXCLUDED.disposition,
         reason_code = EXCLUDED.reason_code,
         scope = EXCLUDED.scope,
         confidence = EXCLUDED.confidence,
         note = EXCLUDED.note,
         reviewer_id = EXCLUDED.reviewer_id,
         reviewer_name = EXCLUDED.reviewer_name,
         evidence = EXCLUDED.evidence,
         updated_at = now()`,
      [
        outcome.org_id, outcome.project_id, outcome.review_id, outcome.finding_id, outcome.fingerprint,
        outcome.rule_id, outcome.title, outcome.severity, outcome.category, outcome.dynamic_status,
        outcome.disposition, outcome.reason_code, outcome.scope, outcome.confidence, outcome.note,
        outcome.reviewer_id, outcome.reviewer_name, safeJsonStringify(outcome.evidence), outcome.created_at,
      ],
    );
    recordEventDb(outcome, "disposition", { previous: null, current: outcome.disposition, scope: outcome.scope, reason_code: outcome.reason_code });
    if (suppression) {
      querySync(
        `DELETE FROM finding_suppressions
          WHERE review_id = $1 AND fingerprint = $2 AND rule_id = $3 AND scope = $4`,
        [outcome.review_id, outcome.fingerprint, outcome.rule_id, outcome.scope],
      );
      querySync(
        `INSERT INTO finding_suppressions
           (id, org_id, project_id, review_id, fingerprint, rule_id, scope, reason_code, note, created_by, created_at, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [
          suppression.id, suppression.org_id, suppression.project_id, suppression.review_id,
          suppression.fingerprint, suppression.rule_id, suppression.scope, suppression.reason_code,
          suppression.note, suppression.created_by, suppression.created_at, suppression.expires_at,
        ],
      );
    }
  } else {
    const data = readJson();
    data.outcomes[`${outcome.review_id}:${outcome.finding_id}`] = outcome;
    recordEventJson(data, outcome, "disposition", { current: outcome.disposition, scope: outcome.scope, reason_code: outcome.reason_code });
    if (suppression) {
      data.suppressions = data.suppressions.filter((item) => !(
        item.review_id === outcome.review_id
        && item.fingerprint === outcome.fingerprint
        && item.rule_id === outcome.rule_id
        && item.scope === outcome.scope
      ));
      data.suppressions.push(suppression);
    }
    writeJson(data);
  }
  try {
    syncOccurrenceValidation({
      reviewId: outcome.review_id,
      findingId: outcome.finding_id,
      disposition: outcome.disposition,
    });
  } catch {
    // The library is derived data; a sync failure must not block feedback.
  }
  return outcome;
}

export function getFindingFeedback(reviewId, findingId) {
  if (!reviewId || !findingId) return null;
  if (databaseEnabled()) {
    return querySync(
      `SELECT * FROM finding_outcomes WHERE review_id = $1 AND finding_id = $2`,
      [reviewId, findingId],
    ).rows[0] || null;
  }
  return readJson().outcomes[`${reviewId}:${findingId}`] || null;
}

export function feedbackSummary({ orgId = null, reviewId = null } = {}) {
  if (databaseEnabled()) {
    const where = [];
    const params = [];
    if (reviewId) { params.push(reviewId); where.push(`review_id = $${params.length}`); }
    if (orgId) { params.push(orgId); where.push(`org_id = $${params.length}`); }
    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const rows = querySync(
      `SELECT disposition, count(*)::int AS count
         FROM finding_outcomes ${clause}
        GROUP BY disposition`,
      params,
    ).rows;
    const rules = querySync(
      `SELECT rule_id, count(*)::int AS total,
              count(*) FILTER (WHERE disposition = 'false_positive')::int AS false_positives,
              count(*) FILTER (WHERE disposition = 'true_positive')::int AS true_positives
         FROM finding_outcomes ${clause}
        GROUP BY rule_id ORDER BY total DESC LIMIT 40`,
      params,
    ).rows;
    const total = rows.reduce((sum, row) => sum + Number(row.count || 0), 0);
    return {
      total,
      by_disposition: Object.fromEntries(rows.map((row) => [row.disposition, Number(row.count)])),
      rules,
    };
  }
  const data = readJson();
  const outcomes = Object.values(data.outcomes).filter((outcome) => (
    (!reviewId || outcome.review_id === reviewId) && (!orgId || outcome.org_id === orgId)
  ));
  const byDisposition = {};
  const rules = new Map();
  for (const outcome of outcomes) {
    byDisposition[outcome.disposition] = (byDisposition[outcome.disposition] || 0) + 1;
    const row = rules.get(outcome.rule_id) || { rule_id: outcome.rule_id, total: 0, false_positives: 0, true_positives: 0 };
    row.total += 1;
    if (outcome.disposition === "false_positive") row.false_positives += 1;
    if (outcome.disposition === "true_positive") row.true_positives += 1;
    rules.set(outcome.rule_id, row);
  }
  return {
    total: outcomes.length,
    by_disposition: byDisposition,
    rules: [...rules.values()].sort((left, right) => right.total - left.total).slice(0, 40),
  };
}

export function listSuppressions({ orgId = null, reviewId = null } = {}) {
  if (databaseEnabled()) {
    const where = ["(expires_at IS NULL OR expires_at > now())", "invalidated_at IS NULL"];
    const params = [];
    if (reviewId) { params.push(reviewId); where.push(`review_id = $${params.length}`); }
    if (orgId) { params.push(orgId); where.push(`org_id = $${params.length}`); }
    return querySync(
      `SELECT * FROM finding_suppressions WHERE ${where.join(" AND ")} ORDER BY created_at DESC LIMIT 500`,
      params,
    ).rows;
  }
  const now = Date.now();
  return readJson().suppressions.filter((item) => (
    (!reviewId || item.review_id === reviewId)
    && (!orgId || item.org_id === orgId)
    && !item.invalidated_at
    && (!item.expires_at || new Date(item.expires_at).getTime() > now)
  ));
}

/** Active FP suppressions that can quiet findings on a future review. */
export function activeSuppressions({ orgId = null, projectId = null } = {}) {
  const rows = listSuppressions({ orgId });
  if (!projectId) return rows;
  return rows.filter((item) => {
    if (item.scope === "instance") return true;
    if (item.scope === "project") return !item.project_id || item.project_id === projectId;
    if (item.scope === "rule") return !item.project_id || item.project_id === projectId;
    return true;
  });
}

export function findingIsSuppressed(finding, suppressions = [], { reviewId = null, projectId = null, orgId = null } = {}) {
  if (!finding || !Array.isArray(suppressions) || !suppressions.length) return false;
  const fingerprint = fingerprintFinding(finding);
  const ruleId = ruleIdForFinding(finding);
  for (const item of suppressions) {
    if (item?.invalidated_at) continue;
    if (item?.expires_at && new Date(item.expires_at).getTime() <= Date.now()) continue;
    if (orgId && item.org_id && item.org_id !== orgId) continue;
    const scope = String(item.scope || "instance").toLowerCase();
    if (scope === "instance") {
      if (item.fingerprint === fingerprint && item.review_id && item.review_id === reviewId) return true;
      continue;
    }
    if (scope === "project") {
      if (item.fingerprint !== fingerprint) continue;
      if (!projectId || !item.project_id || item.project_id !== projectId) continue;
      return true;
    }
    if (scope === "rule") {
      if (!item.rule_id || item.rule_id !== ruleId) continue;
      if (item.project_id && projectId && item.project_id !== projectId) continue;
      return true;
    }
  }
  return false;
}

/**
 * Drop findings covered by an active false-positive suppression.
 * Instance scope only applies within the same review; project/rule scopes
 * carry forward so marked FPs stay quiet on later reviews.
 */
export function applyFindingSuppressions(findings, { orgId = null, projectId = null, reviewId = null } = {}) {
  const list = Array.isArray(findings) ? findings : [];
  let suppressions = [];
  try {
    suppressions = activeSuppressions({ orgId, projectId });
  } catch {
    return { findings: list, dropped: 0, suppressions: [] };
  }
  if (!suppressions.length) return { findings: list, dropped: 0, suppressions: [] };
  const kept = [];
  let dropped = 0;
  const context = { orgId, projectId, reviewId };
  for (const finding of list) {
    if (findingIsSuppressed(finding, suppressions, context)) {
      dropped += 1;
      continue;
    }
    kept.push(finding);
  }
  return { findings: kept, dropped, suppressions };
}
