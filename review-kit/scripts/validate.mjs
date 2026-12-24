#!/usr/bin/env node
/**
 * Validate a findings JSON document before rendering.
 *
 * Usage:
 *   node review-kit/scripts/validate.mjs [findings.json] [--repo .] [--no-excerpt-check]
 *
 * Exit codes:
 *   0 = valid
 *   1 = validation errors
 */
import fs from "node:fs";
import path from "node:path";

const SEVERITIES = new Set(["critical", "high", "medium", "low", "informational"]);
const CATEGORIES = new Set([
  "security", "reliability", "privacy", "performance",
  "maintainability", "dependencies", "malware", "build", "testing", "other",
]);
const EFFORTS = new Set(["S", "M", "L"]);
const CONFIDENCES = new Set(["high", "medium", "low"]);
const STATUSES = new Set(["confirmed", "partially_confirmed", "needs_validation", "accepted"]);
const REMEDIATION_KINDS = new Set(["patch", "upgrade", "config", "manual"]);
const REMEDIATION_STATUSES = new Set(["validated", "needs_validation", "advisory", "not_applicable"]);
const POC_TYPES = new Set(["http", "adb", "browser", "manual"]);
const POC_SAFETY = new Set(["read_only", "state_changing", "destructive"]);
const POC_STATUSES = new Set(["ready_for_manual_validation", "needs_environment_details", "omitted_for_safety"]);

function parseArgs(argv) {
  const args = { findings: null, repo: process.cwd(), excerptCheck: true };
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--repo") {
      args.repo = argv[++i];
    } else if (arg.startsWith("--repo=")) {
      args.repo = arg.slice("--repo=".length);
    } else if (arg === "--no-excerpt-check") {
      args.excerptCheck = false;
    } else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node review-kit/scripts/validate.mjs [findings.json] [--repo .] [--no-excerpt-check]");
      process.exit(0);
    } else {
      rest.push(arg);
    }
  }
  if (rest[0]) args.findings = rest[0];
  return args;
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isInside(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

const REDACTION_PLACEHOLDER_RE = /\[(?:REDACTED|VAULT)[^\]]*\]/g;

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Evidence is scrubbed before storage, so a port or token can appear as
// `[REDACTED:SEC-12]` while the source still contains the real value. Treat
// the placeholder as a wildcard instead of failing exact-match validation.
function excerptIsPresent(window, excerpt) {
  if (window.includes(excerpt)) return true;
  if (!/\[(?:REDACTED|VAULT)[^\]]*\]/.test(excerpt)) return false;
  const pattern = excerpt
    .split(REDACTION_PLACEHOLDER_RE)
    .map(escapeRegExp)
    .join("[^\\n]*");
  try {
    return new RegExp(pattern).test(window);
  } catch {
    return false;
  }
}

function countFindings(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, accepted: 0 };
  for (const finding of findings) {
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
    if (finding.status === "accepted") counts.accepted += 1;
  }
  return counts;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const repo = path.resolve(args.repo);
  const findingsPath = path.resolve(repo, args.findings || ".review/findings.json");
  const errors = [];

  let data;
  try {
    data = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
  } catch (error) {
    console.error(`[validate] cannot read ${findingsPath}: ${error.message}`);
    process.exit(1);
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    errors.push("Root value must be an object.");
  }

  const metadata = data?.metadata;
  if (!metadata || typeof metadata !== "object") {
    errors.push("metadata is required and must be an object.");
  } else {
    for (const key of ["repository", "commit", "reviewed_at", "template_version"]) {
      if (!isNonEmptyString(metadata[key])) errors.push(`metadata.${key} must be a non-empty string.`);
    }
    if (!Array.isArray(metadata.scope) || metadata.scope.length === 0) {
      errors.push("metadata.scope must be a non-empty array.");
    }
  }

  const summary = data?.summary;
  if (!summary || typeof summary !== "object") {
    errors.push("summary is required and must be an object.");
  } else {
    if (!isNonEmptyString(summary.release_recommendation)) {
      errors.push("summary.release_recommendation must be a non-empty string.");
    }
    if (!isNonEmptyString(summary.narrative)) {
      errors.push("summary.narrative must be a non-empty string.");
    }
    for (const key of ["title", "subtitle", "bottom_line"]) {
      if (summary[key] != null && !isNonEmptyString(summary[key])) {
        errors.push(`summary.${key} must be a non-empty string.`);
      }
    }
    if (!Array.isArray(summary.top_actions) || summary.top_actions.length === 0) {
      errors.push("summary.top_actions must be a non-empty array.");
    }
  }

  for (const key of ["strengths", "residual_risks", "checks"]) {
    if (!Array.isArray(data?.[key])) errors.push(`${key} must be an array.`);
  }

  const findings = Array.isArray(data?.findings) ? data.findings : [];
  if (!Array.isArray(data?.findings)) errors.push("findings must be an array.");

  const ids = new Set();
  const required = [
    "id", "severity", "category", "title", "impact", "recommendation",
    "effort", "owner", "verification", "confidence", "status",
  ];

  findings.forEach((finding, index) => {
    const prefix = `findings[${index}]`;
    if (!finding || typeof finding !== "object") {
      errors.push(`${prefix} must be an object.`);
      return;
    }
    for (const key of required) {
      if (!isNonEmptyString(finding[key])) {
        errors.push(`${prefix}.${key} must be a non-empty string.`);
      }
    }
    if (!/^[A-Z]{2}-[0-9]{2}$/.test(String(finding.id || ""))) {
      errors.push(`${prefix}.id must match XX-00.`);
    } else if (ids.has(finding.id)) {
      errors.push(`${prefix}.id duplicates ${finding.id}.`);
    } else {
      ids.add(finding.id);
    }
    if (!SEVERITIES.has(finding.severity)) errors.push(`${prefix}.severity is invalid.`);
    if (!CATEGORIES.has(finding.category)) errors.push(`${prefix}.category is invalid.`);
    if (!EFFORTS.has(finding.effort)) errors.push(`${prefix}.effort must be S, M, or L.`);
    if (!CONFIDENCES.has(finding.confidence)) errors.push(`${prefix}.confidence is invalid.`);
    if (!STATUSES.has(finding.status)) errors.push(`${prefix}.status is invalid.`);
    // false_positive is a boolean flag (not a status). Rejected findings stay
    // listable with needs_validation/accepted while false_positive is true.
    if (finding.false_positive != null && typeof finding.false_positive !== "boolean") {
      errors.push(`${prefix}.false_positive must be a boolean when present.`);
    }
    if (finding.false_positive === true && finding.status === "confirmed") {
      errors.push(`${prefix}.status cannot be confirmed while false_positive is true.`);
    }
    if (finding.claims != null) {
      if (!Array.isArray(finding.claims)) {
        errors.push(`${prefix}.claims must be an array.`);
      } else {
        finding.claims.forEach((claim, claimIndex) => {
          const claimPrefix = `${prefix}.claims[${claimIndex}]`;
          if (!claim || typeof claim !== "object") {
            errors.push(`${claimPrefix} must be an object.`);
            return;
          }
          if (!["artifact", "reachable_path", "capability", "cooccurrence", "config_effect"].includes(claim.kind)) {
            errors.push(`${claimPrefix}.kind is invalid.`);
          }
          if (!["supported", "unsupported", "unverified"].includes(claim.verdict)) {
            errors.push(`${claimPrefix}.verdict is invalid.`);
          }
          if (!isNonEmptyString(claim.statement)) errors.push(`${claimPrefix}.statement must be a non-empty string.`);
        });
      }
    }
    if (finding.status === "confirmed" && Array.isArray(finding.unsupported_claims) && finding.unsupported_claims.length) {
      errors.push(`${prefix}.status cannot be confirmed while unsupported_claims is non-empty.`);
    }
    if (finding.status === "partially_confirmed" && (!Array.isArray(finding.claims) || !finding.claims.some((claim) => claim?.verdict !== "supported"))) {
      errors.push(`${prefix}.status is partially_confirmed but no unsupported or unverified claim is recorded.`);
    }

    if (finding.remediation != null) {
      const remediation = finding.remediation;
      if (!remediation || typeof remediation !== "object" || Array.isArray(remediation)) {
        errors.push(`${prefix}.remediation must be an object.`);
      } else {
        if (!REMEDIATION_KINDS.has(remediation.kind)) errors.push(`${prefix}.remediation.kind is invalid.`);
        if (!isNonEmptyString(remediation.summary)) errors.push(`${prefix}.remediation.summary must be a non-empty string.`);
        if (!REMEDIATION_STATUSES.has(remediation.status)) errors.push(`${prefix}.remediation.status is invalid.`);
        if (remediation.edits != null && !Array.isArray(remediation.edits)) {
          errors.push(`${prefix}.remediation.edits must be an array.`);
        } else {
          (remediation.edits || []).forEach((edit, editIndex) => {
            const editPrefix = `${prefix}.remediation.edits[${editIndex}]`;
            if (!edit || typeof edit !== "object") {
              errors.push(`${editPrefix} must be an object.`);
              return;
            }
            if (!isNonEmptyString(edit.path)) errors.push(`${editPrefix}.path must be a non-empty string.`);
            if (!Number.isInteger(edit.line_start) || edit.line_start < 1) errors.push(`${editPrefix}.line_start must be a positive integer.`);
            if (!Number.isInteger(edit.line_end) || edit.line_end < (edit.line_start || 1)) errors.push(`${editPrefix}.line_end must be >= line_start.`);
            if (typeof edit.original !== "string") errors.push(`${editPrefix}.original must be a string.`);
            if (typeof edit.replacement !== "string") errors.push(`${editPrefix}.replacement must be a string.`);
            if (!isNonEmptyString(edit.rationale)) errors.push(`${editPrefix}.rationale must be a non-empty string.`);
          });
        }
        if (remediation.tests != null && !Array.isArray(remediation.tests)) errors.push(`${prefix}.remediation.tests must be an array.`);
        if (remediation.commands != null && !Array.isArray(remediation.commands)) errors.push(`${prefix}.remediation.commands must be an array.`);
      }
    }

    if (finding.proof_of_concept != null) {
      const poc = finding.proof_of_concept;
      if (!poc || typeof poc !== "object" || Array.isArray(poc)) {
        errors.push(`${prefix}.proof_of_concept must be an object.`);
      } else {
        if (!POC_TYPES.has(poc.type)) errors.push(`${prefix}.proof_of_concept.type is invalid.`);
        if (!isNonEmptyString(poc.title)) errors.push(`${prefix}.proof_of_concept.title must be a non-empty string.`);
        if (!POC_SAFETY.has(poc.safety)) errors.push(`${prefix}.proof_of_concept.safety is invalid.`);
        if (!POC_STATUSES.has(poc.status)) errors.push(`${prefix}.proof_of_concept.status is invalid.`);
        if (!CONFIDENCES.has(poc.confidence)) errors.push(`${prefix}.proof_of_concept.confidence is invalid.`);
        for (const key of ["preconditions", "steps", "notes", "evidence_refs", "cleanup"]) {
          if (poc[key] != null && !Array.isArray(poc[key])) errors.push(`${prefix}.proof_of_concept.${key} must be an array.`);
        }
        for (const key of ["code", "language", "expected_vulnerable", "expected_fixed", "impact"]) {
          if (poc[key] != null && typeof poc[key] !== "string") errors.push(`${prefix}.proof_of_concept.${key} must be a string.`);
        }
        for (const key of ["expected_status_vulnerable", "expected_status_fixed"]) {
          if (poc[key] != null && (!Array.isArray(poc[key]) || poc[key].some((value) => !Number.isInteger(value)))) {
            errors.push(`${prefix}.proof_of_concept.${key} must be an array of integers.`);
          }
        }
        if (poc.request != null) {
          if (!poc.request || typeof poc.request !== "object" || Array.isArray(poc.request)) {
            errors.push(`${prefix}.proof_of_concept.request must be an object.`);
          } else {
            if (poc.request.method != null && !isNonEmptyString(poc.request.method)) errors.push(`${prefix}.proof_of_concept.request.method must be a non-empty string.`);
            if (poc.request.path != null && !isNonEmptyString(poc.request.path)) errors.push(`${prefix}.proof_of_concept.request.path must be a non-empty string.`);
            if (poc.request.headers != null && (typeof poc.request.headers !== "object" || Array.isArray(poc.request.headers))) errors.push(`${prefix}.proof_of_concept.request.headers must be an object.`);
            if (poc.request.steps != null && (!Array.isArray(poc.request.steps) || poc.request.steps.length > 25)) {
              errors.push(`${prefix}.proof_of_concept.request.steps must be an array of at most 25 items.`);
            }
            if (poc.request.commands != null && (!Array.isArray(poc.request.commands) || poc.request.commands.length > 20)) {
              errors.push(`${prefix}.proof_of_concept.request.commands must be an array of at most 20 items.`);
            }
            for (const key of ["expected_status_vulnerable", "expected_status_fixed"]) {
              if (poc.request[key] != null && (!Array.isArray(poc.request[key]) || poc.request[key].some((value) => !Number.isInteger(value)))) {
                errors.push(`${prefix}.proof_of_concept.request.${key} must be an array of integers.`);
              }
            }
          }
        }
      }
    }

    if (finding.dynamic_validation != null && (typeof finding.dynamic_validation !== "object" || Array.isArray(finding.dynamic_validation))) {
      errors.push(`${prefix}.dynamic_validation must be an object.`);
    }

    if (!Array.isArray(finding.evidence) || finding.evidence.length === 0) {
      errors.push(`${prefix}.evidence must contain at least one item.`);
      return;
    }

    finding.evidence.forEach((item, evidenceIndex) => {
      const evidencePrefix = `${prefix}.evidence[${evidenceIndex}]`;
      if (!item || typeof item !== "object") {
        errors.push(`${evidencePrefix} must be an object.`);
        return;
      }
      for (const key of ["path", "excerpt", "claim"]) {
        if (!isNonEmptyString(item[key])) errors.push(`${evidencePrefix}.${key} must be a non-empty string.`);
      }
      if (!Number.isInteger(item.line_start) || item.line_start < 1) {
        errors.push(`${evidencePrefix}.line_start must be a positive integer.`);
        return;
      }
      if (!Number.isInteger(item.line_end) || item.line_end < item.line_start) {
        errors.push(`${evidencePrefix}.line_end must be >= line_start.`);
        return;
      }
      if (!isNonEmptyString(item.path)) return;
      // APK and upload artifacts are cited by their real location (DEX file,
      // AndroidManifest.xml, uploaded path) but are not extracted as text, so
      // there is no workspace file to read back.
      if (item.artifact === true) return;

      const evidencePath = path.resolve(repo, item.path);
      if (!isInside(repo, evidencePath)) {
        errors.push(`${evidencePrefix}.path escapes the repository.`);
        return;
      }
      let text;
      try {
        text = fs.readFileSync(evidencePath, "utf8");
      } catch {
        // `.review-evidence/` and `apk-facts/` files are generated during the
        // review and copied into the validation/AI workspace, not retained
        // with the source. A post-review validation against a fresh extraction
        // cannot read them; treat them like runtime artifacts instead of
        // failing the review.
        if (/^(?:\.review-evidence|apk-facts|_decompiled)\//.test(String(item.path || ""))) return;
        errors.push(`${evidencePrefix}.path does not exist: ${item.path}`);
        return;
      }
      const lines = text.split(/\r\n|\r|\n/);
      if (item.line_end > lines.length) {
        errors.push(`${evidencePrefix}.line_end ${item.line_end} exceeds ${lines.length} lines in ${item.path}.`);
        return;
      }
      if (args.excerptCheck && item.redacted !== true) {
        const window = lines.slice(item.line_start - 1, item.line_end).join("\n");
        if (!excerptIsPresent(window, item.excerpt)) {
          errors.push(`${evidencePrefix}.excerpt is not present at ${item.path}:${item.line_start}-${item.line_end}.`);
        }
      }
    });
  });

  const counts = countFindings(findings);
  const result = {
    ok: errors.length === 0,
    findings: findings.length,
    counts,
    errors,
  };
  console.log(JSON.stringify(result, null, 2));

  if (errors.length > 0) process.exit(1);
}

main();
