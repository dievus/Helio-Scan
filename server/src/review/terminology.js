// A model can still echo legacy security-testing jargon even when the prompt
// asks for scan vocabulary. Rewrite it before it reaches a report or export.
// This scrubber is the only place the retired word is retained, on purpose:
// it is what keeps the word out of user-facing output.
const RULES = [
  [/\bweb\s+pentest(?:ing)?\b/gi, "web scan"],
  [/\bandroid\s+pentest(?:ing)?\b/gi, "Android scan"],
  [/\bpentest(?:ing)?\b/gi, "security scan"],
];
export function sanitizeUserFacingText(value) {
  if (typeof value !== "string") return value;
  let text = value;
  for (const [pattern, replacement] of RULES) text = text.replace(pattern, replacement);
  return text;
}

function sanitizeArray(values) {
  if (!Array.isArray(values)) return values;
  return values.map((value) => sanitizeUserFacingText(value));
}

export function sanitizeFinding(finding) {
  if (!finding || typeof finding !== "object") return finding;
  for (const key of ["title", "impact", "recommendation", "verification", "background", "description"]) {
    if (typeof finding[key] === "string") finding[key] = sanitizeUserFacingText(finding[key]);
  }
  if (Array.isArray(finding.manual_evidence)) finding.manual_evidence = sanitizeArray(finding.manual_evidence);
  if (Array.isArray(finding.screenshots)) {
    for (const shot of finding.screenshots) {
      if (shot && typeof shot.caption === "string") shot.caption = sanitizeUserFacingText(shot.caption);
    }
  }
  if (Array.isArray(finding.evidence)) {
    for (const item of finding.evidence) {
      if (item && typeof item.claim === "string") item.claim = sanitizeUserFacingText(item.claim);
    }
  }
  if (finding.remediation && typeof finding.remediation.summary === "string") {
    finding.remediation.summary = sanitizeUserFacingText(finding.remediation.summary);
  }
  const poc = finding.proof_of_concept;
  if (poc && typeof poc === "object") {
    for (const key of ["title", "expected_vulnerable", "expected_fixed"]) {
      if (typeof poc[key] === "string") poc[key] = sanitizeUserFacingText(poc[key]);
    }
    for (const key of ["preconditions", "steps", "notes", "cleanup"]) {
      if (Array.isArray(poc[key])) poc[key] = sanitizeArray(poc[key]);
    }
  }
  return finding;
}

export function sanitizeDocument(document) {
  if (!document || typeof document !== "object") return document;
  if (Array.isArray(document.findings)) {
    for (const finding of document.findings) sanitizeFinding(finding);
  }
  const summary = document.summary;
  if (summary && typeof summary === "object") {
    for (const key of ["title", "subtitle", "bottom_line", "narrative"]) {
      if (typeof summary[key] === "string") summary[key] = sanitizeUserFacingText(summary[key]);
    }
    if (Array.isArray(summary.top_actions)) summary.top_actions = sanitizeArray(summary.top_actions);
  }
  if (Array.isArray(document.strengths)) document.strengths = sanitizeArray(document.strengths);
  if (document.metadata && Array.isArray(document.metadata.scope)) {
    document.metadata.scope = sanitizeArray(document.metadata.scope);
  }
  return document;
}
