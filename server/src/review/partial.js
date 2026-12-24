// Recover complete finding objects from an AI response that was cut off by a
// timeout. The model usually writes the findings array one object at a time, so
// complete objects are still salvageable even when the overall JSON is not.
function stripFences(text) {
  return String(text || "")
    .replace(/^\s*```(?:json)?\s*/i, "")
    .replace(/\s*```\s*$/i, "")
    .trim();
}

function looksLikeFinding(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || typeof value.title !== "string") return false;
  // A nested proof_of_concept object also has a title and impact. It is not a
  // finding and must not be streamed as one (which produced "[?] ... no
  // location" live rows while the parent finding was still streaming).
  const pocType = ["http", "adb", "browser", "manual"].includes(String(value.type || "").toLowerCase());
  const pocShape = pocType && (value.request || value.safety || value.code || Array.isArray(value.steps));
  if (pocShape && !Array.isArray(value.evidence) && !value.severity) return false;
  return typeof value.severity === "string"
    || Array.isArray(value.evidence)
    || typeof value.recommendation === "string";
}

export function extractCompleteFindings(text) {
  const source = stripFences(text);
  const findings = [];
  const stack = [];
  let inString = false;
  let escape = false;
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index];
    if (inString) {
      if (escape) escape = false;
      else if (char === "\\") escape = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      continue;
    }
    if (char === "{") {
      stack.push(index);
      continue;
    }
    if (char === "}" && stack.length) {
      const start = stack.pop();
      const chunk = source.slice(start, index + 1);
      try {
        const value = JSON.parse(chunk);
        if (looksLikeFinding(value)) findings.push(value);
      } catch {
        // Incomplete nested object; skip it.
      }
    }
  }
  return findings;
}

const TAGGED_FINDING_SOURCE = "<helioscan-finding>\\s*([\\s\\S]*?)\\s*</helioscan-finding>";

export function extractTaggedFindings(text) {
  const findings = [];
  const pattern = new RegExp(TAGGED_FINDING_SOURCE, "gi");
  for (const match of String(text || "").matchAll(pattern)) {
    let parsed;
    try {
      parsed = JSON.parse(stripFences(match[1]));
    } catch {
      continue;
    }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (const value of items) {
      if (looksLikeFinding(value)) findings.push(value);
    }
  }
  return findings;
}

export function stripTaggedFindings(text) {
  return String(text || "").replace(new RegExp(TAGGED_FINDING_SOURCE, "gi"), "").trim();
}

export function salvagePartialDocument(text, context = {}) {
  const source = stripFences(text);
  if (!source) return null;
  try {
    const parsed = JSON.parse(source);
    if (parsed && Array.isArray(parsed.findings) && parsed.findings.length) return parsed;
  } catch {
    // Fall through to object extraction.
  }
  const findings = extractCompleteFindings(source);
  if (!findings.length) return null;
  const name = context.project || context.app_name || "Uploaded repository";
  return {
    findings,
    summary: {
      release_recommendation: "conditional",
      title: `${name} Static Security Review`,
      subtitle: "Partial AI review (request timed out)",
      bottom_line: `${findings.length} AI finding${findings.length === 1 ? "" : "s"} were recovered from the partial response before the model request timed out. Review them before relying on the report.`,
      narrative: "The AI request did not finish. Findings that were complete in the partial response were kept and must be validated.",
      top_actions: findings.map((finding) => finding.title).filter(Boolean).slice(0, 6),
    },
  };
}
