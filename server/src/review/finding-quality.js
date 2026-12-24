/**
 * Post-processing quality gates for evidence that is easy to misclassify.
 *
 * These gates are intentionally project-agnostic. They apply to every uploaded
 * repository, not just to HelioScan reviewing itself:
 *
 * - YARA hits are always informational. A string/rule match is not proof of
 *   malicious behavior, and a repository can contain the scanner's own rules.
 * - Pattern-only static matches cannot stay "confirmed" without a verified
 *   claim or runtime result.
 * - Test, demo, fixture, and security-payload paths are informational.
 * - A few high-noise Semgrep rules get evidence-level checks (WebSocket string
 *   literals, PGP marker regexes, Playwright $$eval).
 */

const NON_PRODUCTION_PATH = /(^|\/)(demo|demos|examples?|fixtures?|tests?|__tests__)(\/|$)/i;
const TEST_PAYLOAD_PATH = /(^|\/)(payloads?|wordlists?)(\/|\.|$)/i;

function evidenceItems(finding) {
  return Array.isArray(finding?.evidence) ? finding.evidence : [];
}

function evidenceText(finding) {
  return evidenceItems(finding)
    .map((item) => `${item?.path || ""}\n${item?.excerpt || ""}\n${item?.claim || ""}`)
    .join("\n");
}

function evidencePaths(finding) {
  return evidenceItems(finding)
    .map((item) => String(item?.path || ""))
    .filter(Boolean);
}

function isYara(finding) {
  const value = `${finding?.title || ""} ${finding?.rule || ""} ${finding?.rule_id || ""} ${finding?.source_engine || ""}`;
  return finding?.source === "malware" && /yara/i.test(value);
}

function markNeedsValidation(finding, reason) {
  if (finding.status === "confirmed") finding.status = "needs_validation";
  finding.requires_validation = finding.status !== "confirmed" && !finding.false_positive;
  finding.validation_reason = reason;
  finding.ai_validation = {
    verdict: "needs_validation",
    confidence: "low",
    basis: "quality_gate",
    reason,
    supporting_evidence: (finding.claims || [])
      .filter((claim) => claim.verdict === "supported")
      .map((claim) => `${claim.statement} ${claim.reason}`),
    counterevidence: (finding.claims || [])
      .filter((claim) => claim.verdict !== "supported")
      .map((claim) => `${claim.statement} ${claim.reason}`),
    checked_at: new Date().toISOString(),
  };
}

function markInformational(finding, reason) {
  finding.severity = "low";
  finding.status = "needs_validation";
  finding.informational = true;
  finding.confidence = "low";
  finding.requires_validation = true;
  finding.validation_reason = reason;
  if (finding.impact && !/informational/i.test(String(finding.impact))) {
    finding.impact = `${finding.impact} ${reason}`;
  }
  finding.ai_validation = {
    verdict: "needs_validation",
    confidence: "low",
    basis: "quality_gate",
    reason,
    supporting_evidence: [],
    counterevidence: [],
    checked_at: new Date().toISOString(),
  };
}

function markFalsePositive(finding, reason) {
  finding.false_positive = true;
  finding.false_positive_reason = reason;
  finding.false_positive_at = new Date().toISOString();
  finding.false_positive_by = "quality gate";
  finding.status = "needs_validation";
  delete finding.remediation;
  delete finding.proof_of_concept;
}

export function applyFindingQuality(findings, options = {}) {
  const summary = { yara: 0, falsePositive: 0, downgraded: 0, nonProduction: 0 };
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || typeof finding !== "object" || finding.false_positive) continue;
    const title = `${finding.title || ""} ${finding.rule_id || finding.rule || ""} ${finding.recommendation || ""} ${finding.impact || ""}`;
    const text = evidenceText(finding);

    // YARA is an indicator, not a verdict. This also neutralizes the common
    // self-match where a repository contains its own YARA rules or the strings
    // used by a detector.
    if (isYara(finding)) {
      markInformational(finding, "YARA match is informational only: a string or rule match is not proof of malicious behavior. Corroborate it with code review, ClamAV, or runtime evidence before acting.");
      summary.yara += 1;
      continue;
    }

    // A string literal containing "ws://" is not a WebSocket connection.
    if (/detect-insecure-websocket/i.test(title)) {
      const hasClient = /\bnew\s+WebSocket\s*\(/i.test(text)
        || /\bWebSocket\s*\(\s*["'`]wss?:/i.test(text);
      if (!hasClient) {
        markFalsePositive(finding, "The matched text is a string literal or error message; no WebSocket client is constructed.");
        summary.falsePositive += 1;
        continue;
      }
    }

    // A regex or classifier that mentions the PGP marker is not key material.
    if (/detected-pgp-private-key-block|pgp private key/i.test(title)) {
      const hasKeyBlock = /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]{20,}-----END PGP PRIVATE KEY BLOCK-----/.test(text);
      if (!hasKeyBlock) {
        markFalsePositive(finding, "The match is a marker, regex, or classifier string, not a complete private-key block.");
        summary.falsePositive += 1;
        continue;
      }
    }

    // Playwright's $$eval/page.evaluate is not JavaScript eval on user input.
    if (/detect-eval|dynamic code evaluation/i.test(title)) {
      const evalText = text.replace(/\$\$eval|page\.evaluate|page\.\$eval/gi, "");
      const hasEval = /\beval\s*\(|new\s+Function\s*\(/i.test(evalText);
      const playwright = /\$\$eval|page\.evaluate|page\.\$eval/i.test(text);
      if (!hasEval && playwright) {
        markFalsePositive(finding, "The match is Playwright's $$eval/page.evaluate, not JavaScript eval on user input.");
        summary.falsePositive += 1;
        continue;
      }
    }

    // Pattern-only static findings need a claim or runtime result to stay
    // confirmed. The claim checker already supplies that evidence when it can.
    const source = `${finding.source || ""} ${(finding.sources || []).join(" ")}`;
    if (/opengrep|sast|semgrep/i.test(source) && finding.status === "confirmed") {
      const supported = finding.claim_verdict === "supported"
        || (finding.claims || []).some((claim) => claim.verdict === "supported");
      const dynamic = finding.dynamic_validation?.status === "confirmed"
        || finding.android_scan_validation?.status === "confirmed";
      if (!supported && !dynamic) {
        markNeedsValidation(finding, "Pattern match without a verified data flow or runtime result.");
        summary.downgraded += 1;
      }
    }

    // Test, demo, fixture, and security-payload paths are informational. They
    // can still be useful evidence but should not drive release decisions.
    const paths = evidencePaths(finding);
    if (paths.length && paths.every((item) => NON_PRODUCTION_PATH.test(item) || TEST_PAYLOAD_PATH.test(item))) {
      markInformational(finding, "The evidence is in a test, demo, fixture, or security-payload path; it is not production code.");
      summary.nonProduction += 1;
    }
  }
  return summary;
}
