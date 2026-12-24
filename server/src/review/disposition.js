/**
 * Apply AI validation dispositions to merged findings.
 *
 * AI may confirm a finding from static code evidence, reject it as a false
 * positive, or leave it in needs_validation. Confirmation requires concrete
 * supporting evidence and at least medium confidence; capability/co-occurrence
 * findings must stay unconfirmed without a reachable code path.
 */
export function applyDispositions(findings, dispositions, onEvent = () => {}, onFinding = () => {}) {
  const byId = new Map(
    (dispositions || [])
      .filter((item) => item && typeof item.id === "string")
      .map((item) => [item.id.toUpperCase(), item]),
  );
  const result = { confirmed: 0, falsePositive: 0, downgraded: 0, retained: 0 };
  const checkedAt = new Date().toISOString();
  const severityRank = { informational: 0, info: 0, low: 1, medium: 2, high: 3, critical: 4 };

  for (const finding of findings || []) {
    const disposition = byId.get(String(finding.id || "").toUpperCase());
    if (!disposition) continue;

    const verdict = disposition.verdict || (disposition.false_positive === true ? "false_positive" : "needs_validation");
    const confident = disposition.confidence === "high" || disposition.confidence === "medium";
    const basis = String(disposition.basis || "").toLowerCase();
    const supporting = Array.isArray(disposition.supporting_evidence) ? disposition.supporting_evidence : [];
    const counterevidence = Array.isArray(disposition.counterevidence) ? disposition.counterevidence : [];
    const unsupportedClaims = Array.isArray(finding.unsupported_claims) ? finding.unsupported_claims : [];
    const priorAttempts = Array.isArray(finding.ai_validation?.attempts) ? finding.ai_validation.attempts : [];
    const attempt = {
      pass: Number(disposition.pass) || priorAttempts.length + 1,
      verdict,
      confidence: disposition.confidence || null,
      basis: basis || null,
      reason: disposition.reason || null,
      missing_evidence: Array.isArray(disposition.missing_evidence) ? disposition.missing_evidence.slice(0, 12) : [],
      next_steps: Array.isArray(disposition.next_steps) ? disposition.next_steps.slice(0, 12) : [],
      runtime_probe: disposition.runtime_probe || null,
      at: checkedAt,
    };
    const validation = {
      verdict,
      confidence: disposition.confidence,
      reason: disposition.reason || null,
      basis: basis || null,
      supporting_evidence: supporting.slice(0, 12),
      counterevidence: counterevidence.slice(0, 12),
      source: disposition.source || null,
      missing_evidence: attempt.missing_evidence,
      next_steps: attempt.next_steps,
      runtime_probe: attempt.runtime_probe,
      attempts: [...priorAttempts, attempt].slice(-12),
      checked_at: checkedAt,
    };
    finding.ai_validation = validation;

    if (verdict === "false_positive" && confident) {
      finding.false_positive = true;
      finding.false_positive_reason = disposition.reason || "AI validation: a mitigating control fully addresses the claimed impact.";
      finding.false_positive_at = checkedAt;
      finding.false_positive_by = "AI validation";
      delete finding.remediation;
      delete finding.proof_of_concept;
      result.falsePositive += 1;
      onEvent({
        level: "success",
        message: `AI validation: ${finding.id} marked false positive — ${finding.false_positive_reason}`,
      });
      onFinding(finding);
      continue;
    }

    // A real code fact with an overstated or non-security impact is not a
    // false positive. Keep the finding visible and lower its severity instead
    // of deleting the artifact evidence. This is deliberately separate from
    // false_positive: impact and truth are different questions.
    if (verdict === "downgraded" && confident && (supporting.length > 0 || (Array.isArray(finding.evidence) && finding.evidence.length > 0))) {
      const requested = String(disposition.severity || "low").toLowerCase();
      const target = Object.prototype.hasOwnProperty.call(severityRank, requested) ? requested : "low";
      const current = String(finding.severity || "medium").toLowerCase();
      const currentRank = severityRank[current] ?? 2;
      const targetRank = severityRank[target];
      const nextSeverity = targetRank < currentRank ? target : current;
      if (!finding.severity_original) finding.severity_original = current;
      if (!finding.severity_rule) finding.severity_rule = current;
      delete finding.severity_class;
      delete finding.severity_capped;
      finding.severity = nextSeverity;
      finding.severity_downgraded = true;
      finding.downgrade_reason = disposition.reason || "AI validation: the code fact is real, but the claimed security impact is not supported.";
      finding.downgrade_at = checkedAt;
      finding.downgrade_by = "AI validation";
      finding.status = "confirmed";
      finding.requires_validation = false;
      finding.validation_reason = finding.downgrade_reason;
      if (finding.impact && !/downgraded|informational|reduced/i.test(String(finding.impact))) {
        finding.impact = `${finding.impact} Validation: ${finding.downgrade_reason}`;
      }
      result.downgraded += 1;
      onEvent({
        level: "warn",
        message: `AI validation: ${finding.id} downgraded to ${nextSeverity} — ${finding.downgrade_reason}`,
      });
      onFinding(finding);
      continue;
    }

    const typedBasis = [
      "static_artifact", "direct_code_path", "missing_control",
      "dynamic_evidence", "ai_static", "runtime",
    ].includes(basis);
    const counterOk = counterevidence.length > 0 || basis === "static_artifact";
    const canConfirm = verdict === "confirmed"
      && confident
      && typedBasis
      && supporting.length > 0
      && counterOk
      && !unsupportedClaims.length
      && !/insufficient|capability|co-occurrence/i.test(`${basis} ${disposition.reason || ""}`);
    if (canConfirm && !finding.false_positive && (!finding.status || finding.status === "needs_validation" || finding.status === "partially_confirmed")) {
      finding.status = "confirmed";
      delete finding.unsupported_claims;
      delete finding.unverified_claims;
      finding.claim_verdict = "supported";
      finding.confirmed_by = basis === "static_artifact" ? "static_artifact" : "ai_static";
      finding.confirmed_at = checkedAt;
      finding.requires_validation = false;
      if (disposition.source === "source_rules") finding.source_validated = true;
      finding.validation = {
        method: basis || "ai_static",
        reason: disposition.reason || null,
        evidence: supporting.slice(0, 12),
        counterevidence: counterevidence.slice(0, 12),
        confidence: disposition.confidence,
        source: disposition.source || null,
        at: checkedAt,
      };
      result.confirmed += 1;
      onEvent({
        level: "finding",
        message: `AI validation: ${finding.id} confirmed — ${disposition.reason || "concrete code evidence supports the finding."}`,
      });
      onFinding(finding);
      continue;
    }

    if (verdict === "confirmed" && (unsupportedClaims.length || !counterevidence.length)) {
      result.retained += 1;
      onEvent({
        level: "info",
        message: `AI validation: ${finding.id} retained as ${finding.status || "needs_validation"}${unsupportedClaims.length ? " — one or more claims are unsupported" : " — no counterevidence was recorded"}.`,
      });
      onFinding(finding);
      continue;
    }

    result.retained += 1;
    const suffix = disposition.reason ? ` — ${disposition.reason}` : "";
    onEvent({
      level: "info",
      message: `AI validation: ${finding.id} retained as ${finding.status || "needs_validation"}${suffix}`,
    });
    onFinding(finding);
  }

  return result;
}

/**
 * Deterministic artifact proof outranks an AI "insufficient evidence" verdict,
 * but never overrides a confident false positive or a stronger AI
 * confirmation that found a reachable path.
 */
export function mergeDeterministicDispositions(aiDispositions = [], deterministicDispositions = []) {
  const byId = new Map();
  for (const item of deterministicDispositions || []) {
    if (item && typeof item.id === "string") byId.set(item.id.toUpperCase(), item);
  }
  for (const item of aiDispositions || []) {
    if (!item || typeof item.id !== "string") continue;
    const id = item.id.toUpperCase();
    const deterministic = byId.get(id);
    if (!deterministic) {
      byId.set(id, item);
      continue;
    }
    const aiConfident = item.confidence === "high" || item.confidence === "medium";
    const aiFalsePositive = (item.verdict || (item.false_positive ? "false_positive" : "")) === "false_positive";
    const aiDowngraded = item.verdict === "downgraded";
    const aiSupporting = Array.isArray(item.supporting_evidence) ? item.supporting_evidence : [];
    const aiCounterevidence = Array.isArray(item.counterevidence) ? item.counterevidence : [];
    const aiConfirmed = item.verdict === "confirmed"
      && aiConfident
      && aiSupporting.length > 0
      && (aiCounterevidence.length > 0 || item.basis === "static_artifact")
      && !/insufficient|capability|co-occurrence/i.test(`${item.basis || ""} ${item.reason || ""}`);
    if (aiFalsePositive && aiConfident && Array.isArray(item.counterevidence) && item.counterevidence.length) {
      byId.set(id, item);
      continue;
    }
    // A confident impact downgrade outranks a deterministic artifact
    // confirmation: both agree the code fact exists, but only the AI looked at
    // how the value is used.
    if (aiDowngraded && aiConfident && aiSupporting.length) {
      byId.set(id, item);
      continue;
    }
    if (aiConfirmed) {
      byId.set(id, item);
      continue;
    }
    // Keep the deterministic disposition. It either confirms a direct artifact
    // fact or explains the remaining data-flow gap with real evidence.
    byId.set(id, deterministic);
  }
  return [...byId.values()];
}

export function countActiveBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings || []) {
    if (finding.false_positive) continue;
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
  }
  return counts;
}
