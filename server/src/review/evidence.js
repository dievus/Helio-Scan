import { isGeneratedArtifactPath } from "./generated-artifacts.js";

// An AI action sentence (title repeated as impact and recommendation) is a
// summary recommendation, not an evidence-backed finding.
const ACTION_TITLE = /^(?:fix|implement|update|enable|disable|add|remove|use|replace|prevent|ensure|harden|secure|validate|avoid|configure|restrict|migrate|upgrade)\b/i;

function hasSupportedClaim(finding) {
  return (Array.isArray(finding?.claims) ? finding.claims : [])
    .some((claim) => claim && claim.verdict === "supported");
}

function hasConcreteFileEvidence(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  return evidence.some((item) => {
    if (!item || item.runtime) return false;
    if (item.artifact === true) return false;
    const pathValue = String(item.path || "").trim();
    const excerpt = String(item.excerpt || "").trim();
    if (!pathValue || !excerpt) return false;
    if (/^(?:https?:|android-scan\/|runtime:|web:\/\/)/i.test(pathValue)) return false;
    if (isGeneratedArtifactPath(pathValue)) return false;
    return true;
  });
}

function hasDirectDynamicProof(finding) {
  const android = finding?.android_scan_validation;
  if (android?.status === "confirmed" && android.scope === "direct") return true;
  const dynamic = finding?.dynamic_validation;
  if (!dynamic || dynamic.status !== "confirmed") return false;
  if (dynamic.scope === "direct") return true;
  // PoC runners that confirmed a finding are treated as direct proof.
  if (finding?.proof_of_concept && ["http", "browser", "android", "adb"].includes(String(dynamic.runner || dynamic.kind || ""))) {
    return true;
  }
  return false;
}

// Confirmed findings must carry concrete proof. Inventory-only or title-only
// rows stay listable as needs_validation / candidates instead of confirmed.
export function hasConfirmedProof(finding) {
  if (!finding || finding.false_positive || finding.baseline) return false;
  if (hasSupportedClaim(finding)) return true;
  if (hasConcreteFileEvidence(finding)) return true;
  if (hasDirectDynamicProof(finding)) return true;
  return false;
}

// A finding is listed only when it has a concrete artifact/source location and
// a validation outcome that supports it. Unvalidated candidates stay in the
// candidate set; generic baseline checks are excluded separately.
export function isEvidenceBasedFinding(finding) {
  // Report every finding that was actually produced. Validation state is a
  // label on the finding, not a reason to hide it. Internal baseline checks,
  // false positives, and decoder metadata artifacts remain separate.
  if (!finding || finding.false_positive || finding.baseline || finding.artifact_noise) return false;
  const title = String(finding.title || "").trim();
  if (!title) return false;
  const impact = String(finding.impact || "").trim();
  const recommendation = String(finding.recommendation || "").trim();
  if (ACTION_TITLE.test(title) && impact === title && recommendation === title) return false;
  return true;
}

// False positives are not "findings" for the active list, but they must remain
// listable so the False positives filter can show what was rejected.
export function isListableFinding(finding) {
  if (!finding) return false;
  if (finding.false_positive) return true;
  return isEvidenceBasedFinding(finding);
}

// Downgrade confirmed findings that lack proof so they do not inflate the
// confirmed count. Returns the number of findings adjusted.
export function enforceConfirmedProof(findings = []) {
  let adjusted = 0;
  for (const finding of findings) {
    if (!finding || finding.false_positive) continue;
    if (finding.status !== "confirmed") continue;
    if (hasConfirmedProof(finding)) continue;
    finding.status = "needs_validation";
    finding.requires_validation = true;
    finding.confirmed_proof_missing = true;
    adjusted += 1;
  }
  return adjusted;
}
