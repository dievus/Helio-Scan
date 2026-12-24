// Severity is a claim about impact, not about the presence of a risky API.
// A finding may keep high/critical only when the review can point at a
// demonstrated consequence. Everything else is capped and labelled so the
// report never presents a theoretical co-occurrence as an exploitable issue.

import { ruleSeverity } from "./scan-rules.js";
import { binderProbeReturnedData } from "../dynamic/binder-reply.js";

const ORDER = ["informational", "low", "medium", "high", "critical"];

const RANK = {
  informational: 0,
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const CAP_RANK = {
  // Severity is inherent. It is only lowered when the finding is an inference
  // (string/pattern co-occurrence) or proves reachability without a harmful
  // consequence. A failed runtime probe does not lower a code-proven finding.
  demonstrated: 4,
  access: 2,
  potential: 2,
  theoretical: 1,
  manual: 4,
};

const VERDICT_RANK = { theoretical: 0, potential: 1, access: 2, demonstrated: 3, manual: 3 };

// A consequence named in the finding's own code evidence. Used to separate a
// proven sink ("installs the downloaded APK") from a bare mention of an API.
const CONSEQUENCE = /(install|execut|read|write|delete|export|leak|exfiltrat|bypass|authenticat|token|credential|password|arbitrary|inject|overwrit|reveal|dump|access|disclos)/i;

// Structural exposures: the dangerous primitive is the impact, independent of
// whether a runtime exploit was captured.
const STRUCTURAL_RULES = [
  /trust[- ]?all|accept(s|ed)? (all|any) (certificate|trust)|insecure trust ?manager|hostname ?verifier (always )?(returns?|accepts?)/i,
  // Exported components are structural exposures when the finding ties them to
  // a privileged or billable sink. Match plural forms and either word order
  // ("exported cloud-game activities", "activities are exported") so a
  // consequence the review actually describes is not downgraded to access-only.
  /\bexport(?:ed|s)?\b[\s\S]{0,80}?\b(?:activity|activities|service|services|receiver|receivers|provider|providers|component|components)\b[\s\S]{0,400}?\b(?:admin|privileg|install|backup|delete|write|execut|token|credential|sms|call|location|overlay|deeplink|webview|intent|billable|allocat|purchase|payment|charge|subscri|session)\b/i,
  /\b(?:activity|activities|service|services|receiver|receivers|provider|providers|component|components)\b[\s\S]{0,80}?\b(?:is|are|remain|stay)\s+exported\b[\s\S]{0,400}?\b(?:admin|privileg|install|backup|delete|write|execut|token|credential|sms|call|location|overlay|deeplink|webview|intent|billable|allocat|purchase|payment|charge|subscri|session)\b/i,
  /(allow ?backup|backup).{0,200}(enabled|true|sensitive|credential|token|database|prefs|expos)/i,
  /cleartext|usesCleartextTraffic/i,
  /MODE_WORLD_(READABLE|WRITABLE)|world-(readable|writable)/i,
  /android:debuggable="?true|debuggable build|debug build/i,
  /sql injection|content provider.{0,120}(inject|query)|arbitrary file (read|write)|path traversal|deserializ|command injection/i,
  /dynamic code (loading|execution)|DexClassLoader|PathClassLoader|InMemoryDexClassLoader/i,
  /addJavascriptInterface|javascript ?bridge.{0,200}(exported|webview)/i,
  /webview.{0,200}(?:loadurl|loaddata|unsanitized|user-controlled url|file:\/\/|content:\/\/)/i,
  /(PackageInstaller|REQUEST_INSTALL_PACKAGES|install).{0,200}(ota|update|checksum|download)|(ota|update|checksum|download).{0,200}(PackageInstaller|REQUEST_INSTALL_PACKAGES|install)/i,
  /hardcoded (?:api ?)?(?:secret|key|credential|password|token)|(?:secret|key|credential|password|token).{0,80}hardcoded/i,
  /exported (content )?provider.{0,200}(without|no) (permission|protection)/i,
  /(?:idor|object-level authorization|missing authorization|authorization bypass|unauthenticated (?:access|destructive))[\s\S]{0,400}(?:read|write|delete|admin|user|object|data|route)/i,
  /unsalted md5|aes.?ecb|ciphermode\.ecb|tls certificate validation is disabled/i,
  /weak jwt|jwt signing secret|signing secret/i,
  /default (?:admin|credential)|default credentials|admin\/admin/i,
  /(?:log|logs).{0,200}(?:exposed|publicly readable|credentials|plaintext)/i,
  /(?:open redirect|arbitrary (?:url|destination))/i,
  /container (?:image )?runs as root|runs as root/i,
];

function findingText(finding) {
  return [
    finding?.title,
    finding?.impact,
    finding?.description,
    finding?.verification,
    ...(Array.isArray(finding?.notes) ? finding.notes : []),
    ...evidenceItems(finding).map((item) => `${item?.claim || ""} ${item?.excerpt || ""}`),
  ].filter(Boolean).join("\n").slice(0, 12000);
}

function structuralEvidence(finding) {
  const text = findingText(finding);
  return STRUCTURAL_RULES.some((rule) => rule.test(text));
}

function hasSourceEvidence(finding) {
  return evidenceItems(finding).some((item) => SOURCE_FILE.test(String(item?.path || "")));
}

const GENERIC_SUCCESS = /matched the expected behavior|command (succeeded|completed)|exit (code )?0|broadcast completed|activity (started|launched)|no output/i;

const IMPACT_EVIDENCE = /(returned|read (the )?(file|database|record|message|token|credential)|leak(ed)?|exfiltrat|extract(ed)?|executed|installed|wrote|deleted|modified|bypass(ed)?|authenticated|logged in|session|token|credential|password|\bpii\b|personal data|location|contact|message contents|database contents|arbitrary code|command injection|took over|disabled (the )?(protection|lock|verification)|accepted (the )?(command|payload)|processed (the )?(command|payload))/i;

const SOURCE_FILE = /\.(java|kt|kts|dart|swift|m|mm|cs|cpp|cc|cxx|c|h|py|js|jsx|ts|tsx|rb|go|rs|php)$/i;

const IMPACT_REASONS = {
  demonstrated: "Impact is demonstrated by runtime evidence, a source-backed code path to the harmful sink, or a structural exposure (for example trust-all TLS, an exported privileged component, or OTA install after a failed checksum).",
  access: "Runtime verification proved the component or endpoint is reachable, but did not record a harmful effect.",
  potential: "A code path or capability exists, but the impact was not demonstrated.",
  theoretical: "Only a pattern or string co-occurrence was observed; no impact was demonstrated.",
  manual: "Impact assessment is overridden by a manual severity edit.",
};

function severityOf(finding) {
  return String(finding?.severity || "medium").toLowerCase();
}

function evidenceItems(finding) {
  return Array.isArray(finding?.evidence) ? finding.evidence : [];
}

function hasUnverifiedCooccurrence(finding) {
  return (Array.isArray(finding?.claims) ? finding.claims : [])
    .some((claim) => claim?.kind === "cooccurrence" && claim?.verdict !== "supported");
}

const CONFIG_EVIDENCE = /(?:^|\/)(?:AndroidManifest\.xml|Info\.plist|[^/]+\.plist|[^/]+\.xml|[^/]+\.json|[^/]+\.ya?ml)$/i;

function isStringOnly(finding) {
  const evidence = evidenceItems(finding);
  if (!evidence.length) return false;
  return evidence.every((item) => {
    const path = String(item?.path || "");
    if (SOURCE_FILE.test(path)) return false;
    if (CONFIG_EVIDENCE.test(path)) return false;
    const claim = `${item?.claim || ""} ${item?.location || ""} ${item?.excerpt || ""}`;
    return item?.artifact === true || /(?:strings\.xml|dex strings?|string table|dex header|manifest attribute)/i.test(claim);
  });
}

function binderServiceReachabilityOnly(validation) {
  if (!validation || typeof validation !== "object") return false;
  const operations = [];
  const probes = [];
  const addProbe = (value, operation = "") => {
    if (!value || typeof value !== "object") return;
    if (Array.isArray(value.steps)) {
      for (const step of value.steps) addProbe(step?.result, step?.operation);
      return;
    }
    if (value.probe && typeof value.probe === "object") addProbe(value.probe, operation || value.operation);
    const op = String(operation || value.operation || "").toLowerCase();
    if (!["probe_service", "bind_service"].includes(op)) return;
    if (Array.isArray(value.transactions) || value.bound === true || value.requested === true) probes.push(value);
  };
  addProbe(validation);
  addProbe(validation.probe, validation.operation);
  for (const observation of Array.isArray(validation.observations) ? validation.observations : []) {
    addProbe(observation, observation?.operation || validation.operation);
  }
  for (const source of [validation.exfil, validation.helper_exfil]) {
    const body = source?.body && typeof source.body === "object" ? source.body : source;
    if (body) addProbe(body.probe || body, body.operation || validation.operation);
  }
  if (Array.isArray(validation.steps)) addProbe(validation.steps);
  if (!probes.length) return false;
  if (!probes.some((probe) => Array.isArray(probe.transactions) && probe.transactions.some((tx) => tx?.exception || tx?.security_exception || tx?.error))) return false;
  return !probes.some((probe) => binderProbeReturnedData(probe));
}

function dynamicImpact(result) {
  if (!result) return null;
  const status = String(result?.status || "").toLowerCase();
  if (status !== "confirmed") {
    // An inconclusive/failed/not-reproduced probe says something about the
    // harness, not the app's impact. It must not lower a static finding.
    return null;
  }
  if (binderServiceReachabilityOnly(result)) return "access";
  const reason = String(result?.reason || "");
  if (/with the captured credential/i.test(reason) && /without it/i.test(reason)) return "demonstrated";
  if (IMPACT_EVIDENCE.test(reason) && !GENERIC_SUCCESS.test(reason)) return "demonstrated";
  const text = [
    reason,
    result?.stdout,
    result?.stderr,
    result?.output,
    result?.proof_command,
    result?.effect ? JSON.stringify(result.effect) : "",
    JSON.stringify(result?.exfil || ""),
    JSON.stringify(result?.helper_exfil || ""),
    JSON.stringify(result?.attacker_page || ""),
    JSON.stringify(result?.evidence || ""),
    JSON.stringify(result?.observations || ""),
  ].filter(Boolean).join(" ").slice(0, 20000);
  // A generic "the command worked" only proves reachability. Impact needs a
  // recorded consequence in the result text. Command noise must not hide a
  // consequence already stated in the module reason.
  if (IMPACT_EVIDENCE.test(text) && !GENERIC_SUCCESS.test(text)) return "demonstrated";
  return "access";
}

function staticImpact(finding) {
  const text = findingText(finding);
  const runtimeEvidence = evidenceItems(finding).some((item) => item?.runtime === true || /^android-scan\//.test(String(item?.path || "")));
  if (runtimeEvidence) {
    const validation = finding?.dynamic_validation || finding?.android_scan_validation || null;
    const reason = String(validation?.reason || "");
    const dynamicStatus = String(validation?.status || "").toLowerCase();
    if (dynamicStatus && dynamicStatus !== "confirmed") return "potential";
    if (binderServiceReachabilityOnly(validation)) return "access";
    if (/with the captured credential/i.test(reason) && /without it/i.test(reason)) return "demonstrated";
    if (IMPACT_EVIDENCE.test(text) && !GENERIC_SUCCESS.test(reason)) return "demonstrated";
    return "potential";
  }
  // String/pattern-only evidence is an inference regardless of wording.
  // Manifest/config evidence is handled as configuration, not as a string.
  if (isStringOnly(finding)) return "theoretical";
  // The dangerous primitive itself is the impact (trust-all TLS, exported
  // component with a privileged sink, cleartext, backup exposure, ...).
  if (structuralEvidence(finding)) return "demonstrated";
  const validation = finding?.ai_validation || {};
  const source = hasSourceEvidence(finding);
  if (validation.basis === "direct_code_path" && source && CONSEQUENCE.test(text)) {
    // A source-backed code path that names a harmful consequence is proof of
    // impact, even when the harness could not drive it at runtime.
    return "demonstrated";
  }
  if (validation.basis === "direct_code_path") return "potential";
  if (finding?.proof_of_concept?.code) return "access";
  if (evidenceItems(finding).length) return "potential";
  return "theoretical";
}

function evidenceClass(finding, dynamicResult) {
  if (finding?.severity_manual) return "manual";
  if (dynamicResult && String(dynamicResult.status || "").toLowerCase() === "confirmed") {
    return "runtime";
  }
  // String/pattern-only evidence is an inference even if the wording mentions
  // a dangerous primitive. Keep the evidence class aligned with the verdict.
  if (isStringOnly(finding)) return "inferred";
  if (structuralEvidence(finding)) return "structural";
  if ((finding?.ai_validation?.basis === "direct_code_path") && hasSourceEvidence(finding) && CONSEQUENCE.test(findingText(finding))) {
    return "code_path";
  }
  if (finding?.proof_of_concept?.code) return "access";
  if (isStringOnly(finding)) return "inferred";
  return "inferred";
}

function webRuntimeConfirmed(finding) {
  const validation = finding?.dynamic_validation;
  if (!validation || String(validation.kind || "").toLowerCase() !== "web_scan") return false;
  if (String(validation.status || "").toLowerCase() !== "confirmed") return false;
  const evidence = evidencesFor(finding);
  return evidence.some((item) => item && item.runtime === true);
}

function evidencesFor(finding) {
  return Array.isArray(finding?.evidence) ? finding.evidence : [];
}

export function assessImpact(finding, { dynamicResult = null } = {}) {
  if (!finding || typeof finding !== "object") return { impact: "theoretical", reason: IMPACT_REASONS.theoretical, evidence: "inferred" };
  if (finding.severity_manual) return { impact: "manual", reason: IMPACT_REASONS.manual, evidence: "manual" };
  // The class-based severity model already established the demonstrated
  // consequence for this issue class. Do not cap it back to an inference.
  // A class label is not evidence when claim validation explicitly rejected
  // the claim (for example a raw-SQL API reference whose only stated impact
  // is a conditional "if untrusted input..." SQL-injection possibility).
  if (finding.severity_class && !["unsupported", "unverified"].includes(String(finding.claim_verdict || ""))) {
    const dynamicStatus = String(finding.dynamic_validation?.status || "").toLowerCase();
    // A class label is not a demonstration when runtime testing already
    // recorded that the effect was not confirmed.
    if (!dynamicStatus || dynamicStatus === "confirmed") {
      return { impact: "demonstrated", reason: IMPACT_REASONS.demonstrated, evidence: "structural" };
    }
  }
  // A confirmed web-scan finding is backed by a live request/response. The
  // severity assigned by the module is inherent; it must not be capped as if
  // it were a static inference.
  if (webRuntimeConfirmed(finding)) return { impact: "demonstrated", reason: IMPACT_REASONS.demonstrated, evidence: "runtime" };
  // A class label backed only by an unverified co-occurrence claim is a lead,
  // not a demonstrated vulnerability. Keep it at Medium while it is validated.
  const unverifiedClassCooccurrence = Boolean(
    finding.severity_class
    && finding.claim_verdict === "unverified"
    && hasUnverifiedCooccurrence(finding),
  );
  const verdicts = [staticImpact(finding), dynamicImpact(dynamicResult), unverifiedClassCooccurrence ? "potential" : null].filter(Boolean);
  verdicts.sort((a, b) => (VERDICT_RANK[b] ?? 0) - (VERDICT_RANK[a] ?? 0));
  const impact = verdicts[0] || "theoretical";
  return { impact, reason: IMPACT_REASONS[impact] || IMPACT_REASONS.theoretical, evidence: evidenceClass(finding, dynamicResult) };
}

export function applyImpactGate(findings = [], { dynamicResults = [] } = {}) {
  const byId = new Map();
  for (const result of Array.isArray(dynamicResults) ? dynamicResults : []) {
    if (result?.id) byId.set(String(result.id), result);
  }
  let changed = 0;
  const counts = { demonstrated: 0, access: 0, potential: 0, theoretical: 0, manual: 0, reduced: 0 };
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || typeof finding !== "object") continue;
    if (finding.severity_downgraded || finding.ai_validation?.verdict === "downgraded") {
      // The finding's code fact is real, but validation established that the
      // claimed impact does not apply. Preserve the reduced severity; the
      // normal impact gate would restore the rule's original severity.
      finding.impact_status = "reduced";
      finding.impact_reason = finding.downgrade_reason || "Validation reduced this finding to a real code fact without the claimed security impact.";
      finding.impact_evidence = "validated_reduction";
      finding.severity_capped = true;
      counts.reduced += 1;
      continue;
    }
    // Findings persisted by dynamic verification/Android scans carry their
    // confirmed runtime validation directly. Use it when the caller did not
    // pass a separate dynamicResults list so a runtime proof can restore or
    // preserve the demonstrated impact instead of being capped as static-only.
    const ownValidation = [finding.dynamic_validation, finding.android_scan_validation]
      .find((validation) => validation && String(validation.status || "").toLowerCase() === "confirmed") || null;
    const { impact, reason, evidence } = assessImpact(finding, {
      dynamicResult: byId.get(String(finding.id)) || ownValidation || null,
    });
    counts[impact] = (counts[impact] || 0) + 1;
    if (impact === "manual") {
      finding.impact_status = "manual";
      finding.impact_reason = reason;
      finding.impact_evidence = evidence;
      finding.severity_capped = false;
      continue;
    }
    const classContradicted = Boolean(finding.severity_class && ["unsupported", "unverified"].includes(String(finding.claim_verdict || "")));
    const original = finding.severity_original
      || (classContradicted ? (finding.severity_rule || ruleSeverity(finding.rule_id) || null) : null)
      || severityOf(finding);
    const currentRank = RANK[severityOf(finding)] ?? 2;
    const originalRank = RANK[String(original).toLowerCase()] ?? 2;
    const capRank = CAP_RANK[impact] ?? 2;
    // When the class label was contradicted, the current severity may be the
    // inflated class value. Cap from the lower of the current and trusted base
    // severities. Otherwise keep the existing restore-on-runtime behavior.
    const cappedRank = classContradicted
      ? Math.min(currentRank, originalRank, capRank)
      : Math.min(originalRank, capRank);
    const wasCapped = classContradicted ? cappedRank < currentRank : cappedRank < originalRank;
    if (wasCapped) {
      finding.severity_original = ORDER[originalRank];
      finding.severity = ORDER[cappedRank];
    } else if (finding.severity_original && !classContradicted) {
      // A later runtime result can restore the rule's original severity.
      finding.severity = ORDER[originalRank];
    }
    const nextStatus = impact;
    const nextReason = reason;
    const nextCapped = wasCapped;
    if (finding.impact_status !== nextStatus || finding.impact_reason !== nextReason || Boolean(finding.severity_capped) !== nextCapped) {
      changed += 1;
    }
    finding.impact_status = nextStatus;
    finding.impact_reason = nextReason;
    finding.impact_evidence = evidence;
    finding.severity_capped = nextCapped;
  }
  return { changed, counts };
}
