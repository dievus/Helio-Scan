/**
 * Deterministic final QA gate.
 *
 * The claim checker validates named claims, but a finding can still be marked
 * confirmed when its evidence is only an inventory hit, an API co-occurrence,
 * a negative observation, or a contradictory claim pair. This gate runs after
 * validation and enrichment and applies project-agnostic rules to those
 * classes before the report is written:
 *
 * - Inventory, co-occurrence, and reference-only findings are not confirmed
 *   vulnerabilities. They become informational/low with a needs-validation
 *   status.
 * - Negative claims ("no pinning", "no visible signature check") need coverage
 *   or runtime proof; absence in a partial source tree is not confirmation.
 * - Data-collection/effect claims need a source-to-sink or runtime result, not
 *   just a permission or API reference.
 * - Contradictory claim/evidence pairs, unresolved resource IDs, empty PoCs,
 *   and permission-gated exports are surfaced instead of hidden.
 * - A runtime confirmation always wins over these static heuristics.
 *
 * The gate never turns a finding into a false positive. It downgrades the
 * status/severity and records a machine-readable qa_flags list so the report
 * and the project agent can see why.
 */

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };

const NEGATIVE_TITLE = /\b(?:not implemented|not established|not present|not found|not visible|no visible|without|absent|missing|never|not include|do not include|does not include|not covered|not enforced|no\s+(?:integrity|auth|signature|pinning|check|validation|protection)|lacks?)\b/i;
const INVENTORY_TITLE = /\b(?:inventory|co-?occur(?:s|rence)?|signals?|references?|labels?|present|detected|uses?\s+.*(?:functions?|apis?)|configured|declared|observed)\b/i;
const ARTIFACT_NOISE_TITLE = /(?:generic object representation in metadata|stringified object in permissions array|potential unparsed permission data|empty split types attribute|ambiguous split type definition|truncated permission flag in manifest|ambiguous permission scope|hardcoded version code in manifest|battery state listener receiver|pseudo[- ]?mapp(?:ed|ing)|unmangled[- ]?(?:report|class)|large (?:static analysis|apk) (?:artifact|manifest file|resources file|binary file|assets file|pseudo-mapping file)|static analysis artifact|scanner[- ](?:generated|artifact))/i;
const EFFECT_TITLE = /\b(?:expos|collect|transmit|exfiltrat|execut|bypass|read|write|install|load|return|grant|allow|enable|reach|access|disclos|upload|send|share|sync)\w*/i;
const DATA_EFFECT = /\b(?:collect|transmit|exfiltrat|leaves? the device|upload|send|share|sync)\w*/i;
const RESOURCE_PLACEHOLDER = /(?:@7F[0-9A-F]{4,}|resource[s]?\s+(?:was|were)\s+not\s+(?:extracted|decoded|readable)|not extracted from the manifest)/i;
const INVENTORY_EVIDENCE = /^(?:apk-facts\/(?:apk-facts\.json|classes\.dex|certificates\.txt)|classes\.dex|upload\.zip)$/i;
// A direct manifest fact is already proven by the artifact. It can still carry
// a QA note (for example, an unresolved backup-rules resource) without being
// downgraded to needs-validation.
const ARTIFACT_FACT_TITLE = /(?:android application backup is enabled|backup is enabled|is exported|exported (?:entry points|components?|activities|services|receivers|providers)|declares? .*permission|debuggable|cleartext|signing|version|sdk)/i;

function text(finding) {
  return `${finding?.title || ""}\n${finding?.impact || ""}`;
}

function evidenceText(finding) {
  return (Array.isArray(finding?.evidence) ? finding.evidence : [])
    .map((item) => `${item?.path || ""}\n${item?.excerpt || ""}\n${item?.claim || ""}`)
    .join("\n");
}

function evidencePaths(finding) {
  return (Array.isArray(finding?.evidence) ? finding.evidence : [])
    .map((item) => String(item?.path || "").replace(/\\/g, "/"))
    .filter(Boolean);
}

function claims(finding) {
  return Array.isArray(finding?.claims) ? finding.claims.filter((item) => item && typeof item === "object") : [];
}

function dynamicConfirmed(finding) {
  const android = finding?.android_scan_validation;
  if (android?.status === "confirmed" && android.scope === "direct") return true;
  const dynamic = finding?.dynamic_validation;
  if (!dynamic || dynamic.status !== "confirmed") return false;
  // Bare web_scan defaults must not bypass static QA. Require direct PoC scope
  // or an explicit non-web runner confirmation.
  if (dynamic.kind === "web_scan" && dynamic.scope !== "direct") return false;
  if (dynamic.scope === "direct") return true;
  if (["http", "browser", "android", "adb"].includes(String(dynamic.runner || ""))) return true;
  if (dynamic.kind === "poc") return true;
  return false;
}

const NON_REACHABLE_CAPABILITY = new Set([
  "data_collection", "keystore_material", "hardcoded_secret", "weak_crypto",
  "predictable_key", "external_storage_api", "shared_storage",
  "permission_declaration", "exported_component", "mixed_content_scope",
  "remote_debugging", "javascript_bridge", "tls_pinning",
]);

function reachableProof(finding) {
  return claims(finding).some((item) => (
    item.verdict === "supported"
    && (
      item.kind === "reachable_path"
      || (item.kind === "capability" && !NON_REACHABLE_CAPABILITY.has(String(item.id || "")))
    )
  ));
}

function inventoryOnly(finding) {
  const paths = evidencePaths(finding);
  if (!paths.length) return true;
  return paths.every((item) => INVENTORY_EVIDENCE.test(item));
}

function lowerSeverity(finding, cap) {
  const current = String(finding?.severity || "").toLowerCase();
  if (!(cap in SEVERITY_RANK)) return;
  if (!(current in SEVERITY_RANK) || SEVERITY_RANK[current] < SEVERITY_RANK[cap]) {
    finding.severity = cap;
    finding.severity_capped = true;
    finding.severity_capped_reason = finding.severity_capped_reason || "Final QA limited the severity to the evidence actually demonstrated.";
  }
}

function addFlag(finding, flag, reason) {
  finding.qa_flags = [...new Set([...(Array.isArray(finding.qa_flags) ? finding.qa_flags : []), flag])];
  finding.qa_reason = finding.qa_reason || reason;
}

function downgrade(finding, {
  flag,
  reason,
  status = "needs_validation",
  severity = null,
  informational = false,
} = {}) {
  if (!finding || finding.false_positive || finding.status === "accepted") return false;
  if (finding.qa_override === true) return false;
  // A real runtime result is stronger than any static heuristic here.
  if (dynamicConfirmed(finding)) return false;
  if (finding.status === "needs_validation" && finding.qa_flags?.includes(flag)) return false;

  if (severity) lowerSeverity(finding, severity);
  if (informational) {
    finding.informational = true;
    finding.confidence = "low";
  }
  if (finding.status === "confirmed" || finding.status === "partially_confirmed") {
    finding.status = status;
    finding.requires_validation = status !== "confirmed";
    finding.validation_reason = reason;
    finding.ai_validation = {
      ...(finding.ai_validation && typeof finding.ai_validation === "object" ? finding.ai_validation : {}),
      verdict: status,
      confidence: "low",
      basis: "final_qa",
      reason,
      checked_at: new Date().toISOString(),
    };
    addFlag(finding, flag, reason);
    return true;
  }
  addFlag(finding, flag, reason);
  return false;
}

function permissionProtection(apk, name) {
  const list = Array.isArray(apk?.permissions) ? apk.permissions : [];
  const entry = list.find((item) => (typeof item === "string" ? item : item?.name) === name);
  if (!entry || typeof entry === "string") return null;
  return String(entry.protection_level || entry.protectionLevel || entry.protection || "").toLowerCase() || null;
}

function exportedComponentFor(finding, apk) {
  const hook = `${text(finding)}\n${evidenceText(finding)}`;
  const components = [
    ...(apk?.components?.activities || []),
    ...(apk?.components?.services || []),
    ...(apk?.components?.receivers || []),
    ...(apk?.components?.providers || []),
  ];
  return components.find((item) => {
    const name = String(item?.name || "");
    if (!name) return false;
    const simple = name.includes(".") ? name.slice(name.lastIndexOf(".") + 1) : name;
    return hook.includes(name) || hook.includes(simple);
  }) || null;
}

export function applyFinalQa(findings, { apk = null } = {}) {
  const summary = {
    checked: 0,
    downgraded: 0,
    informational: 0,
    flagged: 0,
    by_flag: {},
    findings: [],
  };
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || typeof finding !== "object" || finding.false_positive || finding.status === "accepted") continue;
    if (finding.qa_override === true) continue;
    summary.checked += 1;
    if (ARTIFACT_NOISE_TITLE.test(String(finding.title || ""))) {
      finding.artifact_noise = true;
      addFlag(finding, "artifact-metadata-noise", "The finding describes a decoding/metadata artifact rather than an actionable security weakness.");
      if (finding.status === "confirmed" || finding.status === "partially_confirmed") finding.status = "needs_validation";
      if (SEVERITY_RANK[finding.severity] != null && SEVERITY_RANK[finding.severity] < SEVERITY_RANK.low) finding.severity = "low";
      finding.informational = true;
      finding.confidence = "low";
      summary.informational += 1;
      summary.flagged += 1;
      summary.by_flag["artifact-metadata-noise"] = (summary.by_flag["artifact-metadata-noise"] || 0) + 1;
      summary.findings.push({
        id: finding.id || null,
        title: finding.title || "untitled",
        status: finding.status,
        severity: finding.severity,
        flags: ["artifact-metadata-noise"],
        reason: finding.qa_reason || "Decoding/metadata artifact.",
      });
      continue;
    }
    const value = text(finding);
    const title = String(finding.title || "");
    const proofText = evidenceText(finding);
    const dynamic = dynamicConfirmed(finding);
    const reachable = reachableProof(finding);
    const inventory = inventoryOnly(finding);
    const negative = NEGATIVE_TITLE.test(title);
    const inventoryClaim = INVENTORY_TITLE.test(title) && !EFFECT_TITLE.test(title);
    // "Shared preferences" is a storage API name, not a claim that data is
    // shared with another party. Keep the effect check focused on real verbs.
    const dataEffect = DATA_EFFECT.test(value.replace(/\bshared preferences?\b/gi, "preferences"));
    const sourceCodeEvidence = evidencePaths(finding)
      .some((item) => /\.(?:java|kt|kts|js|jsx|ts|tsx|py|rb|go|php|cs|c|cc|cpp|h|swift|m|mm)$/i.test(item));
    // A rule match in application source is stronger than an artifact
    // inventory row. Do not cap hardcoded-secret or weak-crypto findings just
    // because the finding is a capability rather than a traced data flow.
    const sourceBacked = sourceCodeEvidence
      && (
        finding.source_validated === true
        || finding.source === "opengrep"
        || /^det\.source\./.test(String(finding.rule_id || ""))
        || /secret|credential|aws|api.?key|private key|weak crypt|md5|sha-?1|ecb|\bdes\b/i.test(title)
      );
    const initialFlags = new Set(Array.isArray(finding.qa_flags) ? finding.qa_flags : []);
    const artifactFact = ARTIFACT_FACT_TITLE.test(title)
      && evidencePaths(finding).some((item) => /AndroidManifest\.xml$/i.test(item));

    // 1. Inventory / co-occurrence / reference-only findings. The title itself
    // usually says "inventory", "co-occur", "signal", "reference", or "present".
    if (inventoryClaim && !dynamic && !reachable && !sourceBacked) {
      if (artifactFact) addFlag(finding, "inventory-only", "The finding is an artifact inventory; it is not a demonstrated vulnerability.");
      else downgrade(finding, {
        flag: "inventory-only",
        reason: "The finding reports an inventory, reference, or co-occurrence rather than a demonstrated effect. Keep it as a lead, not a confirmed vulnerability.",
        severity: "low",
        informational: true,
      });
    }

    // 2. Negative claims ("no pinning", "no visible integrity check"). Absence
    // is only proven with complete source coverage or a runtime result.
    if (negative && !dynamic) {
      downgrade(finding, {
        flag: "negative-claim",
        reason: "The finding asserts that a control or check is missing. Negative claims need complete coverage or a runtime test before they can be confirmed.",
        severity: "low",
      });
    }

    // 3. Collection/transmission claims need a path or runtime evidence, not a
    // permission declaration or an API reference.
    const supportedData = claims(finding).some((item) => (
      item.verdict === "supported" && /data_collection|exfiltrat|transmit|collect/i.test(`${item.id} ${item.statement}`)
    ));
    if (dataEffect && !dynamic && !reachable && !sourceBacked) {
      if (artifactFact) addFlag(finding, "effect-unproven", "The effect statement is not traced; keep the artifact fact and validate the effect.");
      else downgrade(finding, {
        flag: "effect-unproven",
        reason: "The finding claims collection, transmission, or another effect that is not shown by a source-to-sink path or runtime evidence.",
        status: "needs_validation",
        severity: "medium",
      });
    } else if (dataEffect && supportedData && inventory && !reachable && !dynamic) {
      downgrade(finding, {
        flag: "permission-or-api-only",
        reason: "The evidence shows a permission or API reference, not that the data leaves the app.",
        severity: "medium",
      });
    }

    // 4. Claim/evidence contradictions. The common case is a supported
    // capability claim paired with an unsupported evidence:Symbol claim.
    const supportedClaims = claims(finding).filter((item) => item.verdict === "supported");
    const rejectedEvidence = claims(finding).filter((item) => /^evidence:/.test(String(item.id || "")) && item.verdict !== "supported");
    if (supportedClaims.length && rejectedEvidence.length) {
      downgrade(finding, {
        flag: "claim-evidence-contradiction",
        reason: "The finding contains a supported claim and an unsupported evidence claim for the same artifact. Treat the supported statement as narrow and re-check the contradiction.",
        severity: "medium",
      });
    }
    // Polarity mismatch: a title saying pinning is absent while the claim says
    // pinning is configured. The claim checker matched the noun, not the sign.
    if (/pinning/i.test(title) && /(?:not|no|absent|missing|without|not implemented|not established)/i.test(title)
      && supportedClaims.some((item) => item.id === "tls_pinning")) {
      downgrade(finding, {
        flag: "pinning-polarity-mismatch",
        reason: "The title says pinning is absent while the validated claim says pinning is configured. The claim polarity contradicts the finding.",
        severity: "low",
      });
    }

    // 5. Unresolved resources. A path rule or resource ID that was not decoded
    // cannot support a claim about the full surface.
    if (RESOURCE_PLACEHOLDER.test(`${title}\n${proofText}`) && !dynamic && finding.resolved_resources !== true) {
      if (artifactFact) addFlag(finding, "resource-unresolved", "A supporting resource was not decoded; the direct manifest fact still stands, but its breadth is unverified.");
      else downgrade(finding, {
        flag: "resource-unresolved",
        reason: "The finding relies on a resource or manifest entry that was not decoded. The cited breadth is unverified.",
        severity: "low",
      });
    }

    // 6. An empty proof object is not evidence. A manual PoC with real steps is
    // fine; an empty shell is not.
    const poc = finding.proof_of_concept;
    if (poc && typeof poc === "object") {
      const hasCode = String(poc.code || "").trim().length > 0;
      const steps = Array.isArray(poc.steps) ? poc.steps.map((item) => String(item || "").trim()).filter(Boolean) : [];
      const placeholder = steps.length === 0 || steps.every((item) => /todo|more review|placeholder|n\/a|none/i.test(item));
      if (!hasCode && placeholder && !sourceBacked) {
        downgrade(finding, {
          flag: "proof-empty",
          reason: "The finding has a proof object but no executable command or concrete reproduction step.",
          status: "needs_validation",
          severity: finding.severity === "critical" || finding.severity === "high" ? "medium" : null,
        });
      }
    }

    // 7. Permission-gated exports. A signature permission is not reachable by
    // an ordinary third-party app; an unknown protection level is a data gap.
    if (/exported|reachable|accessible|bindable/i.test(title) && apk) {
      const component = exportedComponentFor(finding, apk);
      const permission = component?.permission;
      if (permission) {
        const protection = permissionProtection(apk, permission);
        if (!protection) {
          downgrade(finding, {
            flag: "permission-protection-unknown",
            reason: `The exported component is gated by ${permission}, but its protection level was not decoded. Reachability is unverified.`,
            severity: "medium",
          });
        } else if (/signature/.test(protection)) {
          downgrade(finding, {
            flag: "permission-signature",
            reason: `The exported component is gated by a signature permission (${permission}); an ordinary third-party app cannot obtain it.`,
            severity: "low",
          });
        }
      }
    }

    // 8. Confirmed findings whose only evidence is an inventory path and whose
    // title asserts an effect are not confirmed. Pure artifact facts
    // ("allowBackup is enabled", "component is exported") are left alone.
    if (finding.status === "confirmed" && !dynamic && !reachable && inventory && !artifactFact && !sourceBacked
      && EFFECT_TITLE.test(title) && !/^exported|exported component|declares|requests|is enabled|is present/i.test(title)) {
      downgrade(finding, {
        flag: "inventory-evidence-for-effect",
        reason: "The finding's effect is supported only by package inventory, not by a source-to-sink or runtime result.",
        severity: "medium",
      });
    }

    // Manifest-only export findings prove reachability, not that the
    // handler/Binder was exercised. Keep them as validation leads unless a
    // dynamic module actually bound, launched, or queried the component.
    if (/^(?:Exported|exported) .*(?:bindable|accepts external|accessible without permission|reachable|accepts external)/i.test(title)
      && !dynamic
      && evidencePaths(finding).every((item) => /AndroidManifest\.xml$/i.test(item))) {
      if (finding.status === "confirmed" || finding.status === "partially_confirmed") {
        finding.status = "needs_validation";
        finding.requires_validation = true;
        finding.validation_reason = "The decoded manifest proves the component is exported, but its handler, Binder, or intent path was not exercised.";
        addFlag(finding, "export-not-exercised", finding.validation_reason);
      }
    }

    const finalFlags = new Set(Array.isArray(finding.qa_flags) ? finding.qa_flags : []);
    if (finalFlags.size > initialFlags.size || finalFlags.size) {
      finding.qa = {
        status: finding.status,
        severity: finding.severity,
        flags: [...finalFlags],
        reason: finding.qa_reason || null,
        checked_at: new Date().toISOString(),
      };
      if (finalFlags.size) {
        summary.flagged += 1;
        for (const flag of finalFlags) summary.by_flag[flag] = (summary.by_flag[flag] || 0) + 1;
        summary.findings.push({
          id: finding.id || null,
          title: finding.title || "untitled",
          status: finding.status,
          severity: finding.severity,
          flags: [...finalFlags],
          reason: finding.qa_reason || null,
        });
        if (finding.informational) summary.informational += 1;
        if (finding.status !== "confirmed") summary.downgraded += 1;
      }
    }
  }
  return summary;
}
