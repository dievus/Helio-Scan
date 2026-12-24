// Finding merge helpers extracted from android-suite.js

export const ANDROID_FINDING_CLASSES = [
  [/sql injection/i, "injection-sqli"],
  [/path traversal/i, "injection-traversal"],
  [/shell-capable component|command injection/i, "injection-command"],
  [/server-side request forgery/i, "injection-ssrf"],
  [/javascript injection/i, "injection-xss"],
  [/exported activit(?:y|ies) can be launched/i, "exported-activities"],
  [/^Exported activity .* accepts external intents/i, "exported-activities"],
  [/first-party cleaner activities are exported/i, "exported-activities"],
  [/exported service .* is bindable by other apps/i, "exported-services-receivers"],
  [/exported receiver .* accepts external broadcasts/i, "exported-services-receivers"],
  [/exported receiver .*network.?change/i, "exported-services-receivers"],
  [/mintegral network-change receiver/i, "exported-services-receivers"],
  [/pairip\/fcm-style services and a receiver/i, "exported-services-receivers"],
  [/sensitive data written to local storage/i, "sensitive-local-storage"],
  [/application crashes|anr/i, "runtime-crash"],
  [/exported android components/i, "exported-components"],
  [/exported content provider/i, "exported-provider"],
  [/deep.?link/i, "deep-link"],
  [/application backup/i, "backup"],
  [/webview/i, "webview"],
  [/weak crypt|sha-?1|md5|ecb|\bdes\b/i, "weak-crypto"],
  [/root|emulator|debugger.*bypass/i, "root-bypass"],
  [/pairip|licen[cs]e (?:check|verification).*bypass/i, "license-bypass"],
  [/captured session credential replays outside the app/i, "credential-replay"],
  [/^IDOR confirmed in API requests$|^Potential IDOR in API requests$/i, "idor"],
  [/cleartext/i, "cleartext"],
  [/ssl pinning|certificate pinning/i, "pinning-bypass"],
  [/java method hooking confirmed/i, "java-hooks"],
  [/client-side authentication bypass/i, "client-auth-bypass"],
  [/sensitive data written to logs|written to logcat|sensitive values appear near android logging|logging apis and pii strings are present together/i, "sensitive-logs"],
  [/shared preferences|plaintext sharedpreferences/i, "shared-preferences"],
  [/mutable pendingintent/i, "pending-intent-mutable"],
  [/authentication token exposed at runtime/i, "auth-token"],
  [/security-sensitive java methods are hookable/i, "java-hooks"],
  [/ssl\/tls pinning bypass hooks installed/i, "pinning-hooks"],
  [/google play requirements/i, "play-requirements"],
  [/insecure dynamic library loading/i, "insecure-library-loading"],
  [/telephony and device identifiers/i, "telephony-identifiers"],
];

export const ANDROID_SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

function androidFindingClass(finding) {
  const title = String(finding?.title || "");
  return ANDROID_FINDING_CLASSES.find(([pattern]) => pattern.test(title))?.[1] || null;
}

function sameValidationRoot(left = {}, right = {}) {
  const leftModules = new Set([left.module, ...(left.modules || [])].filter(Boolean));
  const rightModules = new Set([right.module, ...(right.modules || [])].filter(Boolean));
  if (leftModules.size && rightModules.size) {
    for (const module of leftModules) {
      if (rightModules.has(module)) return true;
    }
    return false;
  }
  // When neither side has a module, allow merge only if both share a status
  // family already — callers still gate by finding class in consolidate.
  return !left.module && !right.module;
}

function mergeValidation(primary, duplicate, { sameClass = false } = {}) {
  const left = primary.dynamic_validation || {};
  const right = duplicate.dynamic_validation || {};
  const commands = [...(left.commands || []), ...(right.commands || [])];
  const observations = [...(left.observations || []), ...(right.observations || [])];
  const modules = [...new Set([left.module, right.module, ...(left.modules || []), ...(right.modules || [])].filter(Boolean))];
  const dumps = [...(left.data_dumps || []), ...(right.data_dumps || [])];
  const canPromoteConfirmed = sameClass || sameValidationRoot(left, right);
  const status = (left.status === "confirmed" || right.status === "confirmed") && canPromoteConfirmed
    ? "confirmed"
    : (left.status === "confirmed" && right.status === "confirmed" && !canPromoteConfirmed
      ? "needs_validation"
      : (left.status || right.status));
  primary.dynamic_validation = {
    ...left,
    ...right,
    status,
    reason: left.reason || right.reason,
    module: left.module || right.module,
    modules,
    commands: commands.filter((item, index) => commands.findIndex((other) => JSON.stringify(other?.argv) === JSON.stringify(item?.argv)) === index),
    observations: observations.filter((item, index) => observations.findIndex((other) => JSON.stringify(other) === JSON.stringify(item)) === index),
    data_dumps: dumps.filter((dump, index) => dumps.findIndex((other) => (
      `${other?.database || ""}|${other?.table || ""}|${JSON.stringify(other?.rows || [])}`
      === `${dump?.database || ""}|${dump?.table || ""}|${JSON.stringify(dump?.rows || [])}`
    )) === index),
  };
}

function mergeProofOfConcept(primary, duplicate) {
  if (!duplicate?.proof_of_concept) return;
  if (!primary.proof_of_concept) {
    primary.proof_of_concept = duplicate.proof_of_concept;
    return;
  }
  const left = primary.proof_of_concept;
  const right = duplicate.proof_of_concept;
  if (typeof left.code === "string" && typeof right.code === "string") {
    const lines = [...new Set([...left.code.split(/\r?\n/), ...right.code.split(/\r?\n/)].filter(Boolean))];
    left.code = lines.slice(0, 30).join("\n");
  }
  if (Array.isArray(right.steps)) {
    left.steps = [...new Set([...(left.steps || []), ...right.steps])];
  }
}

// applyAndroidScanResults is called after every module with the accumulated
// module list. Several modules intentionally produce the same root-cause
// finding, so consolidate those before the report is written.
export function consolidateAndroidFindings(findings) {
  if (!Array.isArray(findings)) return 0;
  const groups = new Map();
  for (const finding of findings) {
    const key = androidFindingClass(finding);
    if (!key) continue;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(finding);
  }
  let removed = 0;
  for (const [key, group] of groups.entries()) {
    if (group.length < 2) continue;
    const summaryScore = (finding) => (
      /first-party cleaner activities are exported|pairip\/fcm-style services|exported components rely/i.test(String(finding?.title || "")) ? 0 : 1
    );
    const runtimeFirst = ["sensitive-logs", "shared-preferences"].includes(key)
      ? (finding) => (Array.isArray(finding?.evidence) && finding.evidence.some((item) => item?.runtime) ? 0 : 1)
      : () => 0;
    const logcatFirst = key === "sensitive-logs"
      ? (finding) => (/written to logcat/i.test(String(finding?.title || "")) ? 0 : 1)
      : () => 0;
    group.sort((a, b) => (
      logcatFirst(a) - logcatFirst(b)
      || runtimeFirst(a) - runtimeFirst(b)
      || (ANDROID_SEVERITY_RANK[a.severity] ?? 9) - (ANDROID_SEVERITY_RANK[b.severity] ?? 9)
      || summaryScore(a) - summaryScore(b)
      || (/security-sensitive java methods are hookable/i.test(String(a.title || "")) ? 0 : 1)
        - (/security-sensitive java methods are hookable/i.test(String(b.title || "")) ? 0 : 1)
    ));
    const primary = group[0];
    for (const duplicate of group.slice(1)) {
      const evidence = Array.isArray(primary.evidence) ? primary.evidence : [];
      for (const item of Array.isArray(duplicate.evidence) ? duplicate.evidence : []) {
        if (!evidence.some((existing) => existing.path === item.path && existing.line_start === item.line_start && existing.excerpt === item.excerpt)) {
          evidence.push(item);
        }
      }
      primary.evidence = evidence;
      const impacts = [...(Array.isArray(primary.impact_evidence) ? primary.impact_evidence : []), ...(Array.isArray(duplicate.impact_evidence) ? duplicate.impact_evidence : [])];
      primary.impact_evidence = impacts.filter((impact, index) => impacts.findIndex((other) => (
        `${other?.method || ""}|${other?.url || ""}|${other?.authenticated_status || ""}` === `${impact?.method || ""}|${impact?.url || ""}|${impact?.authenticated_status || ""}`
      )) === index);
      mergeValidation(primary, duplicate, { sameClass: true });
      mergeProofOfConcept(primary, duplicate);
      const dumps = [...(primary.data_dumps || []), ...(duplicate.data_dumps || [])];
      primary.data_dumps = dumps.filter((dump, index) => dumps.findIndex((other) => (
        `${other?.database || ""}|${other?.table || ""}|${JSON.stringify(other?.rows || [])}`
        === `${dump?.database || ""}|${dump?.table || ""}|${JSON.stringify(dump?.rows || [])}`
      )) === index);
      if ((ANDROID_SEVERITY_RANK[duplicate.severity] ?? 9) < (ANDROID_SEVERITY_RANK[primary.severity] ?? 9)) {
        primary.severity = duplicate.severity;
      }
      primary.sources = [...new Set([...(primary.sources || []), ...(duplicate.sources || []), "android_scan"])];
      const index = findings.indexOf(duplicate);
      if (index >= 0) {
        findings.splice(index, 1);
        removed += 1;
      }
    }
    if (key === "exported-services-receivers") {
      // Keep one semantic summary row instead of whichever component happened
      // to sort first. The merged evidence still lists every component.
      primary.title = "Exported services and receivers are accessible without permission";
      primary.impact = "Other apps can invoke exported services or send broadcasts to exported receivers. Each handler still needs review; exported capability alone is not proof of a sensitive effect.";
      primary.recommendation = primary.recommendation
        || "Require a signature-level permission on sensitive services and receivers, and validate every caller-controlled input.";
    }
  }
  return removed;
}
