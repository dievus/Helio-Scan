/**
 * Finding-to-module validation planner.
 *
 * The scanner must not run a fixed selection and then claim a finding is
 * "not reproduced." This planner maps each unresolved finding to the modules
 * and preconditions that can actually exercise it, and records an explicit
 * manual/not-testable plan when no module can.
 */

import { mastgModulesForFinding } from "../mastg.js";
import { moduleContract, moduleIds } from "./contract.js";

const MODULE_HINTS = [
  [/webview|javascript|bridge|mixed[- ]?content|file access|websettings/i, ["webview", "deep_links"]],
  [/pinning|tls|certificate|cleartext|hostname|network security/i, ["ssl_pinning", "network"]],
  [/backup|fullbackup|data extraction/i, ["backup", "storage_deep"]],
  [/fileprovider|content provider|path rules|provider/i, ["components", "storage_deep"]],
  [/storage|shared.?pref|sqlite|database|plaintext|file mode/i, ["storage", "storage_deep"]],
  [/logging|logcat|log line/i, ["logging"]],
  [/token|session|credential|auth/i, ["auth_token", "api_calls"]],
  [/api|endpoint|request|idor|authorization|mass assignment|rate limit/i, ["api_calls", "idor", "network"]],
  [/crypto|ecb|sha-?1|md5|random|key material|keystore/i, ["crypto", "native_hooks"]],
  [/exported|component|activity|service|receiver|intent|broadcast/i, ["component_matrix", "components", "deep_links", "intent_redirection"]],
  [/library|dexclassloader|native|jni|dlopen/i, ["native", "native_hooks", "library_load"]],
  [/root|emulator|integrity|tamper|debugger|frida/i, ["bypass", "native_hooks"]],
  [/telephony|imei|meid|device identifier/i, ["telephony"]],
  [/pending.?intent/i, ["pending_intents"]],
  [/deserial/i, ["deserialization"]],
  [/clipboard/i, ["clipboard"]],
  [/screenshot|flag_secure/i, ["screenshot"]],
  [/tapjack|overlay|obscured/i, ["tapjacking"]],
  [/crash|anr/i, ["crashes"]],
  [/injection|sqli|sql injection|nosql|xss|traversal|command|ssrf|ssti|xxe|ldap|jndi|crlf/i, ["injection"]],
];

function unique(values = []) {
  return [...new Set(values.filter(Boolean))];
}

function hintModules(finding) {
  const text = `${finding?.title || ""} ${finding?.impact || ""} ${finding?.category || ""}`;
  return unique(MODULE_HINTS.flatMap(([pattern, ids]) => (pattern.test(text) ? ids : [])));
}

export function planValidation({
  findings = [],
  requested = [],
  availableModules = null,
  apk = null,
  hasCredentials = false,
  framework = null,
} = {}) {
  const available = new Set(Array.isArray(availableModules) && availableModules.length ? availableModules : moduleIds());
  const requestedSet = new Set(Array.isArray(requested) ? requested : []);
  const frameworkId = String(framework || apk?.framework_profile?.primary?.id || "android").toLowerCase();
  const added = new Set();
  const plans = [];
  const manual = [];
  const unresolved = (Array.isArray(findings) ? findings : []).filter((finding) => (
    finding
    && !finding.false_positive
    && finding.status !== "accepted"
    && ["needs_validation", "partially_confirmed"].includes(String(finding.status || ""))
  ));

  for (const finding of unresolved) {
    const candidates = unique([
      ...mastgModulesForFinding(finding),
      ...hintModules(finding),
    ]).filter((id) => available.has(id));
    const contracts = candidates.map((id) => moduleContract(id, { label: id }));
    const selected = contracts.filter((contract) => {
      if (contract.noisy && !/injection|sqli|nosql|xss|traversal|command|ssrf|ssti|xxe|ldap|jndi|crlf/i.test(`${finding.title || ""} ${finding.impact || ""}`)) {
        return false;
      }
      if (contract.preconditions.includes("credentials") && !hasCredentials) return false;
      return true;
    });
    const modules = unique(selected.map((contract) => contract.id));
    const preconditions = unique(selected.flatMap((contract) => contract.preconditions));
    const adapter = selected.some((contract) => contract.adapters.includes(frameworkId))
      ? frameworkId
      : "android";
    const plan = {
      finding_id: finding.id || null,
      title: finding.title || null,
      modules,
      preconditions,
      adapter,
      state: modules.length ? "planned" : "manual",
      reason: modules.length
        ? `Run ${modules.join(", ")} to exercise this finding.`
        : "No automated Android module currently exercises this finding; keep it as needs_validation or validate it manually.",
    };
    finding.validation_plan = plan;
    plans.push(plan);
    if (!modules.length) {
      manual.push({ id: finding.id || null, title: finding.title || null, reason: plan.reason });
    } else {
      for (const id of modules) {
        if (!requestedSet.has(id)) added.add(id);
        requestedSet.add(id);
      }
    }
  }

  // Non-Java frameworks need the runtime inventory even when no finding maps
  // directly to it, so the report can state what was observable.
  if (["flutter", "react-native", "unity", "native"].includes(frameworkId) && available.has("runtime_probe")) {
    if (!requestedSet.has("runtime_probe")) added.add("runtime_probe");
    requestedSet.add("runtime_probe");
  }
  // A Flutter/RN/Unity app needs the matching native/defense adapters when a
  // finding is unresolved but the Java-only module would be blind.
  if (["flutter", "react-native", "unity"].includes(frameworkId)) {
    for (const id of ["bypass", "native_hooks", "runtime_probe"]) {
      if (available.has(id) && !requestedSet.has(id)) added.add(id);
      if (available.has(id)) requestedSet.add(id);
    }
  }

  return {
    requested: [...requestedSet],
    added: [...added],
    plans,
    manual,
    framework: frameworkId,
  };
}
