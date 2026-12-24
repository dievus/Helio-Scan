const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

function hasAndroidCommand(value) {
  return /(?:^|\r?\n)\s*(?:adb|apksigner|keytool)\b/i.test(String(value || ""));
}

export function isAndroidRunnablePoc(finding) {
  const poc = finding?.proof_of_concept || {};
  if (poc.type === "adb") {
    return Boolean(String(poc.code || "").trim()
      || (Array.isArray(poc.request?.commands) && poc.request.commands.length)
      || (Array.isArray(poc.commands) && poc.commands.length));
  }
  if (poc.type === "manual") {
    const structured = (Array.isArray(poc.request?.commands) && poc.request.commands.length > 0)
      || (Array.isArray(poc.commands) && poc.commands.length > 0);
    return structured || hasAndroidCommand(poc.code);
  }
  if (poc.type === "browser") {
    return hasAndroidCommand(poc.code)
      || (Array.isArray(poc.request?.commands) && poc.request.commands.length > 0);
  }
  if (poc.type === "http") return Boolean(finding?.android_scan_validation?.status === "confirmed" || finding?.dynamic_validation?.status === "confirmed");
  if (poc.type === "frida") return finding?.android_scan_validation?.status === "confirmed" || finding?.dynamic_validation?.status === "confirmed";
  return false;
}

export function dynamicRunnableFindings(findings = [], { android = false } = {}) {
  return (Array.isArray(findings) ? findings : [])
    .filter((finding) => finding?.proof_of_concept && !finding?.false_positive && !finding?.baseline)
    .filter((finding) => !android || isAndroidRunnablePoc(finding));
}

// Every runnable finding is part of the verification run, even before the
// runner has produced a result for it. Show pending rows immediately so the
// list does not grow one item at a time as probes finish.
export function plannedDynamicResults(findings = [], { android = false } = {}) {
  return dynamicRunnableFindings(findings, { android })
    .sort((left, right) => (SEVERITY_ORDER[left?.severity] ?? 9) - (SEVERITY_ORDER[right?.severity] ?? 9))
    .map((finding) => ({
      id: finding.id,
      severity: finding.severity,
      title: finding.title,
      status: "pending",
      reason: "Not run yet.",
    }));
}

// Keep the planned order, replacing pending entries with executed results and
// retaining any result whose finding is no longer in the document.
export function dynamicPlanResults(plan = [], { current = null } = {}) {
  const entries = Array.isArray(plan) ? [...plan] : [];
  if (current?.id && !entries.some((item) => item?.id === current.id)) {
    entries.push({ id: current.id, severity: current.severity, title: current.title });
  }
  const seen = new Set();
  const planned = [];
  for (const item of entries) {
    if (!item?.id || seen.has(item.id)) continue;
    seen.add(item.id);
    planned.push({
      id: item.id,
      severity: item.severity || "medium",
      title: item.title || item.id,
      status: "pending",
      reason: "Not run yet.",
    });
  }
  return planned;
}

export function mergeDynamicResults(planned = [], results = []) {
  const executed = Array.isArray(results) ? results : [];
  const byId = new Map(executed.filter((result) => result?.id).map((result) => [result.id, result]));
  const seen = new Set();
  const merged = [];
  for (const item of Array.isArray(planned) ? planned : []) {
    if (!item?.id || seen.has(item.id)) continue;
    seen.add(item.id);
    const result = byId.get(item.id);
    if (result) merged.push(result);
    else merged.push(item);
  }
  for (const result of executed) {
    if (!result?.id || seen.has(result.id)) continue;
    seen.add(result.id);
    merged.push(result);
  }
  return merged;
}
