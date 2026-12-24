import { sanitizeFinding } from "./terminology.js";
import { isGeneratedArtifactFinding } from "./generated-artifacts.js";

export function discoveryKey(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence[0] : finding?.evidence;
  return `${String(finding?.title || "").trim()}|${evidence?.path || ""}:${evidence?.line_start || evidence?.line || ""}`;
}

function liveFindingKey(finding) {
  const key = discoveryKey(finding);
  if (key && key !== "|") return key;
  return String(finding?.title || "").trim().toLowerCase();
}

// Merge streamed findings using their stable content key instead of the
// transient display id. Live ids are renumbered FN-XX after every event, and
// model-supplied ids can also collide with them; keying by id silently
// replaced unrelated findings while a scan was still running.
export function mergeLiveFindings(current = [], incoming = []) {
  const items = Array.isArray(current) ? [...current] : [];
  const additions = Array.isArray(incoming) ? incoming : [incoming];
  for (const finding of additions) {
    if (!finding || typeof finding !== "object") continue;
    const key = liveFindingKey(finding);
    if (!key) continue;
    const index = items.findIndex((item) => liveFindingKey(item) === key);
    if (index >= 0) items[index] = finding;
    else items.push(finding);
  }
  return items;
}

/**
 * Stream findings into the activity log and live panel as they are identified.
 * Every finding gets a log message (the activity log is the discovery trail).
 * Pass `seen` to dedupe across checkpoints / stages.
 */
function stableLiveId(key) {
  let hash = 2166136261;
  for (const char of String(key || "")) {
    hash ^= char.charCodeAt(0);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36).padStart(6, "0").slice(-6);
}

export function emitFindings(onEvent, findings, source, options = {}) {
  const opts = typeof options === "number"
    ? { logLimit: options, eventLimit: arguments[4] || 2000 }
    : (options && typeof options === "object" ? options : {});
  const logLimit = opts.logLimit == null ? Infinity : Number(opts.logLimit);
  const eventLimit = Number(opts.eventLimit) > 0 ? Number(opts.eventLimit) : 2000;
  const seen = opts.seen instanceof Set ? opts.seen : null;
  const prefix = source === "Pre-scan" || source === "Deterministic" ? "PRE" : "AI";
  const list = (findings || []).slice(0, eventLimit);
  let emitted = 0;
  let skipped = 0;
  for (const [index, finding] of list.entries()) {
    if (!finding || finding.baseline || finding.false_positive || isGeneratedArtifactFinding(finding)) {
      skipped += 1;
      continue;
    }
    const key = discoveryKey(finding);
    if (seen) {
      if (seen.has(key)) {
        skipped += 1;
        continue;
      }
      seen.add(key);
    }
    const evidence = finding.evidence?.[0];
    const location = evidence?.path ? `${evidence.path}:${evidence.line_start || 1}` : "no location";
    const message = emitted < logLimit
      ? `${source} [${String(finding.severity || "?").toUpperCase()}] ${String(finding.title || "finding").slice(0, 220)} — ${location}`
      : null;
    onEvent?.({
      level: "finding",
      message,
      finding: sanitizeFinding({
        ...finding,
        id: finding.id || `${prefix}-${stableLiveId(key)}`,
        source: source === "Pre-scan" || source === "Deterministic" ? "deterministic" : "llm",
      }),
    });
    emitted += 1;
  }
  const hidden = Math.max(0, emitted - (Number.isFinite(logLimit) ? logLimit : emitted));
  if (hidden > 0) {
    onEvent?.({ level: "info", message: `${source}: ${hidden} additional findings are in the findings list but not printed here.` });
  }
  return { emitted, skipped };
}
