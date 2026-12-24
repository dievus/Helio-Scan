import { detectSecrets, fingerprintSecret, maskPreview, looksLikePlaceholder, isWeakSecretValue } from "./detector.js";
import { listVaultPlaceholderTokens, setVaultEntryPlaceholder } from "../vault.js";

// The firewall is the only supported path from server data into an AI prompt,
// AI tool result, log line, report, or stored artifact. Raw values stay in the
// encrypted Vault; everything else carries a stable placeholder plus a masked
// preview.

const indexes = new Map();

function placeholderPrefix(entry) {
  return entry?.vaultId ? "VAULT" : "REDACTED";
}

function notePlaceholderToken(index, token) {
  const value = String(token || "").trim();
  if (!value) return;
  if (!(index.placeholderTokens instanceof Set)) index.placeholderTokens = new Set();
  index.placeholderTokens.add(value);
  const numeric = value.match(/SEC-(\d+)/i);
  if (numeric) index.counter = Math.max(Number(index.counter) || 0, Number(numeric[1]) || 0);
}

function nextPlaceholder(index) {
  let token;
  do {
    index.counter += 1;
    token = `[${placeholderPrefix(index.pendingEntry)}:SEC-${String(index.counter).padStart(2, "0")}]`;
  } while (index.placeholderTokens?.has(token));
  notePlaceholderToken(index, token);
  return token;
}

function persistPlaceholder(index, entry) {
  if (!index?.reviewId || !entry?.vaultId || !entry?.placeholder) return;
  try {
    setVaultEntryPlaceholder({
      reviewId: index.reviewId,
      vaultId: entry.vaultId,
      fingerprint: entry.fingerprint,
      placeholder: entry.placeholder,
    });
  } catch {
    // Placeholder persistence must never leak or block redaction.
  }
}

function normalizeEntry(entry) {
  if (!entry) return null;
  const fingerprint = String(entry.fingerprint || "").trim()
    || (entry.value ? fingerprintSecret(entry.kind, entry.value) : "");
  if (!fingerprint) return null;
  return {
    fingerprint,
    vaultId: entry.vaultId || entry.id || null,
    preview: entry.preview || (entry.value ? maskPreview(entry.value) : ""),
    kind: entry.kind || "secret",
    placeholder: entry.placeholder || entry.metadata?.placeholder || null,
    value: entry.value || null,
    path: entry.path || entry.metadata?.path || null,
    line: entry.line || entry.metadata?.line || null,
    source: entry.source || entry.metadata?.source || null,
    label: entry.label || null,
  };
}

export function createSecretIndex({ reviewId = null, hits = [], entries = [] } = {}) {
  const index = {
    reviewId,
    counter: 0,
    pendingEntry: null,
    placeholderTokens: new Set(),
    byFingerprint: new Map(),
    byValue: new Map(),
    valuesByLength: [],
  };
  if (reviewId) {
    try {
      for (const token of listVaultPlaceholderTokens(reviewId) || []) notePlaceholderToken(index, token);
    } catch {
      // Vault lookup is optional for pure redaction callers/tests.
    }
  }

  const add = (entry) => {
    const normalized = normalizeEntry(entry);
    if (!normalized) return null;
    let existing = index.byFingerprint.get(normalized.fingerprint);
    if (existing) {
      if (!existing.vaultId && normalized.vaultId) existing.vaultId = normalized.vaultId;
      if (!existing.preview && normalized.preview) existing.preview = normalized.preview;
      if (!existing.value && normalized.value) {
        existing.value = normalized.value;
        index.byValue.set(normalized.value, existing);
        index.valuesByLength.push(normalized.value);
        index.valuesByLength.sort((a, b) => b.length - a.length);
      }
      return existing;
    }
    index.pendingEntry = normalized;
    const hadPlaceholder = Boolean(normalized.placeholder);
    const placeholder = normalized.placeholder || nextPlaceholder(index);
    index.pendingEntry = null;
    existing = { ...normalized, placeholder };
    notePlaceholderToken(index, placeholder);
    index.byFingerprint.set(existing.fingerprint, existing);
    if (existing.value) {
      index.byValue.set(existing.value, existing);
      index.valuesByLength.push(existing.value);
      index.valuesByLength.sort((a, b) => b.length - a.length);
    }
    if (!hadPlaceholder) persistPlaceholder(index, existing);
    return existing;
  };

  for (const entry of entries) add(entry);
  for (const hit of hits) add({ ...hit, vaultId: hit.vaultId || null });
  return index;
}

export function registerSecretIndex(reviewId, index) {
  if (!reviewId || !index) return index;
  index.reviewId = reviewId;
  indexes.set(String(reviewId), index);
  return index;
}

// Return a view of the index that passes AI-bound text through unchanged.
// The original index remains registered for log/report/output scrubbing, so
// raw access never disables redaction of stored artifacts.
export function rawSecretIndex(index) {
  if (!index) return index;
  if (index.allowRaw) return index;
  return Object.assign(Object.create(index), { allowRaw: true });
}

export function getSecretIndex(reviewId) {
  return indexes.get(String(reviewId)) || null;
}

export function clearSecretIndex(reviewId) {
  indexes.delete(String(reviewId));
}

export function mergeSecretEntries(reviewId, entries = []) {
  let index = getSecretIndex(reviewId);
  if (!index) index = registerSecretIndex(reviewId, createSecretIndex({ reviewId }));
  for (const entry of entries) {
    const normalized = normalizeEntry(entry);
    if (!normalized) continue;
    const existing = index.byFingerprint.get(normalized.fingerprint);
    if (existing) {
      if (!existing.vaultId && normalized.vaultId) existing.vaultId = normalized.vaultId;
      if (!existing.preview && normalized.preview) existing.preview = normalized.preview;
      if (!existing.value && normalized.value) {
        existing.value = normalized.value;
        index.byValue.set(normalized.value, existing);
        index.valuesByLength.push(normalized.value);
        index.valuesByLength.sort((a, b) => b.length - a.length);
      }
      continue;
    }
    index.pendingEntry = normalized;
    const hadPlaceholder = Boolean(normalized.placeholder);
    const placeholder = normalized.placeholder || nextPlaceholder(index);
    index.pendingEntry = null;
    const created = { ...normalized, placeholder };
    notePlaceholderToken(index, placeholder);
    index.byFingerprint.set(created.fingerprint, created);
    if (created.value) {
      index.byValue.set(created.value, created);
      index.valuesByLength.push(created.value);
      index.valuesByLength.sort((a, b) => b.length - a.length);
    }
    if (!hadPlaceholder) persistPlaceholder(index, created);
  }
  return index;
}

export function addSecretHit(index, hit, { vaultId = null, preview = null } = {}) {
  if (!index || !hit) return null;
  const normalized = normalizeEntry({ ...hit, vaultId, preview });
  if (!normalized) return null;
  const existing = index.byFingerprint.get(normalized.fingerprint);
  if (existing) {
    if (!existing.vaultId && vaultId) existing.vaultId = vaultId;
    return existing;
  }
  index.pendingEntry = normalized;
  const hadPlaceholder = Boolean(normalized.placeholder);
  const placeholder = normalized.placeholder || nextPlaceholder(index);
  index.pendingEntry = null;
  const created = { ...normalized, placeholder };
  notePlaceholderToken(index, placeholder);
  index.byFingerprint.set(created.fingerprint, created);
  if (created.value) {
    index.byValue.set(created.value, created);
    index.valuesByLength.push(created.value);
    index.valuesByLength.sort((a, b) => b.length - a.length);
  }
  if (!hadPlaceholder) persistPlaceholder(index, created);
  return created;
}

export function entriesFromIndex(index) {
  if (!index) return [];
  return [...index.byFingerprint.values()].map((entry) => ({
    placeholder: entry.placeholder,
    preview: entry.preview,
    kind: entry.kind,
    vaultId: entry.vaultId || null,
    fingerprint: entry.fingerprint,
    path: entry.path || null,
    line: entry.line || null,
    source: entry.source || null,
    label: entry.label || null,
  }));
}

function replacementFor(hit, index, options = {}) {
  const existing = index?.byFingerprint?.get(hit.fingerprint);
  if (existing) return existing.placeholder;
  if (typeof options.capture === "function") {
    try {
      const captured = options.capture(hit);
      if (captured) {
        const entry = addSecretHit(index, hit, {
          vaultId: captured.vaultId || captured.id || null,
          preview: captured.preview || null,
        });
        if (entry) return entry.placeholder;
      }
    } catch {
      // A Vault failure must never put the raw value back into the text.
    }
  }
  return `[REDACTED:${String(hit.kind || "secret").toUpperCase().replace(/[^A-Z0-9]+/g, "-")}]`;
}

function replaceHits(text, hits, index, options = {}) {
  let output = text;
  const ordered = [...hits].sort((a, b) => b.start - a.start);
  for (const hit of ordered) {
    const replacement = replacementFor(hit, index, options);
    const existing = output.slice(hit.start, hit.end);
    if (!existing) continue;
    const newlines = (existing.match(/\n/g) || []).length;
    const value = newlines && hit.block ? `${replacement}${"\n".repeat(newlines)}` : replacement;
    output = `${output.slice(0, hit.start)}${value}${output.slice(hit.end)}`;
  }
  return output;
}

function isGloballyRedactableValue(value) {
  const text = String(value || "");
  if (!text || text.length < 4) return false;
  // Ports, numeric IDs, and loopback hosts are common substrings. Replacing
  // them globally corrupts unrelated URLs, source excerpts, and evidence.
  // detectSecrets still redacts them at the exact hit when they really are a
  // credential assignment.
  if (/^\d{1,5}$/.test(text)) return false;
  if (/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1)$/i.test(text)) return false;
  // Common weak passwords, labels, emails, and prose words are not globally
  // replaced. detectSecrets still redacts them when they appear in an actual
  // credential assignment or query parameter.
  if (isWeakSecretValue(text)) return false;
  // Skip short words and human prose (two or more letter-only words). A known
  // token must still be replaced even when a model echoes it outside the
  // original assignment context; the old 32-character cutoff let a 31-character
  // resource token through into findings.json and report.html.
  if (/^[A-Za-z]+$/.test(text) && text.length < 12) return false;
  if (/^[A-Za-z]+(?: [A-Za-z]+){1,4}$/.test(text) && text.length < 40) return false;
  return true;
}

export function redactText(value, index = null, options = {}) {
  let text = String(value ?? "");
  if (!text) return text;
  if (options.allowRaw === true || index?.allowRaw === true) return text;
  // Replace known Vault values with their stable placeholders first. A JWT
  // that is already tracked in the Vault must keep its [VAULT:SEC-xx] marker
  // so evidence links back to the exact Vault entry instead of a generic
  // [REDACTED:JWT] tag.
  if (index?.valuesByLength?.length) {
    for (const raw of index.valuesByLength) {
      if (!isGloballyRedactableValue(raw)) continue;
      if (!text.includes(raw)) continue;
      const entry = index.byValue.get(raw);
      if (entry) text = text.split(raw).join(entry.placeholder);
    }
  }
  // JWTs are self-identifying and must never appear in reports or logs even
  // when the runtime capture did not add them to the Vault.
  text = text.replace(/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g, "[REDACTED:JWT]");

  const hits = detectSecrets(text, {
    path: options.path || null,
    source: options.source || "redaction",
  }).filter((hit) => {
    const value = String(hit.value || "");
    // Weak fixture words such as "test" must not be redacted globally; they
    // appear in ordinary paths, titles, and prose.
    if (isWeakSecretValue(value)) return false;
    if (!value) return false;
    const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp(`(?:^|[/\\\\])${escaped}(?:[/\\\\]|$)`, "i").test(text)) return false;
    return true;
  });
  if (!hits.length) return text;
  return replaceHits(text, hits, index, options);
}

const PATH_FIELDS = new Set([
  "path",
  "file",
  "filename",
  "source_path",
  "artifact_path",
  "target_path",
  "upload_path",
  "manifest_path",
  "findings_path",
  "report_path",
]);

export function redactDeep(value, index = null, options = {}) {
  if (typeof value === "string") return redactText(value, index, options);
  if (Array.isArray(value)) return value.map((item) => redactDeep(item, index, options));
  if (value && typeof value === "object") {
    const output = {};
    for (const [key, item] of Object.entries(value)) {
      // File paths are identifiers used by the validator and report links.
      // Redacting a path such as "forgot-password/..." breaks evidence lookup
      // and makes the review fail, so keep path fields verbatim.
      output[key] = PATH_FIELDS.has(key) ? item : redactDeep(item, index, options);
    }
    return output;
  }
  return value;
}

export function scrubDocument(document, index = null, options = {}) {
  return redactDeep(document, index, options);
}

export function scrubLogText(reviewId, message) {
  const index = getSecretIndex(reviewId);
  return redactText(message, index, { source: "log" });
}

export function scrubTextGeneric(value) {
  return redactText(value, null, { source: "generic" });
}

export function isPlaceholder(value) {
  return looksLikePlaceholder(value);
}
