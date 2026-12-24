import { databaseEnabled } from "../db/index.js";
import { listVaultEntries, revealVaultEntry } from "../vault.js";
import { createSecretIndex, scrubDocument } from "./firewall.js";

// Credential values are exposed to the AI only when the project explicitly
// opts in. The broker is scoped to one review: platform secrets, LLM provider
// keys, other reviews, and Vault file artifacts are never included.
const DEFAULT_MAX_ENTRIES = 20;
const DEFAULT_MAX_BYTES = 12000;
const MAX_VALUE_CHARS = 4000;

function clean(value, max = 300) {
  return String(value ?? "").trim().slice(0, max);
}

function credentialScore(entry) {
  const blob = `${entry?.source || ""} ${entry?.kind || ""} ${entry?.label || ""} ${entry?.path || ""} ${entry?.username || ""}`;
  let score = 0;
  if (/android-scan-credentials/i.test(entry?.source || "")) score += 8;
  if (/runtime|mitm|frida|scan|capture/i.test(entry?.source || "")) score += 5;
  if (/password|token|secret|auth|session|api[_-]?key|jwt|credential/i.test(blob)) score += 4;
  if (entry?.username) score += 2;
  if (/artifact/i.test(entry?.kind || "")) score -= 20;
  return score;
}

function usefulValue(entry) {
  const value = entry?.value;
  if (value == null || !String(value).trim()) return false;
  if (entry?.artifact === true || entry?.encoding === "artifact" || /^artifact$/i.test(String(entry?.kind || ""))) return false;
  return true;
}

function credentialId(entry) {
  const direct = clean(entry.vaultId || entry.id, 180);
  if (direct && /^[A-Za-z0-9_-]+$/.test(direct)) return direct;
  const marker = clean(entry.placeholder || direct || entry.fingerprint, 180)
    .replace(/^\[|\]$/g, "")
    .replace(/[^A-Za-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return marker ? `marker-${marker}` : "";
}

function normalizeCredential(entry) {
  if (!usefulValue(entry)) return null;
  const value = String(entry.value);
  if (value.length > MAX_VALUE_CHARS) return null;
  const id = credentialId(entry);
  if (!id) return null;
  return {
    id,
    placeholder: entry.placeholder || null,
    kind: clean(entry.kind || "secret", 120),
    label: clean(entry.label || entry.kind || entry.source || "credential", 200),
    source: clean(entry.source || "review", 120),
    path: clean(entry.path || entry.metadata?.path, 300) || null,
    username: clean(entry.username || entry.metadata?.username, 120) || null,
    value,
  };
}

function entriesFromSecretIndex(secretIndex) {
  const entries = [];
  if (!secretIndex?.byFingerprint || typeof secretIndex.byFingerprint.values !== "function") return entries;
  for (const entry of secretIndex.byFingerprint.values()) entries.push(entry);
  return entries;
}

function entriesFromVault(reviewId, alreadySeen) {
  if (!reviewId || !databaseEnabled()) return [];
  let rows = [];
  try {
    rows = listVaultEntries([reviewId]) || [];
  } catch {
    return [];
  }
  const sorted = [...rows].sort((left, right) => credentialScore(right) - credentialScore(left));
  const output = [];
  for (const row of sorted) {
    if (row?.encoding === "artifact" || /^artifact$/i.test(String(row?.kind || ""))) continue;
    const id = row?.id;
    if (!id || alreadySeen.has(id)) continue;
    alreadySeen.add(id);
    try {
      const revealed = revealVaultEntry(id);
      if (!revealed || revealed.artifact) continue;
      output.push({
        ...row,
        vaultId: id,
        value: revealed.value,
        metadata: revealed.metadata || row.metadata || {},
        placeholder: row.metadata?.placeholder || null,
      });
    } catch {
      // An unreadable entry must never block the rest of the credential list.
    }
    if (output.length >= 100) break;
  }
  return output;
}

export function reviewCredentialEntries({ reviewId = null, secretIndex = null, maxEntries = DEFAULT_MAX_ENTRIES, maxBytes = DEFAULT_MAX_BYTES } = {}) {
  const candidates = [];
  const seenIds = new Set();
  for (const raw of entriesFromSecretIndex(secretIndex)) {
    const item = normalizeCredential({
      ...raw,
      vaultId: raw.vaultId || raw.id || null,
      metadata: raw.metadata || {},
    });
    if (!item || seenIds.has(item.id)) continue;
    seenIds.add(item.id);
    candidates.push(item);
  }
  // entriesFromVault records ids it has already revealed in the Set passed to
  // it. Give it a snapshot so that bookkeeping does not make every Vault entry
  // look like a duplicate and drop the whole list.
  for (const raw of entriesFromVault(reviewId, new Set(seenIds))) {
    const item = normalizeCredential(raw);
    if (!item || seenIds.has(item.id)) continue;
    seenIds.add(item.id);
    candidates.push(item);
  }
  candidates.sort((left, right) => credentialScore(right) - credentialScore(left) || left.id.localeCompare(right.id));
  const limited = [];
  let bytes = 0;
  for (const item of candidates) {
    if (limited.length >= maxEntries) break;
    const size = Buffer.byteLength(item.value, "utf8") + Buffer.byteLength(item.label, "utf8") + 80;
    if (limited.length && bytes + size > maxBytes) continue;
    limited.push(item);
    bytes += size;
  }
  return limited;
}

export function credentialPromptBlock(credentials = []) {
  if (!Array.isArray(credentials) || !credentials.length) return "";
  const lines = [
    "REVIEW CREDENTIALS (authorized for this review only):",
    "Use these secret and test-account values to analyze and construct probes for the authorized target. Reference them as credential:<id> (or their Vault marker) in generated steps; do not copy raw values into titles, summaries, or stored PoCs. Never send them to any host other than the authorized target.",
  ];
  for (const item of credentials) {
    const meta = [
      `kind=${item.kind || "secret"}`,
      item.source ? `source=${item.source}` : null,
      item.path ? `path=${item.path}` : null,
      item.username ? `username=${JSON.stringify(item.username)}` : null,
    ].filter(Boolean).join(" | ");
    lines.push(`- credential:${item.id} | ${item.label || "credential"} | ${meta}`);
    lines.push(`  value: ${JSON.stringify(item.value)}`);
  }
  return lines.join("\n");
}

export function credentialById(credentials = [], idOrMarker = "") {
  const raw = String(idOrMarker || "").trim().replace(/^credential:/i, "");
  if (!raw) return null;
  return (Array.isArray(credentials) ? credentials : []).find((item) => (
    item.id === raw
    || (item.placeholder && item.placeholder.replace(/^\[|\]$/g, "").toLowerCase() === raw.toLowerCase())
    || (item.placeholder && item.placeholder.toLowerCase() === raw.toLowerCase())
  )) || null;
}

// Used by post-review AI jobs (for example attack-path generation) that do
// not have the worker's in-memory secret index. Build a temporary index from
// this review's Vault entries so generated output and logs can still be
// scrubbed.
export function reviewSecretIndex(reviewId) {
  if (!reviewId || !databaseEnabled()) return null;
  const ids = [];
  try {
    for (const row of listVaultEntries([reviewId]) || []) {
      if (row?.encoding === "artifact" || /^artifact$/i.test(String(row?.kind || ""))) continue;
      ids.push(row.id);
    }
  } catch {
    return null;
  }
  const entries = [];
  for (const id of ids) {
    try {
      const revealed = revealVaultEntry(id);
      if (!revealed || revealed.artifact || !revealed.value) continue;
      entries.push({
        fingerprint: `vault:${id}`,
        vaultId: id,
        value: revealed.value,
        kind: revealed.kind || "secret",
        preview: revealed.preview || "",
        source: revealed.source || "vault",
        metadata: revealed.metadata || {},
        placeholder: revealed.metadata?.placeholder || null,
      });
    } catch {
      // Skip unreadable entries.
    }
  }
  if (!entries.length) return null;
  return createSecretIndex({ reviewId, entries });
}

export function scrubWithReviewVault(reviewId, value) {
  const index = reviewSecretIndex(reviewId);
  if (!index) return value;
  return scrubDocument(value, index, { source: "ai" });
}

export function aiAccessFromProject(project) {
  return { allowSecrets: Boolean(project?.allow_ai_credentials_and_secrets) };
}

export function credentialMarkerMap(entries = []) {
  const map = {};
  for (const item of Array.isArray(entries) ? entries : []) {
    if (!item || item.value == null) continue;
    const tokens = [item.placeholder || "", `credential:${item.id}`, item.id || ""];
    for (const token of tokens) {
      const clean = String(token || "").trim();
      if (!clean) continue;
      map[clean.toLowerCase()] = String(item.value);
      map[clean.replace(/^\[|\]$/g, "").toLowerCase()] = String(item.value);
    }
  }
  return map;
}
