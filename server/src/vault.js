import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { databaseEnabled, querySync, safeJsonStringify } from "./db/index.js";
import { detectSecrets } from "./secrets/detector.js";
import { isLowValueVaultEntry, isTelemetryDatabaseName, isVaultWorthyValue } from "./secrets/junk.js";
import { brokerEnabled, brokerRequestSync, brokerVaultIndex, brokerVaultPlaceholders } from "./broker-client.js";

const MAX_VALUE_BYTES = 2 * 1024 * 1024;
const MAX_PREVIEW = 120;
const AAD = Buffer.from("helioscan:vault:v1", "utf8");

let cachedKey = null;

function decodeKey(value) {
  const text = String(value || "").trim();
  if (/^[0-9a-f]{64}$/i.test(text)) return Buffer.from(text, "hex");
  const decoded = Buffer.from(text, "base64");
  return decoded.length === 32 ? decoded : null;
}

export function getVaultKey() {
  if (cachedKey) return cachedKey;
  if (config.vaultMasterKey) {
    const key = decodeKey(config.vaultMasterKey);
    if (!key) throw new Error("VAULT_MASTER_KEY must be 32 bytes encoded as base64 or 64 hex characters.");
    cachedKey = key;
    return key;
  }
  // Legacy migration only: read an existing key file, but never create one in
  // the shared data volume. New installs must set VAULT_MASTER_KEY. Set
  // VAULT_ALLOW_LEGACY_KEY=false to require the environment secret only.
  const file = path.join(config.dataDir, "vault.key");
  if (config.vaultAllowLegacyKey && config.nodeEnv !== "production" && fs.existsSync(file)) {
    const key = decodeKey(fs.readFileSync(file, "utf8"));
    if (!key) throw new Error("The local vault key file is invalid.");
    cachedKey = key;
    return key;
  }
  throw new Error("VAULT_MASTER_KEY is required. Set it in .env (32 bytes base64 or 64 hex characters).");
}

export function encryptVaultValue(value) {
  const key = getVaultKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(AAD);
  const ciphertext = Buffer.concat([cipher.update(Buffer.isBuffer(value) ? value : Buffer.from(String(value), "utf8")), cipher.final()]);
  return {
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
  };
}

export function decryptVaultValue({ ciphertext, iv, tag }) {
  const key = getVaultKey();
  const authTag = Buffer.from(tag, "base64");
  if (authTag.length !== 16) throw new Error("Vault authentication tag is invalid.");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64"), { authTagLength: 16 });
  decipher.setAAD(AAD);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(Buffer.from(ciphertext, "base64")), decipher.final()]);
}

export function maskVaultPreview(value) {
  const text = String(value || "");
  if (!text) return "";
  if (text.length <= 6) return "******";
  return `${text.slice(0, 2)}${"*".repeat(Math.min(40, Math.max(4, text.length - 4)))}${text.slice(-2)}`;
}

function clean(value, max = 300) {
  return String(value ?? "").trim().slice(0, max);
}

// Metadata, labels, and previews are stored outside the encrypted ciphertext.
// They must never contain the plaintext value or another detected secret.
function sanitizeValue(value, rawValue = "") {
  if (typeof value === "string") {
    let text = value;
    const raw = String(rawValue || "");
    if (raw) text = text.split(raw).join("<REDACTED>");
    for (const hit of detectSecrets(text, { source: "vault-metadata" })) {
      if (hit.value) text = text.split(hit.value).join("<REDACTED>");
    }
    return text;
  }
  if (Array.isArray(value)) return value.map((item) => sanitizeValue(item, rawValue));
  if (value && typeof value === "object") {
    const output = {};
    for (const [key, item] of Object.entries(value)) output[key] = sanitizeValue(item, rawValue);
    return output;
  }
  return value;
}

export function isIosConfigVaultEntry(entry) {
  if (!entry || entry.source !== "ios") return false;
  const meta = entry.metadata && typeof entry.metadata === "object" ? entry.metadata : {};
  return meta.config === true || String(meta.classification || "").toLowerCase() === "config";
}

export function storeVaultEntries({ review, entries = [] }) {
  if (brokerEnabled()) {
    if (!review?.id || !Array.isArray(entries) || !entries.length) return { stored: 0, entries: [] };
    const originalByFingerprint = new Map();
    for (const entry of entries) {
      const value = entry?.value;
      if (value === undefined || value === null || String(value).length === 0) continue;
      const encoding = entry.encoding === "base64" ? "base64" : "utf8";
      const buffer = encoding === "base64" ? Buffer.from(String(value), "base64") : Buffer.from(String(value), "utf8");
      if (!buffer.length) continue;
      const fingerprint = crypto.createHash("sha256")
        .update(entry.fingerprint ? String(entry.fingerprint) : buffer)
        .digest("hex");
      originalByFingerprint.set(fingerprint, { value: entry.value, encoding });
    }
    const result = brokerRequestSync(`/v1/reviews/${encodeURIComponent(review.id)}/vault/entries`, {
      body: { entries },
      envelope: true,
      timeoutSeconds: 180,
    });
    const storedEntries = (Array.isArray(result?.entries) ? result.entries : []).map((entry) => {
      const original = originalByFingerprint.get(String(entry.fingerprint || ""));
      return {
        ...entry,
        value: original?.value ?? null,
        encoding: original?.encoding || entry.encoding || "utf8",
      };
    });
    return { stored: Number(result?.stored) || 0, entries: storedEntries };
  }
  if (!databaseEnabled()) return { stored: 0, entries: [] };
  if (!review?.id || !Array.isArray(entries) || !entries.length) return { stored: 0, entries: [] };
  const expiresAt = review.expires_at || new Date(Date.now() + config.reportTtlMs).toISOString();
  let stored = 0;
  const storedEntries = [];
  for (const entry of entries) {
    const value = entry?.value;
    if (value === undefined || value === null || String(value).length === 0) continue;
    // iOS managed-assembly configuration values (API endpoints, client/resource
    // IDs) are redacted in the report, so the Vault must retain the encrypted
    // original for reveal. The general credential heuristics intentionally drop
    // URLs and UUIDs; bypass them only for explicitly classified iOS config hits.
    const iosConfig = isIosConfigVaultEntry(entry);
    if (!iosConfig) {
      if (isLowValueVaultEntry(value, {
        kind: entry.kind,
        label: entry.label,
        source: entry.source,
        module: entry.metadata?.module,
        path: entry.metadata?.path,
        encoding: entry.encoding,
        trusted: entry.trusted === true,
      })) continue;
      if (!isVaultWorthyValue(value, {
        path: entry.metadata?.path,
        kind: entry.kind,
        confidence: entry.metadata?.confidence,
        source: entry.source,
        encoding: entry.encoding,
        trusted: entry.trusted === true,
      })) continue;
    } else if (!String(value).trim()) {
      continue;
    }
    const buffer = entry.encoding === "base64" ? Buffer.from(String(value), "base64") : Buffer.from(String(value), "utf8");
    if (!buffer.length) continue;
    const truncated = buffer.length > MAX_VALUE_BYTES;
    const data = truncated ? buffer.subarray(0, MAX_VALUE_BYTES) : buffer;
    const encoding = entry.encoding === "base64" ? "base64" : "utf8";
    const text = encoding === "utf8" ? data.toString("utf8") : "";
    const encrypted = encryptVaultValue(data);
    const fingerprint = crypto.createHash("sha256")
      .update(entry.fingerprint ? String(entry.fingerprint) : buffer)
      .digest("hex");
    const preview = entry.preview ? clean(entry.preview, MAX_PREVIEW) : maskVaultPreview(text);
    const metadata = {
      ...(entry.metadata && typeof entry.metadata === "object" ? entry.metadata : {}),
      ...(truncated ? { truncated: true, stored_bytes: data.length, original_bytes: buffer.length } : {}),
    };
    const safeLabel = sanitizeValue(clean(entry.label, 300), text);
    const safePreview = sanitizeValue(preview, text);
    const safeMetadata = sanitizeValue(metadata, text);
    const result = querySync(
      `INSERT INTO vault_entries
        (id, org_id, project_id, review_id, source, kind, label, preview, encoding, ciphertext, iv, tag, fingerprint, size_bytes, created_at, expires_at, metadata)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now(),$15,$16::jsonb)
       ON CONFLICT (review_id, fingerprint) DO UPDATE SET
         label = EXCLUDED.label,
         preview = EXCLUDED.preview,
         metadata = vault_entries.metadata || EXCLUDED.metadata
       RETURNING id, fingerprint, preview, kind, metadata, (xmax = 0) AS inserted`,
      [
        crypto.randomUUID(),
        review.org_id || null,
        review.project_id || null,
        review.id,
        clean(entry.source, 80) || "unknown",
        clean(entry.kind, 120) || null,
        safeLabel || null,
        safePreview,
        encoding,
        encrypted.ciphertext,
        encrypted.iv,
        encrypted.tag,
        fingerprint,
        buffer.length,
        expiresAt,
        safeJsonStringify(safeMetadata),
      ],
    );
    const row = result.rows?.[0];
    if (row) {
      if (row.inserted) stored += 1;
      const storedMetadata = row.metadata && typeof row.metadata === "object" ? row.metadata : safeMetadata;
      storedEntries.push({
        id: row.id,
        vaultId: row.id,
        fingerprint: row.fingerprint,
        preview: row.preview,
        kind: row.kind || clean(entry.kind, 120) || "secret",
        placeholder: storedMetadata.placeholder || metadata.placeholder || null,
        metadata: storedMetadata,
        // The caller builds the in-memory redaction index from these entries.
        // Dropping the value here meant a rerun could not redact a secret that
        // was already in the Vault, because the database index carries only
        // masked previews. The value never leaves this process.
        value: entry.value,
        encoding: entry.encoding || "utf8",
      });
    }
  }
  return { stored, entries: storedEntries };
}

// Store a pointer to a file that already lives in the review data volume.
// Database and binary artifacts are too large to encrypt into the value table,
// so the Vault keeps their metadata and the authenticated download route
// streams the original file for local inspection.
export function storeVaultArtifact({ review, entry }) {
  if (!databaseEnabled()) return null;
  const relative = clean(entry?.artifact_path, 600);
  if (!relative) return null;
  const dataRoot = path.resolve(config.dataDir);
  const file = path.resolve(dataRoot, relative);
  if (!file.startsWith(`${dataRoot}${path.sep}`) || !fs.existsSync(file)) return null;
  const stat = fs.statSync(file);
  if (!stat.isFile()) return null;
  const fingerprint = crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
  const expiresAt = review.expires_at || new Date(Date.now() + config.reportTtlMs).toISOString();
  const metadata = {
    ...(entry.metadata && typeof entry.metadata === "object" ? entry.metadata : {}),
    artifact_path: relative,
    size_bytes: stat.size,
    sha256: fingerprint,
  };
  const result = querySync(
    `INSERT INTO vault_entries
      (id, org_id, project_id, review_id, source, kind, label, preview, encoding, ciphertext, iv, tag, fingerprint, size_bytes, created_at, expires_at, metadata)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now(),$15,$16::jsonb)
     ON CONFLICT (review_id, fingerprint) DO UPDATE SET
       label = EXCLUDED.label,
       preview = EXCLUDED.preview,
       metadata = vault_entries.metadata || EXCLUDED.metadata
     RETURNING id, fingerprint, preview, kind, metadata, (xmax = 0) AS inserted`,
    [
      crypto.randomUUID(),
      review.org_id || null,
      review.project_id || null,
      review.id,
      clean(entry.source, 80) || "artifact",
      clean(entry.kind, 120) || "artifact",
      clean(entry.label, 300) || path.basename(file),
      clean(entry.preview, MAX_PREVIEW) || `Stored file · ${stat.size} bytes`,
      "artifact",
      "",
      "",
      "",
      fingerprint,
      stat.size,
      expiresAt,
      safeJsonStringify(metadata),
    ],
  );
  const row = result.rows?.[0];
  // A later database pull replaces the older snapshot for the same device
  // path. Keep one artifact per path so repeated scans do not pile up stale
  // SQLite files in the Vault.
  try {
    querySync(
      `DELETE FROM vault_entries
        WHERE review_id = $1
          AND fingerprint <> $2
          AND metadata->>'artifact_path' = $3`,
      [review.id, fingerprint, relative],
    );
  } catch {
    // Keeping the new artifact is more important than pruning an old one.
  }
  return row ? {
    id: row.id,
    fingerprint: row.fingerprint,
    preview: row.preview,
    kind: row.kind || clean(entry.kind, 120) || "artifact",
    inserted: row.inserted,
    artifact_path: relative,
    size_bytes: stat.size,
  } : null;
}

// One-time migration for rows created before metadata sanitization. The
// ciphertext is decrypted in memory only to identify the plaintext, then the
// unencrypted label, preview, and metadata are rewritten without it.
export function sanitizeExistingVaultMetadata() {
  if (!databaseEnabled()) return 0;
  const rows = querySync("SELECT id, label, preview, metadata, encoding, ciphertext, iv, tag FROM vault_entries").rows;
  let changed = 0;
  for (const row of rows) {
    let value = "";
    try {
      const buffer = decryptVaultValue(row);
      value = row.encoding === "base64" ? buffer.toString("base64") : buffer.toString("utf8");
    } catch {
      continue;
    }
    const safeLabel = sanitizeValue(row.label || "", value);
    const safePreview = sanitizeValue(row.preview || "", value);
    const safeMetadata = sanitizeValue(row.metadata || {}, value);
    if (safeLabel !== (row.label || "")
      || safePreview !== (row.preview || "")
      || JSON.stringify(safeMetadata) !== JSON.stringify(row.metadata || {})) {
      querySync(
        "UPDATE vault_entries SET label = $1, preview = $2, metadata = $3::jsonb WHERE id = $4",
        [safeLabel, safePreview, JSON.stringify(safeMetadata), row.id],
      );
      changed += 1;
    }
  }
  return changed;
}

export function listVaultEntries(reviewIds) {
  const ids = (reviewIds || []).filter(Boolean);
  if (!databaseEnabled() || !ids.length) return [];
  return querySync(
    `SELECT id, org_id, project_id, review_id, source, kind, label, preview, encoding,
            size_bytes, created_at, expires_at, metadata
       FROM vault_entries
      WHERE review_id = ANY($1::text[])
        AND (expires_at IS NULL OR expires_at > now())
      ORDER BY created_at DESC
      LIMIT 500`,
    [ids],
  ).rows;
}

export function listVaultEntryIndex(reviewIds) {
  const ids = (reviewIds || []).filter(Boolean);
  if (brokerEnabled()) return brokerVaultIndex(ids);
  if (!databaseEnabled() || !ids.length) return [];
  return querySync(
    `SELECT id, review_id, source, kind, label, preview, metadata, fingerprint
       FROM vault_entries
      WHERE review_id = ANY($1::text[])
        AND (expires_at IS NULL OR expires_at > now())
      ORDER BY created_at DESC
      LIMIT 500`,
    [ids],
  ).rows;
}

// Placeholder aliases such as "[VAULT:SEC-01]" are allocated by the secret
// firewall. Store the alias on the encrypted entry so operators can match a
// marker seen in logs/check output back to the exact Vault value. The origin
// fields (module, command, line/path) stay in the same metadata object.
export function setVaultEntryPlaceholder({ reviewId = null, vaultId = null, fingerprint = null, placeholder = "" } = {}) {
  if (brokerEnabled()) {
    if (!reviewId || !placeholder) return false;
    const result = brokerRequestSync(`/v1/reviews/${encodeURIComponent(reviewId)}/vault/placeholder`, {
      body: { vaultId, fingerprint, placeholder },
      timeoutSeconds: 30,
    });
    return Boolean(result?.ok);
  }
  if (!databaseEnabled() || !placeholder) return false;
  const token = String(placeholder).trim().slice(0, 80);
  if (!/^\[?(?:VAULT|REDACTED):[A-Z0-9-]+\]?$/.test(token)) return false;
  const row = vaultId
    ? querySync("SELECT id, metadata FROM vault_entries WHERE id = $1", [String(vaultId)]).rows[0]
    : reviewId && fingerprint
      ? querySync("SELECT id, metadata FROM vault_entries WHERE review_id = $1 AND fingerprint = $2", [
        String(reviewId),
        String(fingerprint),
      ]).rows[0]
      : null;
  if (!row) return false;
  const metadata = row.metadata && typeof row.metadata === "object" ? row.metadata : {};
  const updated = { ...metadata, placeholder: token };
  // The captured line was redacted with a generic marker before the Vault
  // placeholder existed. Surface the stable [VAULT:SEC-xx] marker in the
  // provenance line so it matches the finding evidence.
  if (typeof metadata.line === "string" && /<REDACTED>|\[REDACTED:[^\]]+\]/i.test(metadata.line)) {
    updated.line = metadata.line.replace(/<REDACTED>|\[REDACTED:[^\]]+\]/gi, token);
  }
  if (metadata.placeholder === token && updated.line === metadata.line) return true;
  querySync("UPDATE vault_entries SET metadata = $2::jsonb WHERE id = $1", [
    row.id,
    safeJsonStringify(updated),
  ]);
  return true;
}

// Existing aliases must be reserved before a fresh in-memory index allocates
// new markers; otherwise an API restart could assign "[VAULT:SEC-01]" to a
// different value than the logs already reference.
export function listVaultPlaceholderTokens(reviewId) {
  if (brokerEnabled()) return brokerVaultPlaceholders();
  if (!databaseEnabled() || !reviewId) return [];
  return querySync(
    `SELECT metadata->>'placeholder' AS placeholder
       FROM vault_entries
      WHERE review_id = $1
        AND (expires_at IS NULL OR expires_at > now())
        AND metadata ? 'placeholder'
      ORDER BY created_at ASC
      LIMIT 5000`,
    [String(reviewId)],
  ).rows
    .map((row) => String(row.placeholder || "").trim())
    .filter(Boolean);
}

// The only function that decrypts a stored value. Listing functions never
// select ciphertext, iv, or tag; the API calls this only from the explicit
// reveal and download routes.
export function revealVaultEntry(id) {
  if (!databaseEnabled()) return null;
  const row = querySync(
    `SELECT id, review_id, source, kind, label, encoding, ciphertext, iv, tag, size_bytes, metadata
       FROM vault_entries WHERE id = $1 AND (expires_at IS NULL OR expires_at > now())`,
    [id],
  ).rows[0];
  if (!row) return null;
  if (row.encoding === "artifact") {
    return {
      id: row.id,
      review_id: row.review_id,
      source: row.source,
      kind: row.kind,
      label: row.label,
      encoding: row.encoding,
      size_bytes: row.size_bytes,
      metadata: row.metadata || {},
      artifact: true,
      value: "",
    };
  }
  const buffer = decryptVaultValue(row);
  return {
    id: row.id,
    review_id: row.review_id,
    source: row.source,
    kind: row.kind,
    label: row.label,
    encoding: row.encoding,
    size_bytes: row.size_bytes,
    metadata: row.metadata || {},
    value: row.encoding === "base64" ? buffer.toString("base64") : buffer.toString("utf8"),
  };
}

export function deleteVaultScope({ projectId = null, reviewId = null } = {}) {
  if (!databaseEnabled()) return 0;
  if (reviewId) {
    return querySync("DELETE FROM vault_entries WHERE review_id = $1", [reviewId]).rowCount || 0;
  }
  if (projectId) {
    return querySync("DELETE FROM vault_entries WHERE project_id = $1", [projectId]).rowCount || 0;
  }
  return 0;
}

export function countVaultEntries(reviewId) {
  if (!databaseEnabled() || !reviewId) return 0;
  const row = querySync(
    "SELECT count(*)::int AS count FROM vault_entries WHERE review_id = $1 AND (expires_at IS NULL OR expires_at > now())",
    [String(reviewId)],
  ).rows[0];
  return Number(row?.count) || 0;
}

export function syncAllVaultCounts(store) {
  if (!databaseEnabled() || !store) return 0;
  const rows = querySync(
    "SELECT review_id, count(*)::int AS count FROM vault_entries WHERE (expires_at IS NULL OR expires_at > now()) GROUP BY review_id",
  ).rows;
  const counts = new Map(rows.map((row) => [row.review_id, Number(row.count) || 0]));
  let updated = 0;
  for (const review of store.list()) {
    const count = counts.get(review.id) || 0;
    if ((Number(review.vault_secret_count) || 0) === count) continue;
    store.update(review.id, { vault_secret_count: count });
    updated += 1;
  }
  return updated;
}

export function deleteVaultEntry(id) {
  if (!databaseEnabled() || !id) return false;
  const result = querySync("DELETE FROM vault_entries WHERE id = $1 RETURNING id", [id]);
  return (result.rowCount || 0) > 0;
}

function isDecompiledHighEntropyNoise(entry) {
  const kind = String(entry?.kind || "");
  const detector = String(entry?.metadata?.detector || "");
  const confidence = String(entry?.metadata?.confidence || "");
  const sourcePath = String(entry?.metadata?.path || "").replace(/\\/g, "/");
  if (kind !== "high-entropy" || detector !== "high-entropy" || confidence !== "medium") return false;
  if (!/(^|\/)_decompiled\/(?:sources|smali|res)\//i.test(sourcePath)) return false;
  const value = String(entry?.value || "");
  return value.length >= 24 && value.length <= 128;
}

export function purgeTestFixtureVaultEntries({ reviewId = null, projectId = null } = {}) {
  if (!databaseEnabled()) return 0;
  const clause = reviewId ? "review_id = $1" : projectId ? "project_id = $1" : null;
  const value = reviewId || projectId;
  if (!clause || !value) return 0;
  const rows = querySync(`SELECT id, metadata FROM vault_entries WHERE ${clause}`, [String(value)]).rows;
  let removed = 0;
  for (const row of rows) {
    let remove = false;
    try {
      const revealed = revealVaultEntry(row.id);
      const trusted = revealed?.source === "android-scan-credentials"
        || revealed?.metadata?.trusted === true
        || row.metadata?.trusted === true;
      remove = Boolean(revealed && !revealed.artifact && !trusted && (
        isDecompiledHighEntropyNoise(revealed)
        || isLowValueVaultEntry(revealed.value, {
          kind: revealed.kind || row.kind,
          label: revealed.label || row.label,
          source: revealed.source,
          module: revealed.metadata?.module,
          path: revealed.metadata?.path ?? row.metadata?.path,
          encoding: revealed.encoding,
        })
        || !isVaultWorthyValue(revealed.value, {
          path: revealed.metadata?.path ?? row.metadata?.path,
          kind: revealed.kind || row.kind,
          confidence: revealed.metadata?.confidence,
          source: revealed.source,
          encoding: revealed.encoding,
        })
      ));
    } catch {
      remove = false;
    }
    if (remove && deleteVaultEntry(row.id)) removed += 1;
  }
  return removed;
}

export function purgeJunkVaultEntries() {
  if (!databaseEnabled()) return 0;
  const rows = querySync(
    `SELECT id FROM vault_entries
      WHERE (expires_at IS NULL OR expires_at > now())
        AND (encoding IS NULL OR encoding <> 'artifact' OR kind = 'database')
        AND (size_bytes <= 4096 OR (encoding = 'artifact' AND kind = 'database'))
      LIMIT 10000`,
  ).rows;
  let removed = 0;
  for (const row of rows) {
    const entry = revealVaultEntry(row.id);
    if (!entry) continue;
    if (entry.source === "android-scan-credentials" || entry.metadata?.trusted === true) continue;
    // Telemetry and ad-SDK databases are not credential stores. Remove the
    // whole-file artifact, not only text values.
    if (entry.artifact) {
      if (entry.kind === "database" && isTelemetryDatabaseName(entry.metadata?.path || entry.label)) {
        if (deleteVaultEntry(row.id)) removed += 1;
      }
      continue;
    }
    // Text values are often stored with encoding=base64. The junk gate
    // deliberately skips arbitrary base64, so decode printable text first;
    // otherwise local-storage identifiers such as `_setUser` never match the
    // text heuristics and stay in the Vault.
    let value = entry.value;
    let encoding = entry.encoding;
    if (encoding === "base64") {
      const decoded = Buffer.from(entry.value, "base64").toString("utf8");
      if (!/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(decoded)) {
        value = decoded;
        encoding = "utf8";
      }
    }
    if (!isDecompiledHighEntropyNoise(entry)
      && !isLowValueVaultEntry(value, {
        kind: entry.kind,
        label: entry.label,
        source: entry.source,
        module: entry.metadata?.module,
        path: entry.metadata?.path,
        encoding,
      })
      && isVaultWorthyValue(value, {
        path: entry.metadata?.path,
        kind: entry.kind,
        confidence: entry.metadata?.confidence,
        source: entry.source,
        encoding,
      })) continue;
    if (deleteVaultEntry(row.id)) removed += 1;
  }
  return removed;
}

export function deleteVaultForReview(reviewId) {
  if (!databaseEnabled() || !reviewId) return 0;
  return querySync("DELETE FROM vault_entries WHERE review_id = $1", [reviewId]).rowCount || 0;
}

export function cleanupExpiredVault() {
  if (!databaseEnabled()) return 0;
  return querySync("DELETE FROM vault_entries WHERE expires_at IS NOT NULL AND expires_at <= now()").rowCount || 0;
}

export function canRevealVault(user, entry, project = null) {
  if (!user) return false;
  if (user.role === "admin") return true;
  if (entry.org_id && user.org_id && entry.org_id !== user.org_id) return false;
  if (["owner", "admin"].includes(user.org_role)) return true;
  if (project && project.owner_id && project.owner_id === user.id) return true;
  return false;
}

export function getVaultEntry(id) {
  if (!databaseEnabled()) return null;
  return querySync(
    `SELECT id, org_id, project_id, review_id, source, kind, label, preview, encoding,
            size_bytes, created_at, expires_at, metadata
       FROM vault_entries
      WHERE id = $1 AND (expires_at IS NULL OR expires_at > now())`,
    [id],
  ).rows[0] || null;
}

/**
 * Copy encrypted Vault rows from a completed review to a new review that is
 * reusing its identical source analysis. Ciphertext is copied as-is; only the
 * review/id ownership and expiry metadata change.
 */
export function copyVaultEntriesForReview(sourceReview, targetReview) {
  if (brokerEnabled() || !databaseEnabled()) return null;
  if (!sourceReview?.id || !targetReview?.id || sourceReview.id === targetReview.id) return 0;
  try {
    const rows = querySync(
      `SELECT org_id, project_id, source, kind, label, preview, encoding, ciphertext, iv, tag, fingerprint, size_bytes, expires_at, metadata
         FROM vault_entries
        WHERE review_id = $1
          AND (expires_at IS NULL OR expires_at > now())`,
      [String(sourceReview.id)],
    ).rows || [];
    let copied = 0;
    for (const row of rows) {
      const result = querySync(
        `INSERT INTO vault_entries
          (id, org_id, project_id, review_id, source, kind, label, preview, encoding, ciphertext, iv, tag, fingerprint, size_bytes, created_at, expires_at, metadata)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now(),$15,$16::jsonb)
         ON CONFLICT (review_id, fingerprint) DO NOTHING`,
        [
          crypto.randomUUID(),
          targetReview.org_id || row.org_id || null,
          targetReview.project_id || row.project_id || null,
          String(targetReview.id),
          row.source,
          row.kind,
          row.label,
          row.preview,
          row.encoding,
          row.ciphertext,
          row.iv,
          row.tag,
          row.fingerprint,
          row.size_bytes,
          targetReview.expires_at || row.expires_at || null,
          safeJsonStringify(row.metadata || {}),
        ],
      );
      copied += Number(result.rowCount) || 0;
    }
    return copied;
  } catch {
    return null;
  }
}
