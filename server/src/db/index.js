import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { config } from "../config.js";

const WORKER_FILE = fileURLToPath(new URL("./worker.js", import.meta.url));
const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS app_state (
    key text PRIMARY KEY,
    value jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
  )`,
  `CREATE TABLE IF NOT EXISTS reviews (
    id text PRIMARY KEY,
    org_id text,
    project_id text,
    status text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    worker_id text,
    expires_at timestamptz,
    data jsonb NOT NULL
  )`,
  "CREATE INDEX IF NOT EXISTS reviews_status_created_idx ON reviews (status, created_at)",
  "CREATE INDEX IF NOT EXISTS reviews_org_idx ON reviews (org_id)",
  "CREATE INDEX IF NOT EXISTS reviews_project_idx ON reviews (project_id)",
  "CREATE INDEX IF NOT EXISTS reviews_expires_idx ON reviews (expires_at)",
  `CREATE TABLE IF NOT EXISTS vault_entries (
    id text PRIMARY KEY,
    org_id text,
    project_id text,
    review_id text NOT NULL,
    source text NOT NULL,
    kind text,
    label text,
    preview text,
    encoding text NOT NULL DEFAULT 'utf8',
    ciphertext text NOT NULL,
    iv text NOT NULL,
    tag text NOT NULL,
    fingerprint text NOT NULL,
    size_bytes bigint NOT NULL DEFAULT 0,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz
  )`,
  "CREATE INDEX IF NOT EXISTS vault_entries_review_idx ON vault_entries (review_id)",
  "CREATE INDEX IF NOT EXISTS vault_entries_org_idx ON vault_entries (org_id)",
  "CREATE INDEX IF NOT EXISTS vault_entries_expires_idx ON vault_entries (expires_at)",
  "CREATE UNIQUE INDEX IF NOT EXISTS vault_entries_fingerprint_idx ON vault_entries (review_id, fingerprint)",
  `CREATE TABLE IF NOT EXISTS review_schedules (
    id text PRIMARY KEY,
    org_id text,
    project_id text,
    created_by text,
    enabled boolean NOT NULL DEFAULT true,
    next_run_at timestamptz,
    data jsonb NOT NULL
  )`,
  "CREATE INDEX IF NOT EXISTS review_schedules_due_idx ON review_schedules (enabled, next_run_at)",
  "CREATE INDEX IF NOT EXISTS review_schedules_project_idx ON review_schedules (project_id)",
  `CREATE TABLE IF NOT EXISTS finding_outcomes (
    org_id text,
    project_id text,
    review_id text NOT NULL,
    finding_id text NOT NULL,
    fingerprint text NOT NULL,
    rule_id text,
    title text,
    severity text,
    category text,
    dynamic_status text,
    disposition text NOT NULL,
    reason_code text,
    scope text NOT NULL DEFAULT 'instance',
    confidence text NOT NULL DEFAULT 'medium',
    note text,
    reviewer_id text,
    reviewer_name text,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (review_id, finding_id)
  )`,
  "CREATE INDEX IF NOT EXISTS finding_outcomes_org_idx ON finding_outcomes (org_id)",
  "CREATE INDEX IF NOT EXISTS finding_outcomes_review_idx ON finding_outcomes (review_id)",
  "CREATE INDEX IF NOT EXISTS finding_outcomes_fingerprint_idx ON finding_outcomes (fingerprint)",
  "CREATE INDEX IF NOT EXISTS finding_outcomes_rule_idx ON finding_outcomes (rule_id)",
  `CREATE TABLE IF NOT EXISTS finding_feedback_events (
    id text PRIMARY KEY,
    org_id text,
    project_id text,
    review_id text NOT NULL,
    finding_id text NOT NULL,
    fingerprint text NOT NULL,
    rule_id text,
    event text NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    actor_id text,
    created_at timestamptz NOT NULL DEFAULT now()
  )`,
  "CREATE INDEX IF NOT EXISTS finding_feedback_events_review_idx ON finding_feedback_events (review_id)",
  "CREATE INDEX IF NOT EXISTS finding_feedback_events_fingerprint_idx ON finding_feedback_events (fingerprint)",
  `CREATE TABLE IF NOT EXISTS finding_suppressions (
    id text PRIMARY KEY,
    org_id text,
    project_id text,
    review_id text NOT NULL,
    fingerprint text NOT NULL,
    rule_id text,
    scope text NOT NULL DEFAULT 'instance',
    reason_code text,
    note text,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    invalidated_at timestamptz
  )`,
  "CREATE INDEX IF NOT EXISTS finding_suppressions_review_idx ON finding_suppressions (review_id)",
  "CREATE INDEX IF NOT EXISTS finding_suppressions_org_idx ON finding_suppressions (org_id)",
  "CREATE INDEX IF NOT EXISTS finding_suppressions_fingerprint_idx ON finding_suppressions (fingerprint)",
  "CREATE INDEX IF NOT EXISTS finding_suppressions_rule_idx ON finding_suppressions (rule_id)",
  // Findings library: one durable class per issue, one occurrence per review
  // finding. Completed reviews are never rewritten; the library learns from
  // them and reports how much of each review was covered deterministically.
  `CREATE TABLE IF NOT EXISTS finding_library (
    id text PRIMARY KEY,
    org_id text NOT NULL DEFAULT '',
    class_key text NOT NULL,
    family text NOT NULL,
    title text NOT NULL,
    severity text NOT NULL DEFAULT 'low',
    category text,
    cwe text,
    anchor text,
    entity jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'observed',
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    occurrences_count int NOT NULL DEFAULT 0,
    reviews_count int NOT NULL DEFAULT 0,
    validated_count int NOT NULL DEFAULT 0,
    ai_only boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
  )`,
  "ALTER TABLE finding_library ADD COLUMN IF NOT EXISTS description text",
  "ALTER TABLE finding_library ADD COLUMN IF NOT EXISTS impact text",
  "ALTER TABLE finding_library ADD COLUMN IF NOT EXISTS recommendation text",
  "ALTER TABLE finding_library ADD COLUMN IF NOT EXISTS owasp_category text",
  "ALTER TABLE finding_library ADD COLUMN IF NOT EXISTS owasp_title text",
  "CREATE UNIQUE INDEX IF NOT EXISTS finding_library_class_idx ON finding_library (org_id, class_key)",
  "CREATE INDEX IF NOT EXISTS finding_library_family_idx ON finding_library (family)",
  "CREATE INDEX IF NOT EXISTS finding_library_last_seen_idx ON finding_library (last_seen)",
  `CREATE TABLE IF NOT EXISTS finding_library_occurrences (
    id text PRIMARY KEY,
    library_id text NOT NULL,
    org_id text NOT NULL DEFAULT '',
    project_id text,
    review_id text NOT NULL,
    finding_id text NOT NULL,
    fingerprint text,
    provenance text NOT NULL,
    rule_id text,
    validation text NOT NULL,
    severity text NOT NULL,
    title text NOT NULL,
    path text,
    line_start int,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (review_id, finding_id)
  )`,
  "ALTER TABLE finding_library_occurrences ADD COLUMN IF NOT EXISTS owasp jsonb",
  // Snapshots keep library history useful after the originating project/review
  // is deleted. source_gone_at marks archived rows; evidence is scrubbed then.
  "ALTER TABLE finding_library_occurrences ADD COLUMN IF NOT EXISTS project_name text",
  "ALTER TABLE finding_library_occurrences ADD COLUMN IF NOT EXISTS app_name text",
  "ALTER TABLE finding_library_occurrences ADD COLUMN IF NOT EXISTS package_label text",
  "ALTER TABLE finding_library_occurrences ADD COLUMN IF NOT EXISTS source_gone_at timestamptz",
  "CREATE INDEX IF NOT EXISTS finding_library_occ_library_idx ON finding_library_occurrences (library_id)",
  "CREATE INDEX IF NOT EXISTS finding_library_occ_review_idx ON finding_library_occurrences (review_id)",
  "CREATE INDEX IF NOT EXISTS finding_library_occ_org_idx ON finding_library_occurrences (org_id)",
  "CREATE INDEX IF NOT EXISTS finding_library_occ_created_idx ON finding_library_occurrences (created_at)",
  "CREATE INDEX IF NOT EXISTS finding_library_occ_gone_idx ON finding_library_occurrences (source_gone_at)",
  `CREATE TABLE IF NOT EXISTS finding_library_detectors (
    id text PRIMARY KEY,
    org_id text NOT NULL DEFAULT '',
    library_id text NOT NULL,
    kind text NOT NULL,
    spec jsonb NOT NULL,
    title text NOT NULL,
    severity text NOT NULL DEFAULT 'medium',
    status text NOT NULL DEFAULT 'draft',
    matches int NOT NULL DEFAULT 0,
    reviews int NOT NULL DEFAULT 0,
    known int NOT NULL DEFAULT 0,
    novel int NOT NULL DEFAULT 0,
    agreement numeric,
    last_shadow_at timestamptz,
    approved_at timestamptz,
    approved_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
  )`,
  "CREATE UNIQUE INDEX IF NOT EXISTS finding_library_detectors_class_idx ON finding_library_detectors (library_id) WHERE status <> 'retired'",
  "CREATE INDEX IF NOT EXISTS finding_library_detectors_status_idx ON finding_library_detectors (status)",
];

let bridge = null;
let queryCounter = 0;
let initialized = false;
let initializing = false;

export function databaseEnabled() {
  return Boolean(config.databaseUrl);
}

function createBridge() {
  const ready = new Int32Array(new SharedArrayBuffer(4));
  const worker = new Worker(WORKER_FILE, {
    execArgv: [],
    workerData: {
      connectionString: config.databaseUrl,
      ssl: config.databaseSsl,
      sslRejectUnauthorized: config.databaseSslRejectUnauthorized,
      readyBuffer: ready.buffer,
      applicationName: "helioscan",
    },
  });
  worker.unref?.();
  const status = Atomics.wait(ready, 0, 0, 20000);
  const value = Atomics.load(ready, 0);
  if (status === "timed-out" || value !== 1) {
    try { worker.terminate(); } catch { /* ignore */ }
    throw new Error("Could not connect to PostgreSQL. Check DATABASE_URL and start the database.");
  }
  return worker;
}

export function querySync(text, params = []) {
  if (!databaseEnabled()) throw new Error("PostgreSQL is not configured.");
  if (!bridge) bridge = createBridge();
  const signal = new Int32Array(new SharedArrayBuffer(4));
  const resultFile = path.join(
    os.tmpdir(),
    `helio-scan-pg-${process.pid}-${Date.now()}-${queryCounter++}.json`,
  );
  try {
    bridge.postMessage({ text, params, resultFile, signal: signal.buffer });
    const status = Atomics.wait(signal, 0, 0, 30000);
    if (status === "timed-out") {
      throw new Error("PostgreSQL query timed out.");
    }
    const payload = JSON.parse(fs.readFileSync(resultFile, "utf8"));
    if (!payload.ok) {
      const error = new Error(payload.error || "PostgreSQL query failed.");
      error.code = payload.code || null;
      error.detail = payload.detail || null;
      throw error;
    }
    return {
      rows: payload.rows || [],
      rowCount: payload.rowCount || 0,
      command: payload.command || null,
    };
  } finally {
    try { fs.rmSync(resultFile, { force: true }); } catch { /* ignore */ }
  }
}

export function transactionSync(fn) {
  querySync("BEGIN");
  try {
    const result = fn();
    querySync("COMMIT");
    return result;
  } catch (error) {
    try { querySync("ROLLBACK"); } catch { /* ignore */ }
    throw error;
  }
}

// PostgreSQL jsonb rejects NUL code points and unpaired UTF-16 surrogates.
// Source archives can contain both inside comments, binary fixture names, and
// extracted snippets, so make every JSON write safe at the storage boundary.
function cleanJsonString(value) {
  return String(value)
    .replace(/\u0000/g, "")
    .replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "");
}

function sanitizeJsonValue(value, seen = new WeakSet()) {
  if (typeof value === "string") return cleanJsonString(value);
  if (Array.isArray(value)) return value.map((item) => sanitizeJsonValue(item, seen));
  if (value && typeof value === "object") {
    if (seen.has(value)) return null;
    seen.add(value);
    const output = {};
    for (const [key, item] of Object.entries(value)) {
      output[cleanJsonString(key)] = sanitizeJsonValue(item, seen);
    }
    seen.delete(value);
    return output;
  }
  return value;
}

export function safeJsonStringify(value) {
  return JSON.stringify(sanitizeJsonValue(value));
}

export function readStateSync(key) {
  const row = querySync("SELECT value FROM app_state WHERE key = $1", [key]).rows[0];
  return row ? row.value : null;
}

export function writeStateSync(key, value) {
  querySync(
    `INSERT INTO app_state (key, value, updated_at) VALUES ($1, $2::jsonb, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [key, safeJsonStringify(value ?? null)],
  );
  return value;
}

export function updateStateSync(key, fallback, fn) {
  return transactionSync(() => {
    const row = querySync("SELECT value FROM app_state WHERE key = $1 FOR UPDATE", [key]).rows[0];
    const current = row ? row.value : (typeof fallback === "function" ? fallback() : fallback);
    const next = fn(current);
    querySync(
      `INSERT INTO app_state (key, value, updated_at) VALUES ($1, $2::jsonb, now())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
      [key, safeJsonStringify(next ?? null)],
    );
    return next;
  });
}

function readJsonFile(name) {
  try {
    return JSON.parse(fs.readFileSync(path.join(config.dataDir, name), "utf8"));
  } catch {
    return null;
  }
}

function reviewRow(review) {
  return {
    id: String(review.id),
    orgId: review.org_id || null,
    projectId: review.project_id || null,
    status: review.status || "queued",
    createdAt: review.created_at || new Date().toISOString(),
    updatedAt: review.updated_at || review.created_at || new Date().toISOString(),
    workerId: review.worker_id || null,
    expiresAt: review.expires_at || null,
    data: safeJsonStringify(review),
  };
}

export function insertReviewSync(review) {
  const row = reviewRow(review);
  querySync(
    `INSERT INTO reviews (id, org_id, project_id, status, created_at, updated_at, worker_id, expires_at, data)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
     ON CONFLICT (id) DO UPDATE SET
       org_id = EXCLUDED.org_id,
       project_id = EXCLUDED.project_id,
       status = EXCLUDED.status,
       created_at = EXCLUDED.created_at,
       updated_at = EXCLUDED.updated_at,
       worker_id = EXCLUDED.worker_id,
       expires_at = EXCLUDED.expires_at,
       data = EXCLUDED.data`,
    [row.id, row.orgId, row.projectId, row.status, row.createdAt, row.updatedAt, row.workerId, row.expiresAt, row.data],
  );
  return review;
}

export function initDatabase() {
  if (initialized || !databaseEnabled()) return initialized;
  if (initializing) return false;
  initializing = true;
  try {
    querySync("SELECT pg_advisory_lock(727274)");
    for (const statement of SCHEMA) querySync(statement);

    const migrated = querySync("SELECT value FROM app_state WHERE key = 'storage_initialized'").rows[0];
    if (!migrated) {
      transactionSync(() => {
        const accounts = readJsonFile("accounts.json");
        if (accounts && !querySync("SELECT 1 FROM app_state WHERE key = 'accounts'").rows[0]) {
          writeStateSync("accounts", accounts);
        }
        const settings = readJsonFile("settings.json");
        if (settings && !querySync("SELECT 1 FROM app_state WHERE key = 'settings'").rows[0]) {
          writeStateSync("settings", settings);
        }
        const catalog = readJsonFile("opencode-models.json");
        if (catalog && !querySync("SELECT 1 FROM app_state WHERE key = 'model_catalog'").rows[0]) {
          writeStateSync("model_catalog", catalog);
        }
        const reviewCount = Number(querySync("SELECT count(*)::int AS count FROM reviews").rows[0]?.count || 0);
        const reviews = readJsonFile("reviews.json");
        if (reviewCount === 0 && reviews?.reviews && typeof reviews.reviews === "object") {
          for (const review of Object.values(reviews.reviews)) {
            if (review && review.id) insertReviewSync(review);
          }
        }
        writeStateSync("storage_initialized", true);
        writeStateSync("schema_version", 1);
      });
    }
    initialized = true;
    return true;
  } finally {
    try { querySync("SELECT pg_advisory_unlock(727274)"); } catch { /* ignore */ }
    initializing = false;
  }
}

export function databaseInfo() {
  return {
    enabled: databaseEnabled(),
    engine: databaseEnabled() ? "postgresql" : "json",
    initialized,
  };
}
