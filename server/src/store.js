import fs from "node:fs";
import path from "node:path";
import { resolveScanSpeed, isDeterministicReview } from "./scan-speed.js";
import { paths, config } from "./config.js";
import { scrubLogText } from "./secrets/firewall.js";
import { backfillUsagePricing } from "./review/usage.js";
import { countAndroidModuleStatuses, normalizeNetworkModuleResult } from "./dynamic/android-network.js";
import { brokerBootstrap, brokerEnabled, brokerToken } from "./broker-client.js";
import { filterModuleCommands } from "./dynamic/android-modules/commands.js";
import {
  databaseEnabled,
  initDatabase,
  insertReviewSync,
  querySync,
  safeJsonStringify,
  transactionSync,
} from "./db/index.js";

const REQUIRED_FILE = paths.db;

function ensureFile() {
  fs.mkdirSync(path.dirname(REQUIRED_FILE), { recursive: true });
  if (!fs.existsSync(REQUIRED_FILE)) {
    fs.writeFileSync(REQUIRED_FILE, "{\"reviews\":{}}\n", "utf8");
  }
}

function readAll() {
  ensureFile();
  try {
    const parsed = JSON.parse(fs.readFileSync(REQUIRED_FILE, "utf8"));
    return parsed && typeof parsed === "object" && parsed.reviews ? parsed : { reviews: {} };
  } catch {
    return { reviews: {} };
  }
}

const LOCK_FILE = `${REQUIRED_FILE}.lock`;
const LOCK_STALE_MS = 30000;
const LOCK_WAIT_MS = 10000;
const sleepBuffer = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  Atomics.wait(sleepBuffer, 0, 0, ms);
}

function writeAll(data) {
  ensureFile();
  const temp = `${REQUIRED_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(data, null, 2)}\n`, "utf8");
  fs.renameSync(temp, REQUIRED_FILE);
}

const MAX_INTERRUPTIONS = 5;
// Review logs are part of the review record. 800 lines was too small for a
// full Android scan; keep a much larger tail by default. Set
// REVIEW_LOG_LIMIT=0 for no cap (not recommended for very long scans).
const REVIEW_LOG_LIMIT = Number(process.env.REVIEW_LOG_LIMIT || 20000);

function keepLogTail(logs) {
  return Number.isFinite(REVIEW_LOG_LIMIT) && REVIEW_LOG_LIMIT > 0
    ? logs.slice(-REVIEW_LOG_LIMIT)
    : logs;
}

function appendLog(review, level, message) {
  const logs = Array.isArray(review.logs) ? review.logs : [];
  logs.push({ ts: new Date().toISOString(), level, message: scrubLogText(review.id, message) });
  review.logs = keepLogTail(logs);
}

function recoverReview(review, live, now) {
  if (review.status !== "running") return review.status;
  if (live && review.worker_id && live.has(review.worker_id)) return "running";

  review.updated_at = now;
  const previousStage = review.stage || review.resume_from || "queued";

  if (review.restart_requested) {
    Object.assign(review, {
      status: "queued",
      stage: "queued",
      resume_from: null,
      restart_requested: false,
      pause_requested: false,
      cancel_requested: false,
      worker_id: null,
      started_at: null,
      completed_at: null,
      error: null,
      interrupted_count: 0,
      interrupted_at: null,
    });
    appendLog(review, "warn", "The worker stopped before the requested restart; the review was queued to run again from the upload.");
    return "queued";
  }

  if (review.pause_requested) {
    Object.assign(review, {
      status: "paused",
      stage: "paused",
      resume_from: previousStage !== "queued" ? previousStage : (review.resume_from || null),
      pause_requested: false,
      worker_id: null,
      error: null,
    });
    appendLog(review, "warn", `The worker stopped while pausing; the review is paused at ${review.resume_from || "the start"}.`);
    return "paused";
  }

  if (review.cancel_requested) {
    Object.assign(review, {
      status: "cancelled",
      stage: "cancelled",
      completed_at: now,
      worker_id: null,
      error: "Review cancelled.",
    });
    appendLog(review, "warn", "The worker stopped while cancelling this review.");
    return "cancelled";
  }

  if (review.timed_out) {
    Object.assign(review, {
      status: "failed",
      stage: "failed",
      completed_at: now,
      worker_id: null,
      error: review.error || "Review exceeded the time limit.",
    });
    appendLog(review, "error", review.error || "Review exceeded the time limit.");
    return "failed";
  }

  const count = Number(review.interrupted_count || 0) + 1;
  if (count > MAX_INTERRUPTIONS) {
    Object.assign(review, {
      status: "failed",
      stage: "failed",
      completed_at: now,
      worker_id: null,
      interrupted_count: count,
      error: `Review was interrupted ${count} times by worker restarts. Start a new review or restart this one manually.`,
    });
    appendLog(review, "error", review.error);
    return "failed";
  }

  Object.assign(review, {
    status: "queued",
    stage: "queued",
    resume_from: previousStage !== "queued" ? previousStage : (review.resume_from || null),
    worker_id: null,
    started_at: null,
    completed_at: null,
    error: null,
    interrupted_count: count,
    interrupted_at: now,
  });
  appendLog(review, "warn", `The worker stopped during this review. It was re-queued to resume from ${review.resume_from || "the beginning"}.`);
  return "queued";
}

export class JsonReviewStore {
  constructor() {
    this.data = readAll();
  }

  acquireLock() {
    const started = Date.now();
    while (true) {
      try {
        const fd = fs.openSync(LOCK_FILE, "wx");
        fs.writeFileSync(fd, `${process.pid} ${Date.now()}\n`);
        return fd;
      } catch (error) {
        if (error.code !== "EEXIST") throw error;
        try {
          const stat = fs.statSync(LOCK_FILE);
          if (Date.now() - stat.mtimeMs > LOCK_STALE_MS) {
            fs.unlinkSync(LOCK_FILE);
            continue;
          }
        } catch {
          continue;
        }
        if (Date.now() - started > LOCK_WAIT_MS) {
          throw new Error("Timed out waiting for the review store lock.");
        }
        sleepSync(10);
      }
    }
  }

  releaseLock(fd) {
    try { fs.closeSync(fd); } catch { /* ignore */ }
    try { fs.unlinkSync(LOCK_FILE); } catch { /* ignore */ }
  }

  reload() {
    this.data = readAll();
    return this.data;
  }

  mutate(fn) {
    const fd = this.acquireLock();
    try {
      this.data = readAll();
      const result = fn(this.data);
      writeAll(this.data);
      return result;
    } finally {
      this.releaseLock(fd);
    }
  }

  create(review) {
    return this.mutate((data) => {
      data.reviews[review.id] = review;
      return review;
    });
  }

  get(id) {
    this.reload();
    return this.data.reviews[id] || null;
  }

  update(id, patch) {
    return this.mutate((data) => {
      const current = data.reviews[id];
      if (!current) return null;
      const next = { ...current, ...patch, updated_at: new Date().toISOString() };
      data.reviews[id] = next;
      return next;
    });
  }

  log(id, level, message) {
    return this.mutate((data) => {
      const current = data.reviews[id];
      if (!current) return null;
      const logs = Array.isArray(current.logs) ? current.logs : [];
      logs.push({
        ts: new Date().toISOString(),
        level: String(level || "info"),
        message: scrubLogText(id, String(message || "").slice(0, 2000)),
      });
      current.logs = keepLogTail(logs);
      current.updated_at = new Date().toISOString();
      return current;
    });
  }

  delete(id) {
    return this.mutate((data) => {
      if (!data.reviews[id]) return false;
      delete data.reviews[id];
      return true;
    });
  }

  list() {
    this.reload();
    return Object.values(this.data.reviews);
  }

  queueStats() {
    const reviews = this.list();
    return {
      active: reviews.filter((review) => review.status === "running").length,
      pending: reviews.filter((review) => review.status === "queued").length,
    };
  }

  claimNextReview(workerId, { lightOnly = false, exclude = [] } = {}) {
    return this.mutate((data) => {
      const skip = new Set(exclude.map(String));
      const queued = Object.values(data.reviews)
        .filter((review) => review.status === "queued"
          && !skip.has(String(review.id))
          && (!lightOnly || isDeterministicReview(review)))
        .sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
      const review = queued[0];
      if (!review) return null;
      review.status = "running";
      review.stage = "extracting";
      review.worker_id = workerId || null;
      review.started_at = review.started_at || new Date().toISOString();
      review.updated_at = new Date().toISOString();
      return review.id;
    });
  }

  countForOrg(orgId, sinceIso = null) {
    if (!orgId) return 0;
    return this.list().filter((review) => (
      review.org_id === orgId
      && review.status !== "draft"
      && (!sinceIso || String(review.created_at) >= sinceIso)
    )).length;
  }

  recover(liveWorkerIds = null) {
    const live = liveWorkerIds ? new Set(liveWorkerIds) : null;
    return this.mutate((data) => {
      const queued = [];
      const now = new Date().toISOString();
      for (const review of Object.values(data.reviews)) {
        const status = recoverReview(review, live, now);
        if (status === "queued") queued.push(review.id);
      }
      return queued;
    });
  }

  expired() {
    const now = Date.now();
    return this.list().filter((review) => {
      if (!review.expires_at) return false;
      return new Date(review.expires_at).getTime() < now;
    });
  }
}

export class PgReviewStore {
  constructor() {
    initDatabase();
  }

  writeRow(review) {
    querySync(
      `UPDATE reviews SET
         org_id = $2,
         project_id = $3,
         status = $4,
         updated_at = $5,
         worker_id = $6,
         expires_at = $7,
         data = $8::jsonb
       WHERE id = $1`,
      [
        String(review.id),
        review.org_id || null,
        review.project_id || null,
        review.status || "queued",
        review.updated_at || new Date().toISOString(),
        review.worker_id || null,
        review.expires_at || null,
        safeJsonStringify(review),
      ],
    );
  }

  reload() {
    return this.list();
  }

  create(review) {
    return insertReviewSync(review);
  }

  get(id) {
    const row = querySync("SELECT id, data FROM reviews WHERE id = $1", [String(id)]).rows[0];
    // The id column is authoritative. A malformed data payload must never be
    // able to claim or update a different review.
    return row ? { ...row.data, id: String(row.id) } : null;
  }

  mutateReview(id, fn) {
    return transactionSync(() => {
      const row = querySync("SELECT id, data FROM reviews WHERE id = $1 FOR UPDATE", [String(id)]).rows[0];
      if (!row) return null;
      const next = fn({ ...row.data, id: String(row.id) });
      if (!next) return null;
      this.writeRow(next);
      return next;
    });
  }

  update(id, patch) {
    return this.mutateReview(id, (current) => ({
      ...current,
      ...patch,
      updated_at: new Date().toISOString(),
    }));
  }

  log(id, level, message) {
    return this.mutateReview(id, (current) => {
      const logs = Array.isArray(current.logs) ? current.logs : [];
      logs.push({
        ts: new Date().toISOString(),
        level: String(level || "info"),
        message: scrubLogText(id, String(message || "").slice(0, 2000)),
      });
      current.logs = keepLogTail(logs);
      current.updated_at = new Date().toISOString();
      return current;
    });
  }

  delete(id) {
    const result = querySync("DELETE FROM reviews WHERE id = $1", [String(id)]);
    return result.rowCount > 0;
  }

  list() {
    return querySync("SELECT id, data FROM reviews").rows.map((row) => ({ ...row.data, id: String(row.id) }));
  }

  queueStats() {
    const row = querySync(
      `SELECT
         count(*) FILTER (WHERE status = 'running')::int AS active,
         count(*) FILTER (WHERE status = 'queued')::int AS pending
       FROM reviews`,
    ).rows[0];
    return {
      active: Number(row?.active || 0),
      pending: Number(row?.pending || 0),
    };
  }

  claimNextReview(workerId, { lightOnly = false, exclude = [] } = {}) {
    return transactionSync(() => {
      const row = querySync(
        `SELECT id, data FROM reviews
         WHERE status = 'queued'
           AND NOT (id = ANY($2::text[]))
           AND ($1 = false OR data->>'scan_speed' = 'turbo' OR data->>'review_mode_override' = 'deterministic')
         ORDER BY created_at ASC
         LIMIT 1
         FOR UPDATE SKIP LOCKED`,
        [Boolean(lightOnly), exclude.map(String)],
      ).rows[0];
      if (!row) return null;
      const now = new Date().toISOString();
      const next = {
        ...row.data,
        id: String(row.id),
        status: "running",
        stage: "extracting",
        worker_id: workerId || null,
        started_at: row.data.started_at || now,
        updated_at: now,
      };
      this.writeRow(next);
      return next.id;
    });
  }

  countForOrg(orgId, sinceIso = null) {
    if (!orgId) return 0;
    const row = sinceIso
      ? querySync(
        "SELECT count(*)::int AS count FROM reviews WHERE org_id = $1 AND status <> 'draft' AND created_at >= $2",
        [orgId, sinceIso],
      ).rows[0]
      : querySync(
        "SELECT count(*)::int AS count FROM reviews WHERE org_id = $1 AND status <> 'draft'",
        [orgId],
      ).rows[0];
    return Number(row?.count || 0);
  }

  recover(liveWorkerIds = null) {
    const live = liveWorkerIds ? new Set(liveWorkerIds) : null;
    return transactionSync(() => {
      const running = querySync(
        "SELECT id, worker_id, data FROM reviews WHERE status = 'running' FOR UPDATE",
      ).rows;
      const now = new Date().toISOString();
      for (const row of running) {
        const review = row.data;
        const status = recoverReview(review, live, now);
        if (status !== "running") this.writeRow(review);
      }
      return querySync("SELECT id FROM reviews WHERE status = 'queued' ORDER BY created_at ASC")
        .rows.map((row) => row.id);
    });
  }

  expired() {
    return querySync(
      "SELECT data FROM reviews WHERE expires_at IS NOT NULL AND expires_at < now()",
    ).rows.map((row) => row.data);
  }
}

function dedupeFindingLogs(logs) {
  const seen = new Set();
  return logs.filter((entry) => {
    if (!entry || entry.level !== "finding") return true;
    const message = String(entry.message || "");
    if (!/^Android finding \[/i.test(message)) return true;
    const key = message.replace(/^Android finding \[[^\]]+\]\s+\S+\s+—\s+/, "");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function publicReview(review) {
  if (!review) return null;
  let usage = review.usage || null;
  const logs = Array.isArray(review.logs) ? review.logs : [];
  // Old scans could be confirmed by device connectivity checks. Normalize the
  // network module for display without rewriting the stored review.
  const androidModules = Array.isArray(review.android_scan?.modules)
    ? (() => {
        const raw = review.android_scan.modules;
        // Historical scans stored runner-wide progress in every module. Scope
        // command history on read so a library-loading module cannot display a
        // database dump from storage_deep.
        const known = new Set(raw.map((module) => String(module?.base_id || module?.id || "")));
        return raw.map((module) => normalizeNetworkModuleResult({
          ...module,
          commands: Array.isArray(module?.commands)
            ? filterModuleCommands(module.base_id || module.id, module.commands, known)
            : module?.commands,
        }));
      })()
    : null;
  const androidScan = review.android_scan
    ? {
        ...review.android_scan,
        ...(androidModules ? {
          modules: androidModules,
          counts: countAndroidModuleStatuses(androidModules),
        } : {}),
      }
    : null;
  return {
    id: review.id,
    status: review.status,
    stage: review.stage,
    filename: review.filename || null,
    size_bytes: review.size_bytes || 0,
    repo_url: review.repo_url || null,
    repo_provider: review.repo_provider || null,
    repo_branch: review.repo_branch || null,
    project: review.project || null,
    project_id: review.project_id || null,
    org_id: review.org_id || null,
    created_by: review.created_by || null,
    created_by_name: review.created_by_name || null,
    stack: review.stack || null,
    enrich: review.enrich !== false,
    dynamic: review.dynamic || null,
    dynamic_ready: Boolean(review.dynamic_path),
    android_scan: androidScan,
    web_scan: review.web_scan || null,
    run_history: Array.isArray(review.run_history) ? review.run_history : [],
    partial: review.partial || {},
    counts: review.counts || null,
    findings_preview: Array.isArray(review.findings_preview) ? review.findings_preview.slice(0, 12) : [],
    attack_paths: Array.isArray(review.attack_paths) ? review.attack_paths.slice(0, 30) : [],
    attack_paths_graph: review.attack_paths_graph || null,
    attack_paths_model: review.attack_paths_model || null,
    attack_paths_warning: review.attack_paths_warning || null,
    attack_paths_generated_at: review.attack_paths_generated_at || null,
    logs: dedupeFindingLogs(logs).slice(-config.reviewLogLimit),
    report_ready: review.status === "completed" && Boolean(review.report_path),
    patches_ready: Boolean(review.patches_path),
    pocs_ready: Boolean(review.pocs_path),
    vault_secret_count: Number(review.vault_secret_count) || 0,
    created_at: review.created_at,
    started_at: review.started_at || null,
    completed_at: review.completed_at || null,
    hide_results: Boolean(review.hide_results),
    error: review.error || null,
    expires_at: review.expires_at || null,
    cancel_requested: Boolean(review.cancel_requested),
    pause_requested: Boolean(review.pause_requested),
    restart_requested: Boolean(review.restart_requested),
    resume_from: review.resume_from || null,
    interrupted_at: review.interrupted_at || null,
    interrupted_count: review.interrupted_count || 0,
    context_note: review.context_note || null,
    false_positive_count: review.false_positive_count || 0,
    report_updated_at: review.report_updated_at || null,
    scan_speed: review.scan_speed || null,
    scan_speed_label: review.scan_speed ? resolveScanSpeed(review.scan_speed).label : null,
    ai_only: Boolean(review.ai_only),
    ai_secret_access: Boolean(review.ai_secret_access),
    review_mode: review.review_mode || null,
    review_mode_requested: review.review_mode_requested || null,
    review_mode_override: review.review_mode_override || null,
    demo: Boolean(review.demo),
    review_model: review.review_model || null,
    review_provider: review.review_provider || null,
    ai_provider: review.ai_provider || null,
    ai_model: review.ai_model || null,
    llm_error: review.llm_error || null,
    review_degraded: Boolean(review.review_degraded),
    review_degraded_reason: review.review_degraded_reason || null,
    usage: backfillUsagePricing(usage, {
      provider: review.ai_run_provider || review.ai_provider || "",
    }),
    app_name: review.app_name || null,
    client: review.client || null,
    start_date: review.start_date || null,
    due_date: review.due_date || null,
    engagement_notes: review.engagement_notes || null,
    metadata_updated_at: review.metadata_updated_at || null,
    companion_source_path: review.companion_source_path || null,
    companion_source_mode: review.companion_source_mode || null,
    mapping_path: review.mapping_path || null,
    mapping_format: review.mapping_format || null,
    mapping_entries: Number(review.mapping_entries) || 0,
    mapping_file_name: review.mapping_file_name || null,
    source_sha256: review.source_sha256 || null,
    artifact_sha256: review.artifact_sha256 || null,
    source_hash_algorithm: review.source_hash_algorithm || null,
    source_file_count: Number(review.source_file_count) || 0,
    source_hashed_at: review.source_hashed_at || null,
    source_compare: review.source_compare || null,
    facts_reused_from_review_id: review.facts_reused_from_review_id || null,
    facts_reused_at: review.facts_reused_at || null,
    facts_reused_sha256: review.facts_reused_sha256 || null,
    facts_reused_steps: Array.isArray(review.facts_reused_steps) ? review.facts_reused_steps : [],
  };
}

function projectNameFromFilename(filename) {
  const name = String(filename || "repository").replace(/\.(zip|tar|tar\.gz|tgz|apk|aab|apks|xapk|apkm|ipa)$/i, "").trim();
  return name || "repository";
}

function summaryFindingCounts(review) {
  // The review document counts are authoritative. They are produced after
  // consolidation, false-positive disposition, and acceptance filtering, and
  // are the same counts the review page shows. Recomputing from live/preview
  // findings double-counts the same finding across scan lanes.
  if (review.counts && ["critical", "high", "medium", "low"].some((key) => Number.isFinite(Number(review.counts[key])))) {
    const counts = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    for (const key of ["critical", "high", "medium", "low"]) {
      counts[key] = Number(review.counts[key]) || 0;
      counts.total += counts[key];
    }
    return counts;
  }

  const counts = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
  const seen = new Set();
  const add = (finding) => {
    if (!finding || finding.false_positive || finding.status === "accepted") return;
    const location = `${finding.title || ""}|${finding.evidence?.[0]?.path || ""}|${finding.evidence?.[0]?.line_start || ""}`;
    const key = finding.id ? `id:${finding.id}` : `loc:${location}`;
    if (seen.has(key) || seen.has(`loc:${location}`)) return;
    seen.add(key);
    seen.add(`loc:${location}`);
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
    counts.total += 1;
  };
  for (const finding of Array.isArray(review.partial?.live_findings) ? review.partial.live_findings : []) add(finding);
  for (const finding of Array.isArray(review.findings_preview) ? review.findings_preview : []) add(finding);
  for (const module of Array.isArray(review.android_scan?.modules) ? review.android_scan.modules : []) {
    for (const finding of Array.isArray(module?.findings) ? module.findings : []) add(finding);
  }
  for (const module of Array.isArray(review.web_scan?.modules) ? review.web_scan.modules : []) {
    for (const finding of Array.isArray(module?.findings) ? module.findings : []) add(finding);
  }
  return counts;
}

export function publicSummary(review) {
  const item = publicReview(review);
  if (!item) return null;
  item.finding_counts = summaryFindingCounts(review);
  delete item.logs;
  delete item.findings_preview;
  delete item.partial;
  delete item.dynamic;
  delete item.run_history;
  // Keep list/dashboard payloads small. The full review endpoint still returns
  // attack-path data for the review workspace; summaries only need status and
  // counts. Carrying the full graph/paths in every 5s/10s poll made the UI
  // sluggish on reviews with large attack-path graphs.
  delete item.attack_paths;
  delete item.attack_paths_graph;
  delete item.attack_paths_model;
  if (item.android_scan) {
    const scan = item.android_scan;
    item.android_scan = {
      status: scan.status,
      started_at: scan.started_at || null,
      completed_at: scan.completed_at || null,
      counts: scan.counts || null,
      allow_state_changing: Boolean(scan.allow_state_changing),
      error: scan.error || null,
    };
  }
  return item;
}

export function newReviewRecord({ id, filename, sizeBytes, projectId = null, orgId = null, createdBy = null, createdByName = null }) {
  const now = new Date().toISOString();
  return {
    id,
    project: projectNameFromFilename(filename),
    project_id: projectId,
    org_id: orgId,
    created_by: createdBy,
    created_by_name: createdByName,
    status: "queued",
    scan_speed: "fast",
    ai_only: false,
    enrich: true,
    dynamic: null,
    android_scan: null,
    web_scan: null,
    run_history: [],
    partial: {},
    stage: "queued",
    pause_requested: false,
    restart_requested: false,
    timeout_fallback: false,
    resume_from: null,
    interrupted_at: null,
    interrupted_count: 0,
    context_note: null,
    false_positive_count: 0,
    report_updated_at: null,
    review_mode: null,
    review_mode_requested: null,
    review_mode_override: null,
    review_model: null,
    ai_provider: null,
    ai_model: null,
    llm_error: null,
    review_degraded: false,
    review_degraded_reason: null,
    usage: {
      calls: 0,
      prompt_tokens: 0,
      completion_tokens: 0,
      total_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      unpriced_calls: 0,
      unpriced_tokens: 0,
      cost_usd: 0,
      cost_estimated: false,
      models: {},
    },
    app_name: null,
    client: null,
    start_date: null,
    due_date: null,
    engagement_notes: null,
    metadata_updated_at: null,
    filename: filename || null,
    size_bytes: sizeBytes || 0,
    repo_url: null,
    repo_provider: null,
    repo_branch: null,
    stack: null,
    counts: null,
    findings_preview: [],
    logs: [],
    error: null,
    cancel_requested: false,
    created_at: now,
    updated_at: now,
    started_at: null,
    completed_at: null,
    expires_at: new Date(Date.now() + config.reportTtlMs).toISOString(),
    report_path: null,
    findings_path: null,
    patches_path: null,
    pocs_path: null,
    dynamic_path: null,
    source_sha256: null,
    artifact_sha256: null,
    source_hash_algorithm: null,
    source_file_count: 0,
    source_hashed_at: null,
    source_compare: null,
    facts_reused_from_review_id: null,
    facts_reused_at: null,
    facts_reused_sha256: null,
    facts_reused_steps: [],
  };
}

export class BrokerReviewStore {
  constructor() {
    const bootstrap = brokerBootstrap();
    this.reviewId = String(bootstrap?.review?.id || process.env.REVIEW_ID || "");
    if (!this.reviewId) throw new Error("Broker review bootstrap is missing the review id.");
    this.state = bootstrap.review ? { ...bootstrap.review } : { id: this.reviewId };
    this.pending = Promise.resolve();
    this.baseUrl = String(process.env.REVIEW_BROKER_URL || "").trim().replace(/\/+$/, "");
    this.token = brokerToken();
  }

  endpoint(suffix) {
    return `${this.baseUrl}/v1/reviews/${encodeURIComponent(this.reviewId)}${suffix}`;
  }

  enqueue(suffix, payload) {
    const url = this.endpoint(suffix);
    const body = JSON.stringify(payload);
    const token = this.token;
    this.pending = this.pending
      .then(async () => {
        const response = await fetch(url, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body,
        });
        if (!response.ok) {
          const detail = await response.text().catch(() => "");
          throw new Error(`Broker store ${suffix} failed with HTTP ${response.status}: ${detail.slice(0, 240)}`);
        }
      })
      .catch((error) => {
        console.error(`[broker-store] ${this.reviewId}: ${error?.message || error}`);
      });
    return this.pending;
  }

  get(id) {
    if (String(id) !== this.reviewId) return null;
    return this.state ? structuredClone(this.state) : null;
  }

  update(id, patch) {
    if (String(id) !== this.reviewId) return null;
    const next = { ...this.state, ...(patch && typeof patch === "object" ? patch : {}), updated_at: new Date().toISOString() };
    this.state = next;
    const cleanPatch = {};
    for (const [key, value] of Object.entries(patch && typeof patch === "object" ? patch : {})) {
      // Control fields are owned by the orchestrator/API, never the runner.
      if (["cancel_requested", "pause_requested", "restart_requested", "worker_id", "org_id", "project_id", "created_by", "id"].includes(key)) continue;
      cleanPatch[key] = value;
    }
    this.enqueue("/update", { patch: cleanPatch });
    return structuredClone(next);
  }

  log(id, level, message) {
    if (String(id) !== this.reviewId) return null;
    const entry = {
      ts: new Date().toISOString(),
      level: String(level || "info"),
      message: scrubLogText(this.reviewId, String(message || "").slice(0, 2000)),
    };
    const logs = Array.isArray(this.state.logs) ? [...this.state.logs, entry] : [entry];
    this.state = { ...this.state, logs, updated_at: entry.ts };
    this.enqueue("/log", { level: entry.level, message: entry.message });
    return structuredClone(this.state);
  }

  async flush() {
    try { await this.pending; } catch { /* logged above */ }
  }

  list() {
    return this.state ? [structuredClone(this.state)] : [];
  }
}

export const store = brokerEnabled()
  ? new BrokerReviewStore()
  : databaseEnabled()
    ? new PgReviewStore()
    : new JsonReviewStore();
