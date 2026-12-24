import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { reviewDir } from "../config.js";

// Dynamic runs are snapshotted to disk before a new run replaces them. The
// review record only keeps a small index so polling the review stays cheap.
export const RUN_HISTORY_LIMIT = 30;

export const RUN_TYPES = {
  dynamic: { label: "Dynamic verification" },
  android_scan: { label: "Android scan" },
  web_scan: { label: "Web scan" },
};

function historyDir(id) {
  return path.join(reviewDir(id), "run-history");
}

function historyFile(id, runId) {
  return path.join(historyDir(id), `${runId}.json`);
}

function safeRunId(runId) {
  const value = String(runId || "").trim();
  return /^[a-z0-9][a-z0-9_-]{5,120}$/i.test(value) ? value : null;
}

function terminal(run) {
  if (!run) return false;
  if (run.cancel_requested || run.restart_requested) return true;
  return !["queued", "running"].includes(String(run.status || ""));
}

function countModules(run) {
  if (Array.isArray(run?.modules)) return run.modules.length;
  if (Array.isArray(run?.results)) return run.results.length;
  return 0;
}

function countFindings(run) {
  if (Number(run?.counts?.confirmed)) return Number(run.counts.confirmed);
  if (!Array.isArray(run?.modules)) return 0;
  return run.modules.reduce((total, module) => total + (Array.isArray(module?.findings) ? module.findings.length : 0), 0);
}

function summaryFor({ id, type, run, archivedAt, sizeBytes = 0 }) {
  const meta = RUN_TYPES[type] || { label: type };
  return {
    id,
    type,
    type_label: meta.label,
    label: String(run?.label || meta.label),
    status: run?.cancel_requested || run?.restart_requested ? "cancelled" : (run?.status || "unknown"),
    target: run?.target || null,
    started_at: run?.started_at || null,
    completed_at: run?.completed_at || null,
    archived_at: archivedAt,
    counts: run?.counts || null,
    module_count: countModules(run),
    finding_count: countFindings(run),
    size_bytes: sizeBytes,
  };
}

export function listRunHistory(review) {
  const entries = Array.isArray(review?.run_history) ? review.run_history : [];
  return entries
    .filter((entry) => entry && entry.id && RUN_TYPES[entry.type])
    .filter((entry) => fs.existsSync(historyFile(review.id, entry.id)))
    .sort((a, b) => String(b.archived_at || "").localeCompare(String(a.archived_at || "")));
}

export function archiveRun({ store, review, type }) {
  if (!review?.id || !RUN_TYPES[type]) return null;
  const run = review[type];
  if (!run || !terminal(run)) return null;
  const id = `${type}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  const archivedAt = new Date().toISOString();
  const snapshot = {
    version: 1,
    id,
    type,
    type_label: RUN_TYPES[type].label,
    archived_at: archivedAt,
    source: {
      review_id: review.id,
      project: review.project || null,
      app_name: review.app_name || null,
      filename: review.filename || null,
    },
    run,
  };
  const dir = historyDir(review.id);
  fs.mkdirSync(dir, { recursive: true });
  const file = historyFile(review.id, id);
  const temp = `${file}.${process.pid}.tmp`;
  const text = `${JSON.stringify(snapshot, null, 2)}\n`;
  fs.writeFileSync(temp, text, "utf8");
  fs.renameSync(temp, file);
  const existing = Array.isArray(review.run_history) ? review.run_history : [];
  const entry = summaryFor({ id, type, run, archivedAt, sizeBytes: Buffer.byteLength(text) });
  const next = [entry, ...existing.filter((item) => item?.id !== id)].slice(0, RUN_HISTORY_LIMIT);
  const kept = new Set(next.map((item) => item.id));
  for (const item of existing) {
    if (!item?.id || kept.has(item.id)) continue;
    try { fs.rmSync(historyFile(review.id, item.id), { force: true }); } catch { /* best effort */ }
  }
  store.update(review.id, { run_history: next });
  return entry;
}

export function readRunHistory(review, runId) {
  const id = safeRunId(runId);
  if (!id) return null;
  const entries = Array.isArray(review?.run_history) ? review.run_history : [];
  if (!entries.some((entry) => entry?.id === id)) return null;
  const file = historyFile(review.id, id);
  const resolved = path.resolve(file);
  const root = path.resolve(historyDir(review.id));
  if (!resolved.startsWith(`${root}${path.sep}`) || !fs.existsSync(resolved)) return null;
  try {
    return JSON.parse(fs.readFileSync(resolved, "utf8"));
  } catch {
    return null;
  }
}

export function deleteRunHistory({ store, review, runId }) {
  const id = safeRunId(runId);
  if (!id) return null;
  const entries = Array.isArray(review?.run_history) ? review.run_history : [];
  const entry = entries.find((item) => item?.id === id) || null;
  if (!entry) return null;
  try { fs.rmSync(historyFile(review.id, id), { force: true }); } catch { /* best effort */ }
  store.update(review.id, { run_history: entries.filter((item) => item?.id !== id) });
  return entry;
}

export function clearRunHistory({ store, review }) {
  const entries = Array.isArray(review?.run_history) ? review.run_history : [];
  const dir = historyDir(review.id);
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
  if (entries.length) store.update(review.id, { run_history: [] });
  return entries.length;
}
