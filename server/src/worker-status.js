import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";

const WORKERS_DIR = path.join(config.dataDir, "workers");
const ONLINE_WINDOW_MS = 15000;
// Recovery uses a longer window so CPU-heavy synchronous work cannot cause a
// healthy worker's review to be declared abandoned.
const LIVE_WINDOW_MS = 60000;
const RETENTION_MS = 60 * 60 * 1000;

function sanitizeWorkerId(workerId) {
  return String(workerId || "")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .slice(0, 120);
}

function heartbeatPath(workerId) {
  const safe = sanitizeWorkerId(workerId);
  if (!safe) return null;
  return path.join(WORKERS_DIR, `${safe}.json`);
}

function parseHeartbeat(file) {
  try {
    const data = JSON.parse(fs.readFileSync(file, "utf8"));
    const seen = new Date(data.ts).getTime();
    if (!Number.isFinite(seen)) return null;
    const age = Date.now() - seen;
    return {
      ...data,
      online: age < ONLINE_WINDOW_MS,
      age_ms: age,
    };
  } catch {
    return null;
  }
}

export function listWorkerHeartbeats({ onlineOnly = false } = {}) {
  let files = [];
  try {
    files = fs.readdirSync(WORKERS_DIR).filter((file) => file.endsWith(".json"));
  } catch {
    return [];
  }
  const now = Date.now();
  const heartbeats = [];
  for (const file of files) {
    const fullPath = path.join(WORKERS_DIR, file);
    const heartbeat = parseHeartbeat(fullPath);
    if (!heartbeat) continue;
    if (now - new Date(heartbeat.ts).getTime() > RETENTION_MS) {
      try { fs.rmSync(fullPath, { force: true }); } catch { /* ignore */ }
      continue;
    }
    if (onlineOnly && !heartbeat.online) continue;
    heartbeats.push(heartbeat);
  }
  return heartbeats.sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
}

export function readWorkerStatus() {
  const workers = listWorkerHeartbeats({ onlineOnly: true });
  const primary = workers[0] || null;
  return {
    online: workers.length > 0,
    count: workers.length,
    worker_id: primary?.worker_id || null,
    status: primary?.status || "offline",
    active_review: primary?.active_reviews?.[0] || primary?.active_review || null,
    active_count: workers.reduce((total, worker) => total + (Number(worker.active_count) || 0), 0),
    concurrency: workers.reduce((total, worker) => total + (Number(worker.concurrency) || 0), 0) || null,
    light_concurrency: workers.reduce((total, worker) => total + (Number(worker.light_concurrency) || 0), 0) || null,
    last_seen: primary?.ts || null,
    age_ms: primary?.age_ms ?? null,
    resources: primary?.resources || null,
    workers: workers.map((worker) => ({
      worker_id: worker.worker_id || null,
      status: worker.status || "unknown",
      active_count: Number(worker.active_count) || 0,
      concurrency: Number(worker.concurrency) || 1,
      last_seen: worker.ts || null,
      age_ms: worker.age_ms,
    })),
  };
}

export function liveWorkerIds() {
  return new Set(
    listWorkerHeartbeats()
      .filter((heartbeat) => heartbeat.age_ms < LIVE_WINDOW_MS)
      .map((heartbeat) => heartbeat.worker_id)
      .filter(Boolean),
  );
}

export function writeWorkerHeartbeat(data) {
  const file = heartbeatPath(data.worker_id);
  if (!file) throw new Error("A worker_id is required for the heartbeat.");
  fs.mkdirSync(WORKERS_DIR, { recursive: true });
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify({
    ...data,
    ts: new Date().toISOString(),
  }, null, 2)}\n`, "utf8");
  fs.renameSync(temp, file);
}

export function clearWorkerHeartbeat(workerId) {
  const file = heartbeatPath(workerId);
  if (!file) return;
  try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
}
