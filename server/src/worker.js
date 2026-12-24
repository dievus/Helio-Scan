import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { prepareReusableFacts } from "./review/source-reuse.js";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { config, reviewDir, workspaceDir } from "./config.js";
import { getResourceSettings } from "./settings.js";
import { store } from "./store.js";
import { legacyScanSpeed } from "./scan-speed.js";
import {
  clearWorkerHeartbeat,
  liveWorkerIds,
  writeWorkerHeartbeat,
} from "./worker-status.js";
import { consumeModelRefreshRequest, refreshModelCatalog } from "./model-catalog.js";
import { databaseInfo } from "./db/index.js";
import { rehydrateReviewCapability, revokeReviewCapability, startReviewBroker } from "./review-broker.js";
import { highlightVaultMarkersAnsi } from "./present/vault-marker.js";
import {
  dockerRunnerEnabled,
  getContainer,
  launchReviewContainer,
  listManagedContainers,
  pingDocker,
  removeContainer,
  stopContainer,
  streamContainerLogs,
} from "./runners/docker.js";

const REVIEW_EXEC = fileURLToPath(new URL("./review-exec.js", import.meta.url));
const workerId = String(process.env.WORKER_ID || "").trim()
  || `${os.hostname()}-${process.pid}-${crypto.randomBytes(3).toString("hex")}`;
function workerLimits() {
  const resources = getResourceSettings();
  return {
    concurrency: Math.min(Math.max(1, Math.trunc(Number(resources.review_concurrency)) || 1), 32),
    lightConcurrency: Math.min(Math.max(1, Math.trunc(Number(resources.review_light_concurrency)) || 1), 16),
  };
}

let { concurrency, lightConcurrency } = workerLimits();
const RECOVERY_INTERVAL_MS = 30 * 1000;
const CATALOG_CHECK_MS = 60 * 1000;
const DOCKER_MODE = dockerRunnerEnabled();

// id -> { kind, child|container, done, killed, timedOut, requeue, closed, mode }
const active = new Map();
let stopping = false;
let lastRecovery = 0;
let lastCatalogCheck = 0;

function heartbeat(status = active.size ? "busy" : "idle") {
  try {
    const memory = process.memoryUsage();
    writeWorkerHeartbeat({
      worker_id: workerId,
      hostname: os.hostname(),
      pid: process.pid,
      status,
      concurrency,
      light_concurrency: lightConcurrency,
      runner: DOCKER_MODE ? "docker" : "process",
      active_count: active.size,
      active_reviews: [...active.keys()],
      resources: {
        rss_mb: Math.round(memory.rss / (1024 * 1024)),
        heap_used_mb: Math.round(memory.heapUsed / (1024 * 1024)),
        uptime_seconds: Math.round(process.uptime()),
        loadavg: os.loadavg().map((value) => Math.round(value * 100) / 100),
        total_mem_mb: Math.round(os.totalmem() / (1024 * 1024)),
        free_mem_mb: Math.round(os.freemem() / (1024 * 1024)),
      },
    });
  } catch (error) {
    console.error(`[worker] heartbeat failed: ${error?.message || error}`);
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function cleanupReviewFiles(id, { uploads = false } = {}) {
  try { fs.rmSync(workspaceDir(id), { recursive: true, force: true }); } catch { /* ignore */ }
  if (!uploads) return;
  try { fs.rmSync(path.join(reviewDir(id), "upload"), { recursive: true, force: true }); } catch { /* ignore */ }
  try { fs.rmSync(path.join(reviewDir(id), "upload.zip"), { force: true }); } catch { /* ignore */ }
}

function recoverAbandoned({ verbose = false } = {}) {
  lastRecovery = Date.now();
  const queued = store.recover(liveWorkerIds());
  if (verbose && queued.length) {
    console.log(`[worker] ${queued.length} review(s) already queued`);
  }
  return queued;
}

function signalChild(entry, signal) {
  try {
    process.kill(-entry.child.pid, signal);
    return true;
  } catch {
    try {
      entry.child.kill(signal);
      return true;
    } catch {
      return false;
    }
  }
}

function signalEntry(entry, signal) {
  if (entry.kind === "docker") {
    if (!entry.container) return;
    stopContainer(entry.container, { signal }).catch((error) => {
      console.error(`[worker] ${entry.id}: could not stop scan container: ${error?.message || error}`);
    });
    return;
  }
  signalChild(entry, signal);
}

function stopReview(id, { timeout = false, mode = "cancel" } = {}) {
  const entry = active.get(id);
  if (!entry || entry.killed) return;
  const current = store.get(id);
  if (!current || !["queued", "running"].includes(current.status)) return;
  entry.killed = true;
  entry.timedOut = timeout;
  entry.mode = timeout ? "timeout" : mode;

  const now = new Date().toISOString();
  const previousStage = current.stage && !["queued", "pausing", "restarting"].includes(current.stage)
    ? current.stage
    : (current.resume_from || null);

  if (timeout) {
    const limitMs = entry.timeoutMs || config.reviewTimeoutMs;
    const message = current.error || `Review exceeded the ${Math.round(limitMs / 60000)} minute limit.`;
    if (current.timeout_fallback) {
      store.update(id, {
        status: "failed",
        stage: "failed",
        timed_out: true,
        cancel_requested: true,
        completed_at: now,
        worker_id: null,
        error: "Review could not complete within the extended time budget.",
      });
      store.log(id, "error", "Review could not complete within the extended time budget.");
    } else {
      // The AI pass used the wall-clock budget. Re-run the same source with
      // deterministic findings and enrichment so the review still produces a
      // report instead of failing on a timeout.
      store.update(id, {
        status: "queued",
        stage: "queued",
        resume_from: null,
        partial: {},
        stack: null,
        counts: null,
        findings_preview: [],
        report_path: null,
        findings_path: null,
        patches_path: null,
        pocs_path: null,
        dynamic_path: null,
        timeout_fallback: true,
        timed_out: false,
        cancel_requested: false,
        worker_id: null,
        started_at: null,
        completed_at: null,
        error: null,
      });
      store.log(id, "warn", `${message} Re-running with deterministic findings and enrichment so the review still completes.`);
    }
  } else if (mode === "pause") {
    store.update(id, {
      status: "paused",
      stage: "paused",
      resume_from: previousStage,
      pause_requested: false,
      worker_id: null,
      completed_at: null,
      error: null,
    });
    store.log(id, "warn", `Review paused at ${previousStage || "the start"}; resume will continue from the checkpoint.`);
  } else if (mode === "restart") {
    store.update(id, {
      status: "queued",
      stage: "queued",
      resume_from: null,
      partial: {},
      stack: null,
      counts: null,
      findings_preview: [],
      report_path: null,
      findings_path: null,
      patches_path: null,
      pocs_path: null,
      dynamic_path: null,
      restart_requested: false,
      pause_requested: false,
      cancel_requested: false,
      worker_id: null,
      started_at: null,
      completed_at: null,
      interrupted_count: 0,
      error: null,
    });
    store.log(id, "warn", "Review restarted from the original upload.");
  } else {
    store.update(id, {
      status: "cancelled",
      stage: "cancelled",
      completed_at: now,
      cancel_requested: true,
      worker_id: null,
      error: "Review cancelled.",
    });
    store.log(id, "warn", "Review cancelled by the user; the active review process was stopped immediately.");
  }

  signalEntry(entry, "SIGTERM");
  entry.killTimer = setTimeout(() => {
    if (active.has(id)) signalEntry(entry, "SIGKILL");
  }, 3000);
  entry.killTimer.unref?.();
}

function createEntry(id, extra = {}) {
  const review = store.get(id);
  const speed = legacyScanSpeed(review || {});
  const timeoutMs = Number(speed.wallClockMs) || config.reviewTimeoutMs;
  const entry = {
    id,
    killed: false,
    timedOut: false,
    requeue: false,
    closed: false,
    killTimer: null,
    timeout: null,
    timeoutMs,
    mode: null,
    finish: null,
    ...extra,
  };
  entry.done = new Promise((resolve) => { entry.finish = resolve; });
  entry.timeout = setTimeout(() => stopReview(id, { timeout: true }), timeoutMs);
  entry.timeout.unref?.();
  active.set(id, entry);
  heartbeat("busy");
  return entry;
}

async function finishEntry(entry, { code = null, signal = null, error = null } = {}) {
  if (entry.closed) return;
  entry.closed = true;
  clearTimeout(entry.timeout);
  if (entry.killTimer) clearTimeout(entry.killTimer);

  const id = entry.id;
  const current = store.get(id);
  if (entry.requeue) {
    // The worker is shutting down; shutdown() puts this review back in the queue.
  } else if (entry.killed) {
    if (entry.mode === "pause") {
      if (current && ["running", "pausing"].includes(current.status)) {
        store.update(id, {
          status: "paused",
          stage: "paused",
          resume_from: current.resume_from || current.stage || null,
          pause_requested: false,
          worker_id: null,
          completed_at: null,
          error: null,
        });
      }
    } else if (entry.mode === "restart") {
      if (current && ["running", "restarting"].includes(current.status)) {
        store.update(id, {
          status: "queued",
          stage: "queued",
          resume_from: null,
          restart_requested: false,
          pause_requested: false,
          cancel_requested: false,
          worker_id: null,
          started_at: null,
          completed_at: null,
          interrupted_count: 0,
          error: null,
        });
      }
    } else if (entry.timedOut) {
      if (current && ["running", "pausing", "restarting"].includes(current.status)) {
        store.update(id, {
          status: "failed",
          stage: "failed",
          completed_at: new Date().toISOString(),
          timed_out: true,
          error: current.error || "Review exceeded the time limit.",
        });
      }
      cleanupReviewFiles(id);
    } else {
      if (current && ["running", "cancelling"].includes(current.status)) {
        store.update(id, {
          status: "cancelled",
          stage: "cancelled",
          completed_at: new Date().toISOString(),
          error: "Review cancelled.",
        });
      }
      cleanupReviewFiles(id, { uploads: false });
    }
  } else if (current && ["queued", "running"].includes(current.status)) {
    const detail = error
      ? `Review process failed: ${String(error?.message || error).slice(0, 2000)}`
      : `Review process exited with code ${code}${signal ? ` (${signal})` : ""}.`;
    store.update(id, {
      status: "failed",
      stage: "failed",
      completed_at: new Date().toISOString(),
      error: detail,
    });
    store.log(id, "error", detail);
    cleanupReviewFiles(id);
  }

  if (entry.kind === "docker" && entry.container) {
    await removeContainer(entry.container);
  }
  if (entry.kind === "docker") revokeReviewCapability(id);
  active.delete(id);
  entry.finish();
  heartbeat();
}

function startProcessReview(id) {
  const child = spawn(process.execPath, [REVIEW_EXEC, id], {
    cwd: process.cwd(),
    env: { ...process.env, REVIEW_ID: id },
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const entry = createEntry(id, { kind: "process", child });

  const prefix = `[review ${id.slice(0, 8)}]`;
  child.stdout.on("data", (chunk) => {
    for (const line of chunk.toString("utf8").split(/\r?\n/)) {
      if (line.trim()) console.log(`${prefix} ${highlightVaultMarkersAnsi(line, { tty: Boolean(process.stdout.isTTY) })}`);
    }
  });
  child.stderr.on("data", (chunk) => {
    for (const line of chunk.toString("utf8").split(/\r?\n/)) {
      if (line.trim()) console.error(`${prefix} ${highlightVaultMarkersAnsi(line, { tty: Boolean(process.stderr.isTTY) })}`);
    }
  });

  child.on("error", (error) => finishEntry(entry, { error }));
  child.on("close", (code, signal) => finishEntry(entry, { code, signal }));
}

function startDockerReview(id) {
  const entry = createEntry(id, { kind: "docker", container: null, name: null });
  const review = store.get(id);
  const androidPackage = Boolean(review?.partial?.apk)
    || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review?.filename || ""));
  launchReviewContainer({ reviewId: id, workerId, androidPackage })
    .then(({ container, name }) => {
      entry.container = container;
      entry.name = name;
      console.log(`[worker] ${id}: started scan container ${name}`);
      streamContainerLogs(container, `[review ${id.slice(0, 8)}]`);
      if (entry.killed) {
        signalEntry(entry, "SIGTERM");
      }
      container.wait()
        .then((result) => finishEntry(entry, { code: result?.StatusCode ?? null }))
        .catch((error) => finishEntry(entry, { error }));
    })
    .catch((error) => finishEntry(entry, { error }));
}

function startReview(id) {
  if (DOCKER_MODE) startDockerReview(id);
  else startProcessReview(id);
}

async function adoptExistingContainers() {
  if (!DOCKER_MODE) return;
  let containers = [];
  try {
    containers = await listManagedContainers();
  } catch (error) {
    console.error(`[worker] could not list scan containers: ${error?.message || error}`);
    return;
  }

  for (const info of containers) {
    const reviewId = info.Labels?.["helioscan.review_id"];
    if (!reviewId) continue;
    const review = store.get(reviewId);
    const state = String(info.State || "").toLowerCase();
    const container = getContainer(info.Id);

    if (review && review.status === "running" && ["running", "paused"].includes(state)) {
      rehydrateReviewCapability(reviewId);
      store.update(reviewId, { worker_id: workerId });
      const entry = createEntry(reviewId, { kind: "docker", container, name: (info.Names || [])[0] || info.Id });
      console.log(`[worker] adopted existing scan container ${entry.name} for ${reviewId}`);
      streamContainerLogs(container, `[review ${reviewId.slice(0, 8)}]`);
      container.wait()
        .then((result) => finishEntry(entry, { code: result?.StatusCode ?? null }))
        .catch((error) => finishEntry(entry, { error }));
    } else {
      await removeContainer(container);
    }
  }
}

function checkControls() {
  for (const id of active.keys()) {
    const entry = active.get(id);
    if (!entry || entry.killed) continue;
    const current = store.get(id);
    if (!current) {
      stopReview(id);
      continue;
    }
    if (current.restart_requested) {
      stopReview(id, { mode: "restart" });
    } else if (current.pause_requested) {
      stopReview(id, { mode: "pause" });
    } else if (current.cancel_requested && !current.pause_requested && !current.restart_requested) {
      stopReview(id, { mode: "cancel" });
    }
  }
}

function refreshCatalogIfNeeded({ force = false } = {}) {
  if (config.llmProvider !== "opencode") return;
  lastCatalogCheck = Date.now();
  refreshModelCatalog({ force }).catch((error) => {
    console.error(`[worker] model catalog refresh failed: ${error?.message || error}`);
  });
}

async function run() {
  console.log(`[worker] starting ${workerId} with concurrency ${concurrency} in ${DOCKER_MODE ? "docker" : "process"} runner mode`);
  console.log(`[worker] storage=${databaseInfo().engine}`);
  if (DOCKER_MODE) {
    await startReviewBroker();
    await pingDocker();
    await adoptExistingContainers();
    // Any running review without a live container should be resumed.
    for (const review of store.list()) {
      if (review.status === "running" && !active.has(review.id)) {
        store.update(review.id, { worker_id: null });
      }
    }
  }
  heartbeat(active.size ? "busy" : "idle");
  recoverAbandoned({ verbose: true });
  refreshCatalogIfNeeded();

  while (!stopping) {
    checkControls();
    const nextLimits = workerLimits();
    if (nextLimits.concurrency !== concurrency || nextLimits.lightConcurrency !== lightConcurrency) {
      concurrency = nextLimits.concurrency;
      lightConcurrency = nextLimits.lightConcurrency;
      console.log(`[worker] resource limits updated: concurrency ${concurrency}, light concurrency ${lightConcurrency}`);
    }

    while (!stopping) {
      // AI reviews respect the main concurrency. Deterministic reviews get a
      // separate light lane so a Turbo scan never waits behind long AI runs.
      // An active runner whose record still says "queued" must not be
      // re-claimed. Restore the running status so the queue head cannot
      // livelock and starve the reviews behind it.
      for (const [activeId, activeEntry] of active) {
        if (activeEntry.killed || activeEntry.closed) continue;
        const currentReview = store.get(activeId);
        if (currentReview && currentReview.status === "queued") {
          store.update(activeId, {
            status: "running",
            stage: currentReview.stage && currentReview.stage !== "queued" ? currentReview.stage : "extracting",
            worker_id: workerId,
          });
        }
      }
      const excluded = [...active.keys()];
      let id = null;
      if (active.size < concurrency) {
        id = store.claimNextReview(workerId, { exclude: excluded });
      } else if (active.size < concurrency + lightConcurrency) {
        id = store.claimNextReview(workerId, { lightOnly: true, exclude: excluded });
      }
      if (!id) break;
      if (active.has(id)) {
        // A previous runner for this review is still stopping (for example a
        // fast pause -> resume). Put it back and let the next loop claim it.
        store.update(id, {
          status: "queued",
          stage: "queued",
          worker_id: null,
          started_at: null,
        });
        continue;
      }
      await prepareReusableFacts(store, id).catch(() => null);
      startReview(id);
    }

    if (Date.now() - lastRecovery >= RECOVERY_INTERVAL_MS) {
      recoverAbandoned();
    }
    if (consumeModelRefreshRequest()) {
      refreshCatalogIfNeeded({ force: true });
    } else if (Date.now() - lastCatalogCheck >= CATALOG_CHECK_MS) {
      refreshCatalogIfNeeded();
    }

    heartbeat();
    await sleep(active.size ? 250 : 750);
  }

  if (active.size) {
    console.log(`[worker] waiting up to ${Math.round(config.workerShutdownGraceMs / 1000)}s for ${active.size} active review(s)`);
    await Promise.race([
      Promise.allSettled([...active.values()].map((entry) => entry.done)),
      sleep(config.workerShutdownGraceMs),
    ]);
  }

  const remaining = [...active.values()];
  for (const entry of remaining) {
    if (entry.closed) continue;
    entry.killed = true;
    const current = store.get(entry.id);
    const action = current?.restart_requested
      ? "restart"
      : current?.pause_requested
        ? "pause"
        : current?.cancel_requested
          ? "cancel"
          : "requeue";
    entry.mode = action;
    entry.requeue = action !== "cancel";
    entry.shutdownAction = action;
    signalEntry(entry, "SIGTERM");
    setTimeout(() => signalEntry(entry, "SIGKILL"), 3000).unref?.();
  }
  if (remaining.length) {
    await Promise.race([
      Promise.allSettled(remaining.map((entry) => entry.done)),
      sleep(4000),
    ]);
  }
  for (const entry of remaining) {
    const current = store.get(entry.id);
    if (!current) continue;
    if (entry.shutdownAction === "cancel") {
      if (["queued", "running", "paused"].includes(current.status)) {
        store.update(entry.id, {
          status: "cancelled",
          stage: "cancelled",
          completed_at: new Date().toISOString(),
          error: "Review cancelled.",
        });
      }
      cleanupReviewFiles(entry.id, { uploads: false });
      continue;
    }
    if (!["queued", "running", "paused"].includes(current.status)) continue;

    const previousStage = current.stage && !["queued", "pausing", "restarting", "paused"].includes(current.stage)
      ? current.stage
      : (current.resume_from || null);

    if (entry.shutdownAction === "pause") {
      store.update(entry.id, {
        status: "paused",
        stage: "paused",
        resume_from: previousStage,
        pause_requested: false,
        worker_id: null,
        completed_at: null,
        error: null,
      });
      store.log(entry.id, "warn", `Worker ${workerId} stopped while pausing; the review is paused at ${previousStage || "the start"}.`);
    } else if (entry.shutdownAction === "restart") {
      store.update(entry.id, {
        status: "queued",
        stage: "queued",
        resume_from: null,
        partial: {},
        stack: null,
        counts: null,
        findings_preview: [],
        restart_requested: false,
        pause_requested: false,
        cancel_requested: false,
        worker_id: null,
        started_at: null,
        completed_at: null,
        interrupted_count: 0,
        error: null,
      });
      store.log(entry.id, "warn", `Worker ${workerId} stopped during a restart; the review will run again from the upload.`);
    } else {
      const interruptedCount = Number(current.interrupted_count || 0) + 1;
      store.update(entry.id, {
        status: "queued",
        stage: "queued",
        resume_from: previousStage,
        worker_id: null,
        started_at: null,
        cancel_requested: false,
        pause_requested: false,
        restart_requested: false,
        completed_at: null,
        interrupted_at: new Date().toISOString(),
        interrupted_count: interruptedCount,
        error: null,
      });
      store.log(entry.id, "warn", `Worker ${workerId} stopped during this review; it was re-queued to resume from ${previousStage || "the beginning"}.`);
    }
  }
  if (DOCKER_MODE) {
    for (const entry of remaining) {
      if (entry.container) await removeContainer(entry.container);
    }
  }

  heartbeat("stopping");
  clearWorkerHeartbeat(workerId);
  console.log(`[worker] stopped ${workerId}`);
}

async function shutdown(signal) {
  if (stopping) return;
  stopping = true;
  console.log(`[worker] ${signal} received; no new reviews will be claimed`);
}

process.on("SIGTERM", () => { shutdown("SIGTERM"); });
process.on("SIGINT", () => { shutdown("SIGINT"); });

run().catch((error) => {
  console.error(`[worker] fatal: ${error?.stack || error}`);
  clearWorkerHeartbeat(workerId);
  process.exit(1);
});
