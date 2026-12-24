import fs from "node:fs";
import path from "node:path";
import express from "express";
import rateLimit from "express-rate-limit";
import { config, paths, reviewDir } from "./config.js";
import { store } from "./store.js";
import { createDynamicQueue } from "./dynamic/queue.js";
import { createReviewRoutes } from "./routes/reviews.js";
import { createProjectAgentRoutes } from "./routes/agent.js";
import { createAdminRoutes } from "./routes/admin.js";
import { createSettingsRoutes } from "./routes/settings.js";
import { createVaultRoutes } from "./routes/vault.js";
import { createLibraryRoutes } from "./routes/library.js";
import { backfillLibrary } from "./library.js";
import { createPlaygroundRoutes } from "./routes/playground.js";
import { createScheduleRoutes } from "./scheduler/routes.js";
import { startScheduler } from "./scheduler/engine.js";
import { cleanupPlaygrounds, reconcilePlaygroundContainers } from "./playground/manager.js";
import { authStatus, changePassword, login, logout, requireAuth, setupAdmin } from "./auth.js";
import { ensureTenancyMigration, migrateLegacyReviews, deleteProject, listAllProjects } from "./accounts.js";
import { deleteSchedulesForProject } from "./scheduler/store.js";
import { readWorkerStatus } from "./worker-status.js";
import { resolveModel, resolveReviewMode, getPublicBranding } from "./settings.js";
import { resolveLlmConfig } from "./llm.js";
import { databaseInfo } from "./db/index.js";
import { cleanupExpiredVault, countVaultEntries, deleteVaultForReview, getVaultKey, purgeJunkVaultEntries, sanitizeExistingVaultMetadata, syncAllVaultCounts } from "./vault.js";
import { migrateLlmSecrets } from "./llm-secret.js";
import { captureRuntimeSecrets } from "./vault-capture.js";
import { extractAndroidScanSecrets } from "./dynamic/android-secrets.js";
import { backfillAllReviewSecrets } from "./secrets/backfill.js";
import { ensureSetupToken } from "./setup-token.js";
import { assertRunnerTokens } from "./runner-tokens.js";
import { attachTerminalWebSocket, handleTerminalCommandRequest } from "./terminal-service.js";
import { archiveRun } from "./review/run-history.js";
import { reconcilePausedScans as reconcileAndroidScansOnRestart } from "./dynamic/android-scan-controller.js";
import { reconcilePausedScans as reconcileWebScansOnRestart } from "./dynamic/web-scan-controller.js";
import { reconcileInterruptedDynamicVerify } from "./dynamic/scan-queue-reconcile.js";
import { cleanupOrphanReviewRunners, prewarmAndroidGoldenAvds, ensureWarmPool, healWarmPool, removeReviewRunner, rebuildRunnerMap } from "./dynamic/android-runner-pool.js";

const app = express();
app.disable("x-powered-by");
// The app is published behind web/nginx, which replaces X-Forwarded-For.
// Keep this at one hop unless the API is exposed directly. TRUST_PROXY can
// override the hop count without changing the default.
app.set("trust proxy", config.trustProxy);
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  next();
});
app.use(express.json({ limit: "1mb" }));

const apiLimiter = rateLimit({
  windowMs: 60_000,
  limit: 1200,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  skip: (req) => {
    const path = String(req.originalUrl || req.url || "").split("?")[0];
    return ["/api/health", "/api/auth/me", "/api/auth/status", "/api/branding"].includes(path);
  },
  message: { error: "Too many requests. Try again later." },
});
const authLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many authentication attempts. Try again later." },
});
const writeLimiter = rateLimit({
  windowMs: 60_000,
  limit: 120,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many write requests. Try again later." },
});
app.use("/api", apiLimiter);
app.use("/api/auth/login", authLimiter);
app.use("/api/auth/setup", authLimiter);

const dynamicQueue = createDynamicQueue({ store });

const tenancy = ensureTenancyMigration();
if (tenancy) migrateLegacyReviews(store, tenancy.ownerId, tenancy.orgId);

// The first-run claim token is generated before the server accepts requests.
// It disappears from the data volume as soon as an administrator exists.
const setupToken = ensureSetupToken();
if (setupToken) {
  if (config.setupToken) {
    console.log("[setup] First-run setup is protected by SETUP_TOKEN from the environment.");
  } else {
    console.log(`[setup] First-run setup token written to ${config.dataDir}/setup-token (mode 0600). Read it from the data volume; it is not printed here.`);
  }
}

for (const message of assertRunnerTokens(config)) {
  console.error(`[api] ${message}`);
  process.exit(1);
}

// Remove registry entries that no longer have any reviews. These are left
// behind when reviews were deleted individually, and otherwise keep showing
// up in the admin list and schedule picker as projects that cannot be opened.
function pruneEmptyProjects() {
  const counts = new Map();
  for (const review of store.list()) {
    if (!review.project_id) continue;
    counts.set(review.project_id, (counts.get(review.project_id) || 0) + 1);
  }
  let removed = 0;
  for (const project of listAllProjects()) {
    if (counts.has(project.id)) continue;
    deleteSchedulesForProject(project.id);
    if (deleteProject(project.id)) removed += 1;
  }
  return removed;
}

try {
  const pruned = pruneEmptyProjects();
  if (pruned) console.log(`[api] pruned ${pruned} empty project${pruned === 1 ? "" : "s"}`);
} catch (error) {
  console.error(`[api] empty project cleanup failed: ${error?.message || error}`);
}

// The vault key must come from runtime configuration, never from the shared
// review data volume. Fail closed instead of silently writing key material.
try {
  getVaultKey();
} catch (error) {
  console.error(`[api] ${error?.message || error}`);
  process.exit(1);
}
try {
  migrateLlmSecrets();
} catch (error) {
  console.error(`[api] LLM secret migration failed: ${error?.message || error}`);
}

app.get("/api/auth/status", authStatus);
app.get("/api/auth/me", authStatus);
app.get("/api/branding", (req, res) => res.json({ branding: getPublicBranding() }));
app.post("/api/auth/setup", setupAdmin);
app.post("/api/auth/login", login);
app.post("/api/auth/password", requireAuth, changePassword);
app.post("/api/auth/logout", logout);
app.post("/api/terminal/command", handleTerminalCommandRequest);
app.use("/api/schedules", requireAuth, (req, res, next) => (req.method === "GET" ? next() : writeLimiter(req, res, next)), createScheduleRoutes());
app.use("/api/reviews", requireAuth, (req, res, next) => (req.method === "GET" ? next() : writeLimiter(req, res, next)), createReviewRoutes({ dynamicQueue }));
app.use("/api/projects", requireAuth, (req, res, next) => (req.method === "GET" ? next() : writeLimiter(req, res, next)), createProjectAgentRoutes());
app.use("/api/vault", requireAuth, createVaultRoutes({ store }));
app.use("/api/library", requireAuth, (req, res, next) => (req.method === "GET" ? next() : writeLimiter(req, res, next)), createLibraryRoutes());
app.use("/api/playground", requireAuth, (req, res, next) => (req.method === "GET" ? next() : writeLimiter(req, res, next)), createPlaygroundRoutes());
app.use("/api/settings", requireAuth, createSettingsRoutes());
app.use("/api/admin", requireAuth, createAdminRoutes());

// Public liveness only. Operational details are authenticated because they
// reveal worker state, model/provider configuration, storage, and queue depth.
app.get("/api/health", (req, res) => {
  res.json({ ok: true });
});

app.get("/api/health/details", requireAuth, (req, res) => {
  // A misconfigured model must show up here as an error, not crash the
  // health endpoint and hide the rest of the status.
  let llm = null;
  let llmError = null;
  try {
    llm = resolveLlmConfig();
  } catch (error) {
    llmError = String(error?.message || error);
  }
  const llmReady = Boolean(llm);
  const stats = store.queueStats();
  const androidActive = store.list().filter((review) => ["queued", "running"].includes(review.android_scan?.status)).length;
  const worker = readWorkerStatus();
  const reviewMode = resolveReviewMode();
  const model = llm?.model || resolveModel() || null;
  res.json({
    ok: true,
    queued: stats.pending,
    active: stats.active,
    android_active: androidActive,
    worker_online: worker.online,
    worker: {
      online: worker.online,
      count: worker.count,
      status: worker.status,
      active_count: worker.active_count,
      concurrency: worker.concurrency,
      light_concurrency: worker.light_concurrency,
      last_seen: worker.last_seen,
      age_ms: worker.age_ms,
      resources: worker.resources || null,
    },
    dynamic_queued: dynamicQueue.pending,
    dynamic_active: dynamicQueue.active,
    storage: databaseInfo(),
    review_mode: reviewMode,
    model,
    llm_error: llmError,
    provider: llm?.label || "none",
    mode: llmReady ? reviewMode : "deterministic",
    llm: llmReady
      ? `${llm.label}${llm.model ? ` · ${llm.model}` : ""}`
      : "disabled",
  });
});

app.use((req, res) => {
  res.status(404).json({ error: "Not found." });
});

app.use((error, req, res, next) => { // eslint-disable-line no-unused-vars
  console.error("[api]", error?.stack || error);
  if (res.headersSent) return;
  res.status(error?.status || 500).json({ error: error?.expose ? error.message : "Internal server error." });
});

function clearUploadTmp() {
  try {
    for (const entry of fs.readdirSync(paths.uploads)) {
      fs.rmSync(path.join(paths.uploads, entry), { recursive: true, force: true });
    }
  } catch {
    // Upload directory may not exist yet.
  }
}

function backfillApkAbis() {
  let updated = 0;
  for (const review of store.list()) {
    const apk = review?.partial?.apk;
    if (!apk || Array.isArray(apk.native_abis)) continue;
    try {
      const context = JSON.parse(fs.readFileSync(path.join(reviewDir(review.id), "context.json"), "utf8"));
      const abis = [...new Set((Array.isArray(context?.apk?.native_libraries) ? context.apk.native_libraries : [])
        .map((entry) => String(entry || "").split("/")[1])
        .filter(Boolean))];
      if (!abis.length) continue;
      store.update(review.id, { partial: { ...(review.partial || {}), apk: { ...apk, native_abis: abis } } });
      updated += 1;
    } catch {
      // Context may be gone for an expired or legacy review.
    }
  }
  if (updated) console.log(`[review-web] backfilled ABI labels for ${updated} Android review(s).`);
}

function cleanupExpired() {
  try {
    cleanupExpiredVault();
  } catch (error) {
    console.warn(`[review-web] vault retention cleanup skipped: ${error?.message || error}`);
  }
  for (const review of store.expired()) {
    if (review.demo === true) continue;
    if (["running", "queued"].includes(review.status)) continue;
    void removeReviewRunner(review.id).catch(() => null);
    store.delete(review.id);
    try { deleteVaultForReview(review.id); } catch { /* retention cleanup retries on the next pass */ }
    fs.rmSync(reviewDir(review.id), { recursive: true, force: true });
    fs.rmSync(path.join(config.workspacesDir, review.id), { recursive: true, force: true });
  }
}

clearUploadTmp();
startScheduler();
backfillApkAbis();
void cleanupOrphanReviewRunners(store).catch(() => null);
setInterval(() => {
  void healWarmPool().catch((error) => console.warn(`[android-runners] warm self-heal skipped: ${error?.message || error}`));
}, 60000).unref();

// Deleted projects and expired reviews can leave dedicated runner containers
// behind when the API never restarts. Reap containers whose review no longer
// exists on a slow cadence so they do not hold the whole runner pool.
setInterval(() => {
  void cleanupOrphanReviewRunners(store).catch(() => null);
}, 5 * 60 * 1000).unref();

void ensureWarmPool()
  .catch((error) => console.warn(`[android-runners] warm pool skipped: ${error?.message || error}`))
  .finally(() => {
    if (!config.androidGoldenPrewarm) return;
    void prewarmAndroidGoldenAvds()
      .then((results) => {
        for (const result of results) {
          if (result.status === "failed") console.warn(`[android-runners] golden AVD ${result.mode} API ${result.apiLevel} failed: ${result.error || "unknown error"}`);
        }
      })
      .catch((error) => console.warn(`[android-runners] golden AVD prewarm skipped: ${error?.message || error}`));
  });
try {
  cleanupExpiredVault();
} catch (error) {
  console.warn(`[review-web] vault retention cleanup skipped: ${error?.message || error}`);
}
try {
  const removed = purgeJunkVaultEntries();
  syncAllVaultCounts(store);
  if (removed) {
    console.warn(`[review-web] removed ${removed} junk vault entr${removed === 1 ? "y" : "ies"}.`);
  }
} catch (error) {
  console.warn(`[review-web] junk vault cleanup skipped: ${error?.message || error}`);
}
// The API never recovers static reviews. Recovery belongs to the worker so an
// API restart cannot fail a review that is still running in a worker process.
for (const review of store.list()) {
  if (["completed", "failed", "cancelled"].includes(review.status)) {
    fs.rmSync(path.join(config.workspacesDir, review.id), { recursive: true, force: true });
  }
}
// Dynamic verify and web scans run as in-process async tasks. A restart loses
// the live task, so those runs are paused for the operator. Android scans keep
// their dedicated emulator, so they stay running and the recovery timer adopts
// the suite already on that device.
void rebuildRunnerMap()
  .catch((error) => console.warn(`[android-runners] runner map rebuild skipped: ${error?.message || error}`));
reconcileInterruptedDynamicVerify(store);
reconcileAndroidScansOnRestart(store);
reconcileWebScansOnRestart(store);

// Backfill runtime credentials from completed Android scan command output.
// Older runs stored provider rows in the report/logs but did not forward them
// to the Vault. storeVaultEntries deduplicates by fingerprint, so this is safe
// to run on every startup.
for (const review of store.list()) {
  if (!Array.isArray(review.android_scan?.modules)) continue;
  if (["running", "queued"].includes(review.android_scan?.status)) continue;
  try {
    const entries = extractAndroidScanSecrets(review.android_scan.modules, review.logs || []);
    if (!entries.length) continue;
    const captured = captureRuntimeSecrets({ review, entries });
    const added = captured.stored;
    if (added) {
      store.update(review.id, {
        vault_secret_count: (Number(review.vault_secret_count) || 0) + added,
      });
      console.log(`[review-web] vault backfill: stored ${added} Android scan secret(s) for ${review.id}.`);
    }
  } catch (error) {
    console.warn(`[review-web] vault backfill failed for ${review.id}: ${error?.message || error}`);
  }
}

// One-time sanitization of unencrypted Vault metadata. Older runtime capture
// stored the log line and command in metadata; those strings may have contained
// the plaintext value. The ciphertext is unchanged; only the metadata is
// rewritten.
const vaultMetadataMarker = path.join(config.dataDir, ".vault-metadata-v1");
if (!fs.existsSync(vaultMetadataMarker)) {
  try {
    const changed = sanitizeExistingVaultMetadata();
    fs.writeFileSync(vaultMetadataMarker, `${new Date().toISOString()}\n`, "utf8");
    if (changed) console.log(`[review-web] vault metadata sanitized for ${changed} entr${changed === 1 ? "y" : "ies"}.`);
  } catch (error) {
    console.warn(`[review-web] vault metadata sanitization skipped: ${error?.message || error}`);
  }
}

// One-time credential backfill for reports and logs created before the
// firewall existed. It is idempotent and only runs once per data directory.
const secretBackfillMarker = path.join(config.dataDir, ".secret-backfill-v1");
if (!fs.existsSync(secretBackfillMarker)) {
  try {
    const totals = backfillAllReviewSecrets({ store });
    fs.writeFileSync(secretBackfillMarker, `${new Date().toISOString()}\n`, "utf8");
    console.log(`[review-web] credential backfill: ${totals.reviews} review(s), ${totals.files} artifact(s), ${totals.stored} Vault entr${totals.stored === 1 ? "y" : "ies"}, ${totals.skipped} skipped.`);
  } catch (error) {
    console.warn(`[review-web] credential backfill skipped: ${error?.message || error}`);
  }
}

// Build the findings library from every existing report once. Ingestion is
// idempotent, so later runs only add new occurrences.
try {
  const library = backfillLibrary();
  if (!library?.skipped) {
    const automatic = library.detectors?.active ?? 0;
    console.log(`[review-web] findings library backfill: ${library.scanned} review(s), ${library.findings} finding(s)${library.failed ? `, ${library.failed} failed` : ""}; ${automatic} automatic check(s) active.`);
  }
} catch (error) {
  console.warn(`[review-web] findings library backfill skipped: ${error?.message || error}`);
}

reconcilePlaygroundContainers().catch((error) => {
  console.warn(`[review-web] playground container reconciliation skipped: ${error?.message || error}`);
});
const playgroundCleanupTimer = setInterval(() => {
  cleanupPlaygrounds().catch((error) => {
    console.warn(`[review-web] playground cleanup skipped: ${error?.message || error}`);
  });
}, 10 * 60 * 1000);
playgroundCleanupTimer.unref?.();

const cleanupTimer = setInterval(() => {
  try {
    cleanupExpired();
  } catch (error) {
    console.warn(`[review-web] retention cleanup failed: ${error?.message || error}`);
  }
}, 10 * 60 * 1000);
cleanupTimer.unref?.();

const server = app.listen(config.port, "0.0.0.0", () => {
  console.log(`[review-web] listening on :${config.port}`);
  console.log(`[review-web] data=${config.dataDir} workspaces=${config.workspacesDir}`);
  console.log(`[review-web] storage=${config.databaseUrl ? "postgresql" : "json"}`);
  console.log(`[review-web] llm=${config.llmProvider}`);
});
attachTerminalWebSocket(server);

function shutdown(signal) {
  console.log(`[review-web] ${signal} received; shutting down`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 5000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
