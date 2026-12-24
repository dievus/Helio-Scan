import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { config, reviewDir } from "../config.js";
import { newReviewRecord, store } from "../store.js";
import { importPublicRepo, validateRepoUrl } from "../repo-import.js";
import { findProjectById } from "../accounts.js";
import { createZip } from "../zip.js";
import { dueSchedules, getSchedule, listSchedules, saveSchedule } from "./store.js";
import { nextRunAt } from "./schedule-time.js";

const execFileAsync = promisify(execFile);
const ALLOWED_GIT_HOSTS = new Set(["github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gitea.com"]);
let running = false;

export function scheduleSourceDir() {
  const dir = path.join(config.dataDir, "schedule-sources");
  try { fs.mkdirSync(dir, { recursive: true }); } catch { /* read-only fallback */ }
  return dir;
}

function normalizeInterval(value) {
  return Math.min(10080, Math.max(5, Number(value) || 60));
}

function nextRun(schedule) {
  return nextRunAt(schedule);
}

function safeSourcePath(value) {
  const root = scheduleSourceDir();
  const resolved = path.resolve(root, String(value || ""));
  const relative = path.relative(root, resolved);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    throw new Error("Receipt path must be inside the schedule-sources directory.");
  }
  return resolved;
}

async function gitSignature(schedule) {
  const normalizedUrl = validateRepoUrl(schedule.repo_url);
  const url = new URL(normalizedUrl);
  if (!ALLOWED_GIT_HOSTS.has(url.hostname.toLowerCase())) {
    throw new Error(`Scheduled git checks support ${[...ALLOWED_GIT_HOSTS].join(", ")}.`);
  }
  const branch = String(schedule.branch || "main").trim() || "main";
  const { stdout } = await execFileAsync("git", ["ls-remote", normalizedUrl, `refs/heads/${branch}`], { timeout: 120000 });
  const line = String(stdout || "").trim().split(/\r?\n/)[0] || "";
  const sha = line.split(/\s+/)[0] || "";
  if (!/^[a-f0-9]{40}$/i.test(sha)) throw new Error(`Branch ${branch} was not found.`);
  return shaft(sha);
}

function shaft(value) { return String(value).toLowerCase(); }

function receiptSignature(sourcePath) {
  const stat = fs.statSync(sourcePath);
  const hash = crypto.createHash("sha256");
  if (stat.isFile()) {
    hash.update(fs.readFileSync(sourcePath));
    return `file:${stat.size}:${hash.digest("hex")}`;
  }
  if (!stat.isDirectory()) throw new Error("Receipt source must be a file or directory.");
  const stack = [sourcePath];
  let count = 0;
  while (stack.length && count < 5000) {
    const dir = stack.pop();
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) { stack.push(full); continue; }
      if (!entry.isFile()) continue;
      const item = fs.statSync(full);
      hash.update(`${path.relative(sourcePath, full)}:${item.size}:${item.mtimeMs}\n`);
      count += 1;
      if (count >= 5000) break;
    }
  }
  return `dir:${count}:${hash.digest("hex")}`;
}

function reviewUploadAvailable(review) {
  if (!review) return false;
  const base = reviewDir(review.id);
  if (review.upload_mode === "zip") return fs.existsSync(path.join(base, review.upload_path || "upload.zip"));
  if (review.upload_mode === "files") {
    const manifest = path.join(base, review.manifest_path || "manifest.json");
    if (!fs.existsSync(manifest)) return false;
    const files = Array.isArray(review.upload_files) ? review.upload_files : [];
    return files.length > 0 && files.every((file) => fs.existsSync(path.join(base, file)));
  }
  return false;
}

function retainedProjectSource(projectId, reviewId = null) {
  const reviews = store.list()
    .filter((review) => review.project_id === projectId)
    .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
  if (reviewId) {
    const chosen = reviews.find((review) => review.id === reviewId);
    if (chosen && reviewUploadAvailable(chosen)) return chosen;
  }
  return reviews.find((review) => reviewUploadAvailable(review)) || null;
}

export function projectSourceInfo(projectId) {
  const source = retainedProjectSource(projectId);
  if (!source) {
    return { available: false, review_id: null, filename: null, size_bytes: 0, created_at: null, status: null, upload_mode: null };
  }
  return {
    available: true,
    review_id: source.id,
    filename: source.filename || null,
    size_bytes: source.size_bytes || 0,
    created_at: source.created_at || null,
    status: source.status || null,
    upload_mode: source.upload_mode || null,
  };
}

async function signatureFor(schedule) {
  if (schedule.source_type === "project") {
    const source = retainedProjectSource(schedule.project_id, schedule.source_review_id);
    if (!source) throw new Error("This project has no retained source. Upload source to the project first.");
    return `project:${source.id}`;
  }
  if (schedule.source_type === "git") return gitSignature(schedule);
  const sourcePath = safeSourcePath(schedule.source_path);
  if (!fs.existsSync(sourcePath)) throw new Error(`Receipt source not found: ${schedule.source_path}`);
  return receiptSignature(sourcePath);
}

function zipDirectory(sourcePath, destination) {
  const entries = [];
  const stack = [sourcePath];
  let total = 0;
  while (stack.length && entries.length < 5000) {
    const dir = stack.pop();
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) { stack.push(full); continue; }
      if (!entry.isFile()) continue;
      const data = fs.readFileSync(full);
      total += data.length;
      if (total > config.maxUploadBytes) throw new Error("Scheduled source exceeds the upload size limit.");
      entries.push({ name: path.relative(sourcePath, full).split(path.sep).join("/"), data });
      if (entries.length >= 5000) break;
    }
  }
  fs.writeFileSync(destination, createZip(entries));
  return { size: fs.statSync(destination).size, filename: `${path.basename(sourcePath)}.zip` };
}

async function createScheduledReview(schedule) {
  const id = crypto.randomUUID();
  const dir = reviewDir(id);
  fs.mkdirSync(dir, { recursive: true });
  const destination = path.join(dir, "upload.zip");
  let filename = "repository.zip";
  let size = 0;
  let uploadMode = "zip";
  let uploadPath = "upload.zip";
  let uploadFiles = [];
  let manifestPath = null;
  let sourceReview = null;
  if (schedule.source_type === "project") {
    sourceReview = retainedProjectSource(schedule.project_id, schedule.source_review_id);
    if (!sourceReview) throw new Error("This project has no retained source. Upload source to the project first.");
    const sourceDir = reviewDir(sourceReview.id);
    uploadMode = sourceReview.upload_mode;
    filename = sourceReview.filename || filename;
    size = Number(sourceReview.size_bytes) || 0;
    if (uploadMode === "zip") {
      const sourceFile = path.join(sourceDir, sourceReview.upload_path || "upload.zip");
      fs.copyFileSync(sourceFile, destination);
      uploadPath = "upload.zip";
      size = size || fs.statSync(destination).size;
    } else if (uploadMode === "files") {
      fs.cpSync(path.join(sourceDir, "upload"), path.join(dir, "upload"), { recursive: true });
      manifestPath = "manifest.json";
      fs.copyFileSync(path.join(sourceDir, sourceReview.manifest_path || "manifest.json"), path.join(dir, manifestPath));
      uploadFiles = [...(sourceReview.upload_files || [])];
      uploadPath = null;
      size = size || uploadFiles.reduce((total, relative) => {
        try { return total + fs.statSync(path.join(dir, relative)).size; } catch { return total; }
      }, 0);
    } else {
      throw new Error("The project source format is not supported by the scheduler.");
    }
  } else if (schedule.source_type === "git") {
    filename = `${new URL(schedule.repo_url).pathname.split("/").filter(Boolean).pop() || "repository"}.zip`;
    const imported = await importPublicRepo({ repoUrl: schedule.repo_url, destination, maxBytes: config.maxUploadBytes });
    filename = imported.filename || filename;
    size = imported.size || fs.statSync(destination).size;
  } else {
    const sourcePath = safeSourcePath(schedule.source_path);
    const stat = fs.statSync(sourcePath);
    if (stat.isDirectory()) {
      const zipped = zipDirectory(sourcePath, destination);
      filename = zipped.filename;
      size = zipped.size;
    } else {
      fs.copyFileSync(sourcePath, destination);
      filename = path.basename(sourcePath);
      size = fs.statSync(destination).size;
    }
  }
  const record = newReviewRecord({
    id,
    filename,
    sizeBytes: size,
    projectId: schedule.project_id || null,
    orgId: schedule.org_id || null,
    createdBy: schedule.created_by || null,
    createdByName: schedule.created_by_name || "Scheduler",
  });
  Object.assign(record, {
    project: schedule.project_name || sourceReview?.project || record.project,
    app_name: sourceReview?.app_name || null,
    client: sourceReview?.client || null,
    start_date: new Date().toISOString().slice(0, 10),
    due_date: sourceReview?.due_date || null,
    engagement_notes: sourceReview?.engagement_notes || findProjectById(schedule.project_id)?.engagement_notes || null,
    status: "queued",
    stage: "queued",
    scan_speed: schedule.scan_speed || "deep",
    ai_only: Boolean(schedule.ai_only),
    ai_provider: schedule.ai_provider || null,
    ai_model: schedule.ai_model || null,
    ai_credentials_and_secrets: Boolean(findProjectById(schedule.project_id)?.allow_ai_credentials_and_secrets),
    enrich: schedule.scan_speed !== "turbo",
    review_mode_override: schedule.scan_speed === "turbo" ? "deterministic" : null,
    upload_mode: uploadMode,
    upload_path: uploadPath,
    upload_files: uploadFiles,
    manifest_path: manifestPath,
    filename,
    size_bytes: size,
    repo_url: schedule.source_type === "git" ? schedule.repo_url : (sourceReview?.repo_url || null),
    repo_provider: schedule.source_type === "git" ? "git" : (sourceReview?.repo_provider || null),
    repo_branch: schedule.source_type === "git" ? (schedule.branch || "main") : (sourceReview?.repo_branch || null),
    source_schedule_id: schedule.id,
    source_review_id: sourceReview?.id || null,
    scheduled: true,
    context_note: schedule.context_note || null,
  });
  store.create(record);
  return record;
}

export async function runSchedule(schedule, { force = false } = {}) {
  const current = getSchedule(schedule.id) || schedule;
  const signature = await signatureFor(current);
  const changed = force || current.source_type === "project" || !current.last_signature || current.last_signature !== signature;
  let review = null;
  if (changed) {
    review = await createScheduledReview(current);
  }
  const linkedReview = current.last_review_id ? store.get(current.last_review_id) : null;
  const updated = {
    ...current,
    last_signature: signature,
    last_checked_at: new Date().toISOString(),
    last_run_at: changed ? new Date().toISOString() : current.last_run_at || null,
    last_status: changed ? "queued" : (linkedReview?.status || "unchanged"),
    last_error: null,
    last_review_id: review?.id || current.last_review_id || null,
    next_run_at: nextRun(current),
  };
  saveSchedule(updated);
  return { changed, review, schedule: updated };
}

export function listScheduleSources() {
  const root = scheduleSourceDir();
  const entries = [];
  const stack = [root];
  while (stack.length && entries.length < 300) {
    const dir = stack.pop();
    let children = [];
    try { children = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of children) {
      if (entry.isSymbolicLink() || entry.name.startsWith(".")) continue;
      if (entries.length >= 300) break;
      const full = path.join(dir, entry.name);
      const relative = path.relative(root, full).split(path.sep).join("/");
      let size = 0;
      try { size = entry.isFile() ? fs.statSync(full).size : 0; } catch { /* ignore */ }
      entries.push({ path: relative, type: entry.isDirectory() ? "directory" : "file", size });
      if (entry.isDirectory()) stack.push(full);
    }
  }
  return { source_dir: root, entries: entries.sort((a, b) => (a.type === b.type ? a.path.localeCompare(b.path) : a.type === "directory" ? -1 : 1)) };
}

export function syncScheduleStatuses() {
  let changedCount = 0;
  for (const schedule of listSchedules()) {
    if (!schedule.last_review_id) continue;
    const review = store.get(schedule.last_review_id);
    if (!review) continue;
    const status = review.status || schedule.last_status;
    const error = review.error || null;
    if (status === schedule.last_status && error === schedule.last_error) continue;
    saveSchedule({ ...schedule, last_status: status, last_error: error });
    changedCount += 1;
  }
  return changedCount;
}

export async function runDueSchedules() {
  if (running) return [];
  running = true;
  const results = [];
  try {
    for (const schedule of dueSchedules()) {
      try {
        results.push({ id: schedule.id, ...(await runSchedule(schedule)) });
      } catch (error) {
        const failed = {
          ...schedule,
          last_checked_at: new Date().toISOString(),
          last_status: "error",
          last_error: String(error?.message || error).slice(0, 1000),
          next_run_at: nextRun(schedule),
        };
        saveSchedule(failed);
        results.push({ id: schedule.id, error: failed.last_error, schedule: failed });
      }
    }
  } finally {
    running = false;
  }
  return results;
}

export function startScheduler() {
  const tick = () => {
    try { syncScheduleStatuses(); } catch { /* best effort */ }
    void runDueSchedules().catch((error) => console.warn(`[scheduler] ${String(error?.message || error)}`));
  };
  const timer = setInterval(tick, 60000);
  timer.unref?.();
  setTimeout(tick, 8000).unref?.();
  return timer;
}
