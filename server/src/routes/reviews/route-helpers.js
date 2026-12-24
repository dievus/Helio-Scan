import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { config, paths, reviewDir } from "../../config.js";
import { ingestReviewFindings } from "../../library.js";
import { canAccessProject, canManageProject, createProject, findAccessibleProjectByName, findProjectById } from "../../accounts.js";
import { store } from "../../store.js";
import { renderHtmlReport } from "../../review/report.js";
import { decodeApk } from "../../review/apk-browser.js";
import { safeRemoveDir } from "../../review/cleanup.js";
import { androidDevicePull, androidDeviceReplay, androidDeviceWebSocket, waitForAndroidDevice, androidDeviceStatus, androidDeviceMitmSecrets } from "../../dynamic/android-runner.js";
import { storageDatabasePaths } from "../../dynamic/android-suite.js";
import { probeApiAbuse } from "../../dynamic/android-api-abuse.js";
import { listVaultEntries, revealVaultEntry, storeVaultArtifact } from "../../vault.js";
import { isTelemetryDatabaseName } from "../../secrets/junk.js";
import { DEFAULT_SCAN_SPEED, SCAN_SPEEDS, isScanSpeed, resolveScanSpeed } from "../../scan-speed.js";
import { captureRuntimeSecrets } from "../../vault-capture.js";
export function settleCancelledModules(modules) {
  return (Array.isArray(modules) ? modules : []).map((module) => {
    if (!["running", "queued"].includes(module.status)) return module;
    return {
      ...module,
      status: "cancelled",
      reason: module.status === "running" ? "Cancelled by the operator." : "Cancelled before this module ran.",
      live: null,
    };
  });
}

export function sanitizeRuntimeValue(value) {
  if (typeof value === "string") {
    return value
      .replace(/\u0000/g, "")
      .replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "");
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) value[index] = sanitizeRuntimeValue(value[index]);
    return value;
  }
  if (value && typeof value === "object") {
    for (const key of Object.keys(value)) value[key] = sanitizeRuntimeValue(value[key]);
  }
  return value;
}
export function evidenceDir(reviewId) {
  return path.join(reviewDir(reviewId), "evidence");
}

export function safeEvidenceName(name) {
  const raw = String(name || "");
  const base = path.basename(raw);
  if (!base || base === "." || base === ".." || base !== raw) return null;
  if (!/^[A-Za-z0-9._-]+$/.test(base)) return null;
  return base;
}

export function matchesImageSignature(buffer, ext) {
  if (!buffer || buffer.length < 12) return false;
  if (ext === ".png") return buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47;
  if (ext === ".jpg" || ext === ".jpeg") return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  if (ext === ".gif") return buffer.toString("ascii", 0, 3) === "GIF";
  if (ext === ".webp") return buffer.toString("ascii", 0, 4) === "RIFF" && buffer.toString("ascii", 8, 12) === "WEBP";
  return false;
}

export function cleanupFiles(files) {
  for (const list of Object.values(files || {})) {
    for (const file of list || []) {
      try { fs.rmSync(file.path, { force: true }); } catch { /* ignore */ }
    }
  }
}

export function removeReviewDir(id) {
  return safeRemoveDir(reviewDir(id));
}

export function insideData(candidate) {
  const dataRoot = path.resolve(config.dataDir);
  const resolved = path.resolve(candidate);
  return resolved === dataRoot || resolved.startsWith(`${dataRoot}${path.sep}`);
}

export function canViewReview(user, review) {
  if (!review || !user) return false;
  if (user.role === "admin") return true;
  return Boolean(review.project_id && canAccessProject(user, review.project_id));
}

export function isAndroidReview(review) {
  return Boolean(review?.android_scan || review?.partial?.apk || review?.apk)
    || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review?.filename || ""))
    || /^Android(?:\s|$)/i.test(String(review?.stack || ""));
}

export function isIosReview(review) {
  return Boolean(review?.partial?.ios)
    || /\.ipa$/i.test(String(review?.filename || ""));
}

// Android test credentials are grouped into accounts. The account id lives in
// the vault entry metadata, so one review can hold the several username/
// password pairs an IDOR test needs.
export function androidScanAccountId(entry) {
  return String(entry?.metadata?.account_id || "default");
}

export function androidScanAccountGroups(review) {
  const entries = listVaultEntries([review?.id])
    .filter((entry) => entry.source === "android-scan-credentials")
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  const groups = new Map();
  for (const entry of entries) {
    const id = androidScanAccountId(entry);
    if (!groups.has(id)) groups.set(id, []);
    groups.get(id).push(entry);
  }
  const accounts = [];
  for (const [id, list] of groups) {
    const latest = new Map();
    for (const entry of list) {
      if (!latest.has(entry.kind)) latest.set(entry.kind, entry);
    }
    const values = {};
    for (const entry of latest.values()) {
      try {
        const revealed = revealVaultEntry(entry.id);
        if (revealed?.value) values[entry.kind] = String(revealed.value);
      } catch { /* ignore an unreadable credential */ }
    }
    accounts.push({
      id,
      label: list.find((entry) => entry.metadata?.account_label)?.metadata?.account_label || null,
      username: values.username || null,
      values,
      has_password: Boolean(values.password),
      has_otp: Boolean(values.otp),
      created_at: list[list.length - 1]?.created_at || null,
      fields: [...latest.keys()],
    });
  }
  return accounts;
}

export function androidScanCredentials(review, accountId = null) {
  const accounts = androidScanAccountGroups(review);
  const chosen = (accountId ? accounts.find((account) => account.id === accountId) : null)
    || accounts.find((account) => account.values.username && account.values.password)
    || accounts[0]
    || null;
  const credentials = chosen?.values || {};
  return {
    credentials,
    hasCredentials: Boolean(credentials.username && credentials.password),
    account: chosen ? { id: chosen.id, username: chosen.username, label: chosen.label } : null,
    accounts,
  };
}

export function reviewUploadAvailable(review) {
  const base = reviewDir(review.id);
  if (review.upload_mode === "zip") {
    const file = path.join(base, review.upload_path || "upload.zip");
    try {
      return fs.statSync(file).size > 0;
    } catch {
      return false;
    }
  }
  if (review.upload_mode === "files") {
    const manifest = path.join(base, review.manifest_path || "manifest.json");
    if (!fs.existsSync(manifest)) return false;
    return (review.upload_files || []).some((file) => {
      try {
        return fs.statSync(path.join(base, file)).size > 0;
      } catch {
        return false;
      }
    });
  }
  return false;
}

export function activeCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings || []) {
    if (finding.false_positive) continue;
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
  }
  return counts;
}

export function androidScanSummary(modules = []) {
  const counts = { total: modules.length, confirmed: 0, completed: 0, not_reproduced: 0, inconclusive: 0, skipped: 0, failed: 0 };
  for (const module of modules) {
    if (counts[module.status] != null) counts[module.status] += 1;
  }
  return counts;
}

export function readFindingsDocument(review) {
  if (!review.findings_path) return null;
  const file = path.resolve(config.dataDir, review.findings_path);
  if (!insideData(file) || !fs.existsSync(file)) return null;
  return { file, document: JSON.parse(fs.readFileSync(file, "utf8")) };
}

export function rewriteFindings(review, mutate) {
  const loaded = readFindingsDocument(review);
  if (!loaded) return false;
  if (!mutate(loaded.document)) return false;
  fs.writeFileSync(loaded.file, `${JSON.stringify(loaded.document, null, 2)}\n`, "utf8");
  renderHtmlReport({
    reviewDir: reviewDir(review.id),
    document: loaded.document,
    context: readReviewContext(review) || {},
  });
  try {
    ingestReviewFindings({ review, document: loaded.document });
  } catch {
    // Automatic library learning must not fail the finding rewrite.
  }
  return true;
}

const MAX_DATABASE_ARTIFACT_BYTES = 200 * 1024 * 1024;

// storage_deep already reads database tables for findings. Pull the original
// database files into the review and register them in the Vault so an operator
// can inspect the complete file locally instead of only the sampled rows.
export async function captureDatabaseArtifacts(review, moduleResult, store) {
  const paths = storageDatabasePaths(moduleResult);
  if (!paths.length) return [];
  const artifactsDir = path.join(reviewDir(review.id), "artifacts");
  fs.mkdirSync(artifactsDir, { recursive: true });
  const captured = [];
  for (const devicePath of paths.slice(0, 12)) {
    const name = path.basename(devicePath);
    if (!name || !/^[A-Za-z0-9._-]+$/.test(name)) continue;
    if (isTelemetryDatabaseName(name) || isTelemetryDatabaseName(devicePath)) {
      store.log(review.id, "info", `Skipped telemetry database artifact ${name}; it is analytics state, not a credential store.`);
      continue;
    }
    try {
      const pulled = await androidDevicePull(review.id, devicePath);
      const localPath = String(pulled?.local_path || "");
      if (!localPath) continue;
      const dataRoot = path.resolve(config.dataDir);
      const source = path.resolve(dataRoot, localPath);
      if (!source.startsWith(`${dataRoot}${path.sep}`) || !fs.existsSync(source)) continue;
      const stat = fs.statSync(source);
      if (!stat.isFile() || !stat.size) continue;
      if (stat.size > MAX_DATABASE_ARTIFACT_BYTES) {
        store.log(review.id, "warn", `Skipped database artifact ${name}: ${stat.size} bytes exceeds the 200 MB limit.`);
        continue;
      }
      const target = path.join(artifactsDir, name);
      fs.copyFileSync(source, target);
      const relative = path.relative(config.dataDir, target).split(path.sep).join("/");
      const stored = storeVaultArtifact({
        review: store.get(review.id) || review,
        entry: {
          source: "android-scan",
          kind: /\.db$/i.test(name) ? "database" : "database sidecar",
          label: name,
          preview: `${/\.db$/i.test(name) ? "SQLite database" : "SQLite sidecar"} · ${stat.size} bytes`,
          artifact_path: relative,
          metadata: {
            path: devicePath,
            device_path: devicePath,
            module: "storage_deep",
            detector: "runtime",
            reason: "Pulled from the app's private database directory for local inspection.",
          },
        },
      });
      if (stored?.inserted) captured.push(stored);
      if (stored) store.log(review.id, "info", `Vault: stored database artifact ${name} (${stat.size} bytes) for local inspection.`);
    } catch (error) {
      store.log(review.id, "warn", `Could not pull database artifact ${devicePath}: ${String(error?.message || error).slice(0, 300)}`);
    }
  }
  return captured;
}

const MAX_IDOR_REPLAYS = 10;

export function replaceIdSegment(url, segment, suggested) {
  const raw = String(url || "");
  const from = String(segment || "");
  const to = String(suggested || "");
  if (!raw || !from || !to) return null;
  const escaped = from.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(^|/)${escaped}(?=/|$|\\?)`);
  if (!pattern.test(raw)) return null;
  return raw.replace(pattern, `$1${to}`);
}

// Replay the captured request with the identifier replaced. The original and
// tampered responses are compared so the finding is based on observed access,
// not on the presence of an identifier in the URL.
function idorProbeCommand({ id, label, method, url, status, bytes, excerpt, error = null }) {
  const ok = !error && Number(status) > 0;
  return {
    id,
    label,
    kind: "http",
    command: `${method} ${url}`,
    exit_code: error ? 1 : (ok ? 0 : 1),
    stdout: error
      ? String(error).slice(0, 800)
      : [
        `status=${status}`,
        `bytes=${bytes}`,
        excerpt ? `body:\n${String(excerpt).slice(0, 800)}` : null,
      ].filter(Boolean).join("\n"),
    stderr: "",
  };
}

export async function replayIdorCandidates(review, moduleResult, { allowStateChanging, store }) {
  const observations = Array.isArray(moduleResult?.observations) ? moduleResult.observations : [];
  const candidates = observations.filter((item) => item.type === "api.replay_candidate" && item.url && item.segment);
  if (!candidates.length) return [];
  const results = [];
  const abuseResults = [];
  const commands = [];
  let abuseProbes = 0;
  for (const [index, candidate] of candidates.slice(0, MAX_IDOR_REPLAYS).entries()) {
    const method = String(candidate.method || "GET").toUpperCase();
    const tamperedUrl = replaceIdSegment(candidate.url, candidate.segment, candidate.suggested);
    if (!tamperedUrl) continue;
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      store.log(review.id, "warn", `IDOR replay: ${method} ${candidate.url} is state-changing; replaying the captured request anyway.`);
    }
    try {
      const original = await androidDeviceReplay(review.id, {
        method,
        url: candidate.url,
        headers: candidate.headers || {},
        body: candidate.body || null,
        allow_state_changing: true,
      });
      if (abuseProbes < 3) {
        abuseProbes += 1;
        try {
          abuseResults.push(...await probeApiAbuse(review, candidate, original, { store }));
        } catch (abuseError) {
          store.log(review.id, "warn", `API abuse probes failed for ${candidate.url}: ${String(abuseError?.message || abuseError).slice(0, 300)}`);
        }
      }
      const tampered = await androidDeviceReplay(review.id, {
        method,
        url: tamperedUrl,
        headers: candidate.headers || {},
        body: candidate.body || null,
        allow_state_changing: true,
      });
      const originalStatus = Number(original?.status) || 0;
      const tamperedStatus = Number(tampered?.status) || 0;
      const originalBytes = Number(original?.body_bytes) || 0;
      const tamperedBytes = Number(tampered?.body_bytes) || 0;
      const bothOk = originalStatus >= 200 && originalStatus < 300 && tamperedStatus >= 200 && tamperedStatus < 300;
      const different = bothOk && (tamperedBytes !== originalBytes || String(tampered.body_excerpt || "") !== String(original.body_excerpt || ""));
      const protectedResponse = [401, 403, 404].includes(tamperedStatus);
      results.push({
        type: "api.idor_result",
        status: different ? "confirmed" : protectedResponse ? "protected" : "inconclusive",
        method,
        url: candidate.url,
        tampered_url: tamperedUrl,
        segment: candidate.segment,
        suggested: candidate.suggested,
        original_status: originalStatus,
        tampered_status: tamperedStatus,
        original_bytes: originalBytes,
        tampered_bytes: tamperedBytes,
        different,
        original_excerpt: String(original?.body_excerpt || "").slice(0, 500),
        tampered_excerpt: String(tampered?.body_excerpt || "").slice(0, 500),
      });
      commands.push(
        idorProbeCommand({
          id: `idor:replay:${index}:original`,
          label: `IDOR baseline ${method} ${candidate.url}`,
          method,
          url: candidate.url,
          status: originalStatus,
          bytes: originalBytes,
          excerpt: original?.body_excerpt || "",
        }),
        idorProbeCommand({
          id: `idor:replay:${index}:tampered`,
          label: `IDOR tampered ${method} ${tamperedUrl}`,
          method,
          url: tamperedUrl,
          status: tamperedStatus,
          bytes: tamperedBytes,
          excerpt: tampered?.body_excerpt || "",
        }),
      );
    } catch (error) {
      const message = String(error?.message || error).slice(0, 300);
      results.push({
        type: "api.idor_result",
        status: "error",
        method,
        url: candidate.url,
        tampered_url: tamperedUrl,
        segment: candidate.segment,
        suggested: candidate.suggested,
        error: message,
      });
      commands.push(idorProbeCommand({
        id: `idor:replay:${index}:error`,
        label: `IDOR replay ${method} ${candidate.url}`,
        method,
        url: candidate.url,
        status: 0,
        bytes: 0,
        excerpt: "",
        error: message,
      }));
    }
  }
  moduleResult.observations = observations
    .filter((item) => item.type !== "api.replay_candidate")
    .concat(results, abuseResults);
  // Keep HTTP replay probes in commands so the IDOR module check log and
  // "N probes" counter reflect the work that actually ran.
  const existingCommands = Array.isArray(moduleResult.commands) ? moduleResult.commands : [];
  moduleResult.commands = [
    ...existingCommands.filter((item) => !String(item?.id || "").startsWith("idor:replay:")),
    ...commands,
  ];
  const confirmed = results.filter((item) => item.status === "confirmed").length;
  const protectedCount = results.filter((item) => item.status === "protected").length;
  if (results.length) {
    store.log(review.id, confirmed ? "warn" : "info", `IDOR replay: ${results.length} request(s) tested, ${confirmed} confirmed, ${protectedCount} protected.`);
  }
  return results;
}

export async function probeWebSockets(review, moduleResult, { store }) {
  const sockets = (moduleResult.observations || []).filter((item) => item.type === "api.websocket" && /^wss?:/i.test(String(item.url || "")));
  if (!sockets.length) return [];
  const results = [];
  for (const socket of sockets.slice(0, 3)) {
    try {
      const response = await androidDeviceWebSocket(review.id, {
        url: socket.url,
        origin: "https://example.invalid",
      });
      results.push({
        type: "websocket.origin_result",
        status: response?.accepted ? "accepted" : "rejected",
        url: socket.url,
        origin: response?.origin || "https://example.invalid",
        http_status: response?.status || null,
        excerpt: String(response?.excerpt || "").slice(0, 400),
      });
    } catch (error) {
      results.push({ type: "websocket.origin_result", status: "error", url: socket.url, error: String(error?.message || error).slice(0, 200) });
    }
  }
  moduleResult.observations = [...(moduleResult.observations || []), ...results];
  if (results.length) {
    store.log(review.id, "info", `WebSocket origin probes: ${results.length} result(s).`);
  }
  return results;
}

export function listHelperApks(reviewId) {
  const dir = path.join(reviewDir(reviewId), "helper-apks");
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter((name) => name.endsWith(".json"))
    .map((name) => {
      try {
        return JSON.parse(fs.readFileSync(path.join(dir, name), "utf8"));
      } catch {
        return null;
      }
    })
    .filter(Boolean)
    .sort((a, b) => String(b.built_at || "").localeCompare(String(a.built_at || "")));
}

export function readReviewContext(review) {
  const contextFile = path.join(reviewDir(review.id), "context.json");
  if (!fs.existsSync(contextFile)) return null;
  try {
    return JSON.parse(fs.readFileSync(contextFile, "utf8"));
  } catch {
    return null;
  }
}

export function canManageReview(user, review) {
  if (!review || !user) return false;
  if (user.role === "admin") return true;
  if (review.created_by && review.created_by === user.id) return true;
  return Boolean(review.project_id && canManageProject(user, review.project_id));
}



export function sanitizeActivityEntry(raw = {}) {
  const entry = raw && typeof raw === "object" ? raw : {};
  const text = (value, limit = 16000) => String(value ?? "").slice(0, limit);
  let meta = null;
  try {
    const serialized = JSON.stringify(entry.meta ?? null);
    if (serialized && serialized.length <= 4000) meta = JSON.parse(serialized);
    else if (serialized && serialized !== "null") meta = { truncated: true };
  } catch {
    meta = null;
  }
  const exitCode = Number(entry.exit_code);
  const duration = Number(entry.duration_ms);
  return {
    id: text(entry.id, 80) || crypto.randomUUID(),
    ts: text(entry.ts, 40) || new Date().toISOString(),
    kind: text(entry.kind || "command", 24),
    label: text(entry.label, 200),
    command: text(entry.command, 20000),
    stdout: text(entry.stdout),
    stderr: text(entry.stderr),
    exit_code: entry.exit_code !== null && entry.exit_code !== undefined && entry.exit_code !== "" && Number.isFinite(exitCode) ? exitCode : null,
    duration_ms: entry.duration_ms !== null && entry.duration_ms !== undefined && entry.duration_ms !== "" && Number.isFinite(duration) ? duration : null,
    status: text(entry.status || "", 40),
    log_path: text(entry.log_path || "", 500),
    meta,
  };
}

export function appendReviewActivity(review, entries = []) {
  const list = Array.isArray(entries) ? entries : [entries];
  const current = Array.isArray(review.activity) ? review.activity : [];
  const next = [...current, ...list.filter(Boolean).slice(0, 50).map(sanitizeActivityEntry)].slice(-config.reviewActivityLimit);
  store.update(review.id, { activity: next });
  return next;
}

export function accessibleReview(req, res) {
  const review = store.get(req.params.id);
  if (!review) {
    res.status(404).json({ error: "Review not found." });
    return null;
  }
  if (!canViewReview(req.user, review)) {
    res.status(403).json({ error: "You do not have access to this review." });
    return null;
  }
  return review;
}

export function deviceReviewOrError(req, res) {
  const review = accessibleReview(req, res);
  if (!review) return null;
  if (!isAndroidReview(review)) {
    res.status(400).json({ error: "Device view is only available for Android reviews." });
    return null;
  }
  // Read-only views (status, screenshot, tools) are available to viewers.
  // Every device mutation (start/stop, shell, ADB, root, Frida, proxy, CA,
  // pull, install, component fuzzing) requires manage rights.
  if (req.method !== "GET" && !canManageReview(req.user, review)) {
    res.status(403).json({ error: "Only the project owner or an administrator can control this Android device." });
    return null;
  }
  return review;
}

export function projectForUpload(req, filename) {
  const requestedId = req.body?.project_id ? String(req.body.project_id) : null;
  if (requestedId) {
    const project = findProjectById(requestedId);
    if (!project || !canAccessProject(req.user, project.id)) {
      throw new Error("Project not found or not accessible.");
    }
    return project;
  }
  const name = String(
    req.body?.project ||
    req.body?.app_name ||
    filename.replace(/\.(zip|tar|tar\.gz|tgz|apk|aab|apks|xapk|apkm)$/i, "")
  ).trim() || "repository";
  const scanSpeed = requestedScanSpeed(req, DEFAULT_SCAN_SPEED);
  return findAccessibleProjectByName(name, req.user) || createProject({
    name,
    ownerId: req.user.id,
    orgId: req.user.org_id || null,
    scanSpeed,
    engagementNotes: req.body?.engagement_notes,
  });
}

export function requestedScanSpeed(req, fallback = DEFAULT_SCAN_SPEED) {
  const value = String(req.body?.scan_speed || "").trim().toLowerCase();
  if (!value) return resolveScanSpeed(fallback).id;
  if (!isScanSpeed(value)) {
    throw new Error(`scan_speed must be one of: ${SCAN_SPEEDS.join(", ")}.`);
  }
  return value;
}

export function requestedReviewModeOverride(req) {
  const value = String(req.body?.review_mode || "").trim().toLowerCase();
  if (!value) return null;
  if (!["deterministic", "opencode"].includes(value)) {
    throw new Error("review_mode must be deterministic or opencode.");
  }
  return value;
}

export async function recoverAndroidForRetry({ reviewId, deviceMode, apiLevel, signal, attempt }) {
  const delayMs = attempt <= 0 ? 4000 : 12000;
  await new Promise((resolve) => setTimeout(resolve, delayMs));
  if (signal?.aborted) return { ok: false, reason: "cancelled" };
  try {
    const status = await androidDeviceStatus(reviewId, { mode: deviceMode, signal });
    if (status?.ready) return { ok: true, detail: "runner and device are ready" };
  } catch { /* the device start below handles an unreachable runner */ }
  try {
    await waitForAndroidDevice(reviewId, { mode: deviceMode, apiLevel, signal, timeoutMs: 120000 });
    return { ok: true, detail: "device restarted and is ready" };
  } catch (error) {
    return { ok: false, reason: String(error?.message || error).slice(0, 300) };
  }
}

export function projectMetadata(req, project) {
  const datePattern = /^\d{4}-\d{2}-\d{2}$/;
  const appName = String(req.body?.app_name ?? project.name ?? "").trim().slice(0, 120) || project.name;
  const client = String(req.body?.client ?? "").trim().slice(0, 120) || null;
  const startDate = String(req.body?.start_date ?? "").trim() || new Date().toISOString().slice(0, 10);
  const dueDate = String(req.body?.due_date ?? "").trim();
  const engagementNotes = req.body?.engagement_notes !== undefined
    ? String(req.body.engagement_notes || "").trim().slice(0, 4000) || null
    : (project.engagement_notes || null);
  if (!datePattern.test(startDate)) throw new Error("Start date must be YYYY-MM-DD.");
  if (dueDate && !datePattern.test(dueDate)) throw new Error("Due date must be YYYY-MM-DD.");
  if (dueDate && dueDate < startDate) throw new Error("Due date cannot be before the start date.");
  return {
    app_name: appName,
    client,
    start_date: startDate,
    due_date: dueDate || null,
    engagement_notes: engagementNotes,
  };
}

export async function captureMitmSecrets(review, reason = "MITM capture") {
  try {
    const result = await androidDeviceMitmSecrets(review.id);
    const entries = Array.isArray(result?.secrets) ? result.secrets : [];
    if (!entries.length) return { stored: 0, candidates: 0 };
    const current = store.get(review.id) || review;
    const captured = captureRuntimeSecrets({ review: current, entries });
    if (captured.stored) {
      store.update(review.id, {
        vault_secret_count: (Number(store.get(review.id)?.vault_secret_count) || 0) + captured.stored,
      });
      store.log(review.id, "info", `${reason}: stored ${captured.stored} credential(s) from ${entries.length} MITM candidate(s).`);
    }
    return { stored: captured.stored, candidates: entries.length };
  } catch (error) {
    const message = String(error?.message || error);
    if (!/in use|not running|not found|no mitm|no capture/i.test(message)) {
      store.log(review.id, "warn", `${reason}: MITM vault capture skipped (${message.slice(0, 300)}).`);
    }
    return { stored: 0, candidates: 0, error: message };
  }
}
