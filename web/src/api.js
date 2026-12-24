const IGNORED_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt",
  ".venv", "venv", "__pycache__", "target", "vendor", "data", "certs", "__MACOSX",
]);

const SENSITIVE_BASENAMES = new Set([
  ".env", ".env.local", ".env.production", ".env.development", ".ds_store", "opencode-auth.json", "opencode-auth",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
]);

const SENSITIVE_EXTENSIONS = new Set([
  ".pem", ".key", ".p12", ".pfx", ".jks",
  ".db", ".sqlite", ".sqlite3", ".log",
]);

const PACKAGE_ARCHIVE_RE = /\.(zip|apk|aab|apks|xapk|apkm|ipa)$/i;

export const LIMITS = {
  // The server treats 0 as unlimited. Keep the browser guard finite so file
  // arrays stay serializable, but far above any practical application size.
  maxFiles: Number.MAX_SAFE_INTEGER - 1,
  maxUploadBytes: Number.MAX_SAFE_INTEGER - 1,
  maxFileBytes: Number.MAX_SAFE_INTEGER - 1,
};

function classifyPath(path) {
  const parts = String(path || "").replace(/\\/g, "/").split("/").filter(Boolean);
  if (parts.some((part) => IGNORED_DIRS.has(part.toLowerCase()))) return "ignored";
  const base = (parts[parts.length - 1] || "").toLowerCase();
  if (SENSITIVE_BASENAMES.has(base) || base.startsWith(".env.")) return "sensitive";
  if (SENSITIVE_EXTENSIONS.has(base.slice(base.lastIndexOf(".")))) return "sensitive";
  return "normal";
}

function normalizePath(path) {
  return String(path || "").replace(/\\/g, "/").replace(/^\/+/, "");
}

async function readDirectoryEntry(entry, prefix, out, skipped, sensitive) {
  if (out.length >= LIMITS.maxFiles) throw new Error("Too many files. Maximum is 50,000.");
  const entryPath = normalizePath(`${prefix}${entry.name}`);
  if (entry.isDirectory && classifyPath(entryPath) === "ignored") {
    skipped.count += 1;
    return;
  }
  if (entry.isFile) {
    const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
    const relative = normalizePath(`${prefix}${entry.name}`);
    const kind = classifyPath(relative);
    if (kind === "ignored") {
      skipped.count += 1;
      return;
    }
    if (kind === "sensitive") {
      sensitive.push({ path: relative, size: file.size, file });
      skipped.count += 1;
      return;
    }
    if (!PACKAGE_ARCHIVE_RE.test(relative) && file.size > LIMITS.maxFileBytes) throw new Error(`File is too large: ${relative}`);
    out.push({ file, path: relative });
    return;
  }
  if (entry.isDirectory) {
    const reader = entry.createReader();
    const children = [];
    while (true) {
      const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      if (!batch.length) break;
      children.push(...batch);
    }
    for (const child of children) {
      await readDirectoryEntry(child, `${prefix}${entry.name}/`, out, skipped, sensitive);
    }
  }
}

export async function collectDroppedItems(items) {
  const out = [];
  const sensitive = [];
  const skipped = { count: 0 };
  for (const item of items) {
    if (item.kind !== "file") continue;
    const entry = item.webkitGetAsEntry?.();
    if (!entry) {
      const file = item.getAsFile?.();
      if (file) {
        const relative = normalizePath(file.name);
        if (classifyPath(relative) === "sensitive") sensitive.push({ path: relative, size: file.size, file });
        else out.push({ file, path: relative });
      }
      continue;
    }
    await readDirectoryEntry(entry, "", out, skipped, sensitive);
  }
  return { files: out, skipped: skipped.count, sensitive };
}

export function filesFromInput(fileList) {
  const files = [];
  const sensitive = [];
  let skipped = 0;
  for (const file of fileList || []) {
    const relative = normalizePath(file.webkitRelativePath || file.name);
    const kind = classifyPath(relative);
    if (kind === "ignored") {
      skipped += 1;
      continue;
    }
    if (kind === "sensitive") {
      sensitive.push({ path: relative, size: file.size, file });
      skipped += 1;
      continue;
    }
    if (!PACKAGE_ARCHIVE_RE.test(relative) && file.size > LIMITS.maxFileBytes) throw new Error(`File is too large: ${relative}`);
    files.push({ file, path: relative });
  }
  return { files, skipped, sensitive };
}

export function uploadReview({
  archive,
  files,
  sensitive,
  name,
  enrich,
  review_mode,
  scan_speed,
  ai_only,
  project_id,
  repo_url,
  contextNote,
  app_name,
  client,
  start_date,
  due_date,
  engagement_notes,
  hide_results,
  companion_archive = null,
  companion_files = null,
  mapping = null,
}, onProgress) {
  const form = new FormData();
  form.append("enrich", enrich === false ? "false" : "true");
  if (review_mode) form.append("review_mode", String(review_mode));
  if (scan_speed) form.append("scan_speed", String(scan_speed));
  if (ai_only !== undefined && ai_only !== null) form.append("ai_only", ai_only ? "true" : "false");
  if (project_id) form.append("project_id", String(project_id));
  form.append("context_note", String(contextNote || "").slice(0, 4000));
  if (app_name) form.append("app_name", String(app_name).slice(0, 120));
  if (client) form.append("client", String(client).slice(0, 120));
  if (start_date) form.append("start_date", String(start_date));
  if (due_date) form.append("due_date", String(due_date));
  if (engagement_notes) form.append("engagement_notes", String(engagement_notes).slice(0, 4000));
  if (hide_results) form.append("hide_results", "true");
  if (repo_url) {
    form.append("mode", "url");
    form.append("repo_url", String(repo_url).trim());
  } else if (archive) {
    form.append("mode", "zip");
    form.append("archive", archive);
  } else {
    form.append("mode", "files");
    form.append("name", name || "directory upload");
    form.append("manifest", JSON.stringify(files.map((item) => item.path)));
    form.append("sensitive_artifacts", JSON.stringify(sensitive || []));
    for (const item of files) form.append("files", item.file);
  }
  if (companion_archive) {
    form.append("companion_archive", companion_archive);
  } else if (Array.isArray(companion_files) && companion_files.length) {
    form.append("companion_manifest", JSON.stringify(companion_files.map((item) => item.path)));
    for (const item of companion_files) form.append("companion_files", item.file);
  }
  if (mapping) form.append("mapping", mapping);

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/reviews");
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && onProgress) onProgress(event.loaded / event.total);
    };
    xhr.onload = () => {
      let body = null;
      try { body = JSON.parse(xhr.responseText || "{}"); } catch { /* ignore */ }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body.review);
      } else {
        reject(new Error(body?.error || `Upload failed (${xhr.status}).`));
      }
    };
    xhr.onerror = () => reject(new Error("Upload failed. Check that the API is running."));
    xhr.send(form);
  });
}

async function request(path, options = {}, retried = false) {
  const response = await fetch(path, options);
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = null; }
  if (response.status === 429 && !retried && (!options.method || String(options.method).toUpperCase() === "GET")) {
    const retryAfter = Number(response.headers.get("retry-after")) || 1;
    await new Promise((resolve) => setTimeout(resolve, Math.min(5000, retryAfter * 1000)));
    return request(path, options, true);
  }
  if (!response.ok) {
    const error = new Error(body?.error || `Request failed (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return body;
}

export function updateProjectSettings(id, payload) {
  return request(`/api/reviews/projects/${encodeURIComponent(id)}/settings`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.project);
}

export function getProjectAgent(projectId, reviewId = null) {
  const query = reviewId ? `?review_id=${encodeURIComponent(reviewId)}` : "";
  return request(`/api/projects/${encodeURIComponent(projectId)}/agent${query}`);
}

export function sendProjectAgentMessage(projectId, payload) {
  return request(`/api/projects/${encodeURIComponent(projectId)}/agent`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function resetProjectAgent(projectId) {
  return request(`/api/projects/${encodeURIComponent(projectId)}/agent`, { method: "DELETE" });
}

export function getReviewVersions(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/versions`).then((body) => body.versions || []);
}

export function getApkManifest(id) {
  assertReviewId(id);
  return fetch(`/api/reviews/${encodeURIComponent(id)}/apk/manifest`, { credentials: "same-origin" })
    .then(async (response) => {
      const text = await response.text();
      if (response.ok) return text;
      let body = null;
      try { body = JSON.parse(text); } catch { /* plain text error */ }
      const error = new Error(body?.error || `Request failed (${response.status}).`);
      error.status = response.status;
      throw error;
    });
}

export function getApkTree(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/apk/tree`);
}

export function getApkEntry(id, entryPath) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/apk/file?path=${encodeURIComponent(entryPath)}`);
}

export function getApkDecodedTree(id, kind) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/apk/decoded/tree?kind=${encodeURIComponent(kind)}`);
}

export function getApkDecodedFile(id, kind, entryPath) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/apk/decoded/file?kind=${encodeURIComponent(kind)}&path=${encodeURIComponent(entryPath)}`);
}

export function getApkPseudoMapping(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/apk/unmangled`);
}

export function generateApkPseudoMapping(id, force = false) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/apk/unmangled`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ force }),
  });
}

export function decodeApk(id, kind, force = false) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/apk/decode`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ kind, force }),
  });
}

export function apkManifestUrl(id, download = false) {
  return `/api/reviews/${encodeURIComponent(id)}/apk/manifest${download ? "?download=1" : ""}`;
}

export function apkFileUrl(id, entryPath, { download = false, raw = true } = {}) {
  const params = new URLSearchParams({ path: entryPath });
  if (raw) params.set("raw", "1");
  if (download) params.set("download", "1");
  return `/api/reviews/${encodeURIComponent(id)}/apk/file?${params.toString()}`;
}

export function getIosInfo(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/ios/info`).then((body) => body.ios || null);
}

export function getIosTree(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/ios/tree`);
}

export function getIosEntry(id, entryPath) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/ios/file?path=${encodeURIComponent(entryPath)}`);
}

export function iosFileUrl(id, entryPath, { download = false } = {}) {
  const params = new URLSearchParams({ path: entryPath, raw: "1" });
  if (download) params.set("download", "1");
  return `/api/reviews/${encodeURIComponent(id)}/ios/file?${params.toString()}`;
}

export function getReview(id) {
  const signal = typeof AbortSignal !== "undefined" && AbortSignal.timeout
    ? AbortSignal.timeout(20000)
    : undefined;
  return request(`/api/reviews/${encodeURIComponent(id)}`, signal ? { signal, cache: "no-store" } : { cache: "no-store" }).then((body) => body.review);
}

export function getScanRules(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/scan-rules`).then((body) => body.catalog);
}

export function getRequestMap(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/request-map`);
}

export function getProjects() {
  return request("/api/reviews/projects").then((body) => body.projects || []);
}

export function getDashboard() {
  return request("/api/reviews/dashboard");
}

export function getLibrarySummary() {
  return request("/api/library/summary");
}

export function getLibraryEntries({ q = "", family = "", status = "", sort = "last_seen", dir = "desc", limit = 100, offset = 0 } = {}) {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (family) params.set("family", family);
  if (status) params.set("status", status);
  if (sort) params.set("sort", sort);
  if (dir) params.set("dir", dir);
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  return request(`/api/library?${params.toString()}`);
}

export function getLibraryClass(id) {
  return request(`/api/library/classes/${encodeURIComponent(id)}`);
}



export function deleteAndroidScan(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan`, { method: "DELETE" }).then((body) => body.review);
}

export function deleteDynamicVerification(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/verify`, { method: "DELETE" }).then((body) => body.review);
}

export function deleteWebScan(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/web-scan`, { method: "DELETE" }).then((body) => body.review);
}

export function getRunHistory(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/run-history`).then((body) => body.runs || []);
}

export function getRunHistoryRun(id, runId) {
  return request(`/api/reviews/${encodeURIComponent(id)}/run-history/${encodeURIComponent(runId)}`).then((body) => body.run);
}

export function deleteRunHistoryRun(id, runId) {
  return request(`/api/reviews/${encodeURIComponent(id)}/run-history/${encodeURIComponent(runId)}`, { method: "DELETE" }).then((body) => body.runs || []);
}

export function clearRunHistory(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/run-history`, { method: "DELETE" }).then((body) => body.runs || []);
}

export function getAndroidRunnerDevice() {
  return request("/api/reviews/android-runner/device").then((body) => body.device);
}

export function getAndroidRunnerPool() {
  return request("/api/reviews/android-runner/pool");
}

export function getAndroidExternalDevices() {
  return request("/api/reviews/android-runner/external-devices");
}

export function saveAndroidExternalDevices(payload) {
  return request("/api/reviews/android-runner/external-devices", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function controlAndroidRunnerPool(name, action) {
  return request(`/api/reviews/android-runner/pool/${encodeURIComponent(name)}/${encodeURIComponent(action)}`, { method: "POST" });
}

export function resetAndroidRunnerDevice() {
  return request("/api/reviews/android-runner/device/reset", { method: "POST" }).then((body) => body.device);
}

export function startAndroidRunnerDevice() {
  return request("/api/reviews/android-runner/device/start", { method: "POST" }).then((body) => body.device);
}

export function stopAndroidRunnerDevice() {
  return request("/api/reviews/android-runner/device/stop", { method: "POST" }).then((body) => body.device);
}

export function sendAndroidRunnerInput(payload) {
  return request("/api/reviews/android-runner/device/input", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
}

export async function getAndroidRunnerScreenshot() {
  const response = await fetch("/api/reviews/android-runner/device/screenshot", { cache: "no-store" });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || `Screenshot request failed (${response.status}).`);
  }
  return response.blob();
}

export function restartAndroidHost() {
  return request("/api/reviews/android-runner/restart", { method: "POST" });
}

export function getRunnerLogs(service, tail = 300) {
  return request(`/api/reviews/${encodeURIComponent(service)}/logs?tail=${encodeURIComponent(tail)}`);
}

export function startAndroidHost() {
  return request("/api/reviews/android-runner/start", { method: "POST" });
}

export function stopAndroidHost() {
  return request("/api/reviews/android-runner/stop", { method: "POST" });
}

export function startWebRunnerHost() {
  return request("/api/reviews/web-runner/start", { method: "POST" });
}

export function stopWebRunnerHost() {
  return request("/api/reviews/web-runner/stop", { method: "POST" });
}

export function restartWebRunnerHost() {
  return request("/api/reviews/web-runner/restart", { method: "POST" });
}

export async function getAuth() {
  const response = await fetch("/api/auth/me");
  if (response.status === 401) return { authenticated: false, enabled: true };
  if (!response.ok) {
    const error = new Error(response.status === 429 ? "Too many requests. Try again later." : "Could not check authentication.");
    error.status = response.status;
    throw error;
  }
  return response.json();
}

export function setupAdmin({ name, email, password, workspace_name = "", setup_token = "" }) {
  return request("/api/auth/setup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, email, password, workspace_name, setup_token }),
  });
}

export function login(email, password) {
  return request("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
}

export function logout() {
  return request("/api/auth/logout", { method: "POST" });
}

export function changePassword(currentPassword, newPassword) {
  return request("/api/auth/password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
}

export function getSettings() {
  return request("/api/settings").then((body) => body.settings);
}

export function getBranding() {
  return request("/api/branding").then((body) => body.branding);
}

export function updateSettings(patch) {
  return request("/api/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  }).then((body) => body.settings);
}

export function refreshModelCatalog() {
  return request("/api/settings/models/refresh", { method: "POST" });
}

export function testLlmConnection(payload) {
  return request("/api/settings/llm/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function getAdminRoles() {
  return request("/api/admin/roles");
}

export function createAdminRole(role) {
  return request("/api/admin/roles", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(role),
  }).then((body) => body.role);
}

export function updateAdminRole(id, role) {
  return request(`/api/admin/roles/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(role),
  }).then((body) => body.role);
}

export function deleteAdminRole(id) {
  return request(`/api/admin/roles/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function getAdminUsers() {
  return request("/api/admin/users").then((body) => body.users || []);
}

export function createAdminUser(user) {
  return request("/api/admin/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(user),
  });
}

export function updateAdminUser(id, patch) {
  return request(`/api/admin/users/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
}

export function deleteAdminUser(id) {
  return request(`/api/admin/users/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function getAdminAudit(limit = 500) {
  return request(`/api/admin/audit?limit=${encodeURIComponent(limit)}`).then((body) => body.events || []);
}

export function getAdminUsage() {
  return request("/api/admin/usage").then((body) => body.events || []);
}

export function getAdminSessions() {
  return request("/api/admin/sessions").then((body) => body.sessions || []);
}

export function revokeAdminSession(id) {
  return request(`/api/admin/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function getAdminProjects() {
  return request("/api/admin/projects").then((body) => body.projects || []);
}

export function deleteProject(id) {
  return request(`/api/reviews/projects/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function addProjectMember(id, email) {
  return request(`/api/reviews/projects/${encodeURIComponent(id)}/members`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
}

export function removeProjectMember(id, userId) {
  return request(`/api/reviews/projects/${encodeURIComponent(id)}/members/${encodeURIComponent(userId)}`, {
    method: "DELETE",
  });
}

export function cancelReview(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/cancel`, { method: "POST" });
}

export function pauseReview(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/pause`, { method: "POST" }).then((body) => body.review);
}

export function resumeReview(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/resume`, { method: "POST" }).then((body) => body.review);
}

export function restartReview(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/restart`, { method: "POST" }).then((body) => body.review);
}

export function startScan(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/start`, { method: "POST" }).then((body) => body.review);
}

export function updateReviewMetadata(id, patch) {
  return request(`/api/reviews/${encodeURIComponent(id)}/metadata`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  }).then((body) => body.review);
}

export function rerunReview(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/rerun`, { method: "POST" }).then((body) => body.review);
}

export function deleteReview(id) {
  return fetch(`/api/reviews/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function reportUrl(id, download = false) {
  return `/api/reviews/${encodeURIComponent(id)}/report${download ? "?download=1" : ""}`;
}

export function sourceViewerUrl(id, filePath, line = 1, findingId = null) {
  const params = new URLSearchParams({ view: "source", review: id, path: filePath || "", line: String(line || 1) });
  if (findingId) params.set("finding", findingId);
  return `/?${params.toString()}`;
}

export function getSourceRoots(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/source/roots`).then((body) => body.roots || []);
}

export function resolveSourcePath(id, filePath, root = "auto") {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/source/resolve?root=${encodeURIComponent(root)}&path=${encodeURIComponent(filePath)}`);
}

export function getSourceTree(id, root = "auto", dirPath = "") {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/source/tree?root=${encodeURIComponent(root)}&path=${encodeURIComponent(dirPath)}`);
}

export function getSourceFile(id, filePath, root = "auto", options = {}) {
  assertReviewId(id);
  const params = new URLSearchParams({ root: root || "auto", path: String(filePath || "") });
  if (options.line) params.set("line", String(options.line));
  if (options.context) params.set("context", String(options.context));
  return request(`/api/reviews/${encodeURIComponent(id)}/source/file?${params.toString()}`);
}

export function findingsUrl(id) {
  return `/api/reviews/${encodeURIComponent(id)}/findings`;
}

export function bundleUrl(id) {
  return `/api/reviews/${encodeURIComponent(id)}/bundle`;
}


export function getFindingFeedback(id, findingId) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}/feedback`);
}

export function saveFindingFeedback(id, findingId, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}/feedback`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
}

export function getFeedbackSummary(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/feedback/summary`).then((body) => body.summary);
}

export function getFeedbackSuppressions(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/feedback/suppressions`).then((body) => body.suppressions || []);
}


export function runFrameworkAction(id, action) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/framework-action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action }),
  }).then((body) => body.result);
}

export function frameworkArtifactUrl(id, relativePath) {
  assertReviewId(id);
  return `/api/reviews/${encodeURIComponent(id)}/framework/artifact?path=${encodeURIComponent(relativePath)}`;
}

export function getFindings(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/findings-data`);
}

export function getValueAudit(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/value-audit`);
}

export function getAttackPaths(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths`);
}

export function generateAttackPaths(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/generate`, { method: "POST" });
}

export function runAttackPath(id, pathId, allowStateChanging = false, deviceMode = null) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/${encodeURIComponent(pathId)}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      allow_state_changing: allowStateChanging,
      ...(deviceMode ? { device_mode: deviceMode } : {}),
    }),
  });
}

export function getAttackPathRun(id, pathId) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/${encodeURIComponent(pathId)}/run`);
}

export function stopAttackPath(id, pathId) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/${encodeURIComponent(pathId)}/stop`, {
    method: "POST",
  });
}

export function completeAttackPathManual(id, pathId, status, evidence) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/${encodeURIComponent(pathId)}/manual`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status, evidence }),
  });
}

export function pauseAttackPath(id, pathId) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/${encodeURIComponent(pathId)}/pause`, { method: "POST" });
}

export function resumeAttackPath(id, pathId) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/${encodeURIComponent(pathId)}/resume`, { method: "POST" });
}

export function restartAttackPath(id, pathId, allowStateChanging = false) {
  return request(`/api/reviews/${encodeURIComponent(id)}/attack-paths/${encodeURIComponent(pathId)}/restart`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ allow_state_changing: allowStateChanging }),
  });
}

export function markFindingFalsePositive(id, findingId, falsePositive, reason = "") {
  return request(`/api/reviews/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ false_positive: falsePositive, reason }),
  }).then((body) => body.review);
}

export function markFindingsFalsePositive(id, findingIds, falsePositive, reason = "") {
  return request(`/api/reviews/${encodeURIComponent(id)}/findings`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ finding_ids: findingIds, false_positive: falsePositive, reason }),
  }).then((body) => body.review);
}

export function editFinding(id, findingId, patch) {
  return request(`/api/reviews/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
}

export function uploadFindingScreenshots(id, findingId, files, caption = "") {
  const form = new FormData();
  for (const file of files || []) form.append("screenshots", file);
  if (caption) form.append("caption", caption);
  return request(`/api/reviews/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}/screenshots`, {
    method: "POST",
    body: form,
  });
}

export function deleteFindingScreenshot(id, findingId, name) {
  return request(`/api/reviews/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}/screenshots/${encodeURIComponent(name)}`, {
    method: "DELETE",
  });
}

export function findingEvidenceUrl(id, name) {
  return `/api/reviews/${encodeURIComponent(id)}/evidence/${encodeURIComponent(name)}`;
}

export function updateReviewContext(id, contextNote) {
  return request(`/api/reviews/${encodeURIComponent(id)}/context`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ context_note: contextNote }),
  }).then((body) => body.review);
}

export function patchesUrl(id) {
  return `/api/reviews/${encodeURIComponent(id)}/patches`;
}

export function pocsUrl(id) {
  return `/api/reviews/${encodeURIComponent(id)}/pocs`;
}

export function dynamicEvidenceUrl(id) {
  return `/api/reviews/${encodeURIComponent(id)}/dynamic-evidence`;
}

export function getVault({ projectId = null, reviewId = null } = {}) {
  const params = new URLSearchParams();
  if (projectId) params.set("project_id", projectId);
  if (reviewId) params.set("review_id", reviewId);
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return request(`/api/vault${suffix}`);
}

export function addVaultEntry(payload) {
  return request("/api/vault", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function vaultDownloadUrl(id) {
  return `/api/vault/${encodeURIComponent(id)}/download`;
}

export function revealVaultEntry(id) {
  return request(`/api/vault/${encodeURIComponent(id)}/reveal`, { method: "POST" });
}

export function clearVault({ projectId = null, reviewId = null } = {}) {
  return request("/api/vault/clear", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ project_id: projectId, review_id: reviewId }),
  });
}

export function cleanupVault({ projectId = null, reviewId = null } = {}) {
  return request("/api/vault/cleanup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ project_id: projectId, review_id: reviewId }),
  });
}

export function deleteVaultEntry(id) {
  return request(`/api/vault/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function getDynamicRunner(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/dynamic-runner`);
}

function assertReviewId(id) {
  if (typeof id !== "string" || !id.trim()) {
    throw new Error("Invalid review id.");
  }
}

export function startVerification(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.review);
}

export function listReviews() {
  return request("/api/reviews").then((body) => body.reviews || []);
}

export function getAndroidScanCredentials(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan/credentials`);
}

export function saveAndroidScanCredentials(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan/credentials`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function revealAndroidScanCredentials(id, accountId = null) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan/credentials/reveal`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(accountId ? { account_id: accountId } : {}),
  });
}

export function deleteAndroidScanCredentialAccount(id, accountId) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan/credentials/accounts/${encodeURIComponent(accountId)}`, {
    method: "DELETE",
  });
}

export function getAndroidScanPlan(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan/plan`);
}

export function runAndroidScan(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.review);
}

function androidScanControl(id, action, payload = {}) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-scan/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.review);
}

export function pauseAndroidScan(id, payload = {}) {
  return androidScanControl(id, "pause", payload);
}

export function resumeAndroidScan(id, payload = {}) {
  return androidScanControl(id, "resume", payload);
}

export function approveAndroidScan(id, payload = {}) {
  return androidScanControl(id, "approve", payload);
}

export function cancelAndroidScan(id, payload = {}) {
  return androidScanControl(id, "cancel", payload);
}

export function restartAndroidScan(id, payload = {}) {
  return androidScanControl(id, "restart", payload);
}

export function getWebScan(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/web-scan`);
}

export function startWebScan(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/web-scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.review);
}

function webScanControl(id, action, payload = {}) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/web-scan/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.review);
}

export function pauseWebScan(id, payload = {}) {
  return webScanControl(id, "pause", payload);
}

export function resumeWebScan(id, payload = {}) {
  return webScanControl(id, "resume", payload);
}

export function cancelWebScan(id, payload = {}) {
  return webScanControl(id, "cancel", payload);
}

export function restartWebScan(id, payload = {}) {
  return webScanControl(id, "restart", payload);
}

export function listPlaygroundDevices() {
  return request("/api/playground");
}

export function createPlaygroundDevice(name, options = {}) {
  return request("/api/playground", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name,
      api_level: options.apiLevel,
      mode: options.mode,
      external_adb_server: options.externalAdbServer || "",
      external_serial: options.externalSerial || "",
      start: options.start === true,
    }),
  }).then((body) => body.session);
}

export function getPlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}`).then((body) => body.session);
}

export function startPlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/start`, { method: "POST" }).then((body) => body.session);
}

export function stopPlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/stop`, { method: "POST" }).then((body) => body.session);
}

export function restartPlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/restart`, { method: "POST" }).then((body) => body.session);
}

export function deletePlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function uploadPlaygroundApk(id, file) {
  const form = new FormData();
  form.append("apk", file);
  const response = await fetch(`/api/playground/${encodeURIComponent(id)}/apk`, {
    method: "POST",
    body: form,
  });
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = null; }
  if (!response.ok) throw new Error(body?.error || `Upload failed (${response.status}).`);
  return body;
}

export async function getPlaygroundScreenshot(id) {
  const response = await fetch(`/api/playground/${encodeURIComponent(id)}/screenshot`, { cache: "no-store" });
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    let message = `Screenshot failed (${response.status}).`;
    try { message = JSON.parse(text).error || message; } catch { /* ignore */ }
    throw new Error(message);
  }
  return response.blob();
}

export function sendPlaygroundInput(id, payload) {
  return request(`/api/playground/${encodeURIComponent(id)}/input`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function runPlaygroundAdb(id, command) {
  return request(`/api/playground/${encodeURIComponent(id)}/adb`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ command, manual: true }),
  }).then((body) => body.result);
}

export function uninstallPlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/uninstall`, { method: "POST" }).then((body) => body.result);
}

export function rootPlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/root`, { method: "POST" }).then((body) => body.result);
}

export function unrootPlaygroundDevice(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/unroot`, { method: "POST" }).then((body) => body.result);
}

export function runPlaygroundExec(id, command) {
  return request(`/api/playground/${encodeURIComponent(id)}/exec`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ command }),
  }).then((body) => body.result);
}

export function getPlaygroundActivity(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/activity`).then((body) => body.activity || []);
}

export function addPlaygroundActivity(id, entry) {
  return request(`/api/playground/${encodeURIComponent(id)}/activity`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ entries: Array.isArray(entry) ? entry : [entry] }),
  }).then((body) => body.activity || []);
}

export function clearPlaygroundActivity(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/activity`, {
    method: "DELETE",
  }).then((body) => body.activity || []);
}

export function pullPlaygroundFile(id, devicePath) {
  return request(`/api/playground/${encodeURIComponent(id)}/pull`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path: devicePath }),
  }).then((body) => body.result);
}

export function playgroundFileUrl(id, relativePath) {
  return `/api/playground/${encodeURIComponent(id)}/file?path=${encodeURIComponent(relativePath)}`;
}

export function getPlaygroundTools(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/tools`).then((body) => body.tools);
}

export function setPlaygroundProxy(id, action, proxy = "") {
  return request(`/api/playground/${encodeURIComponent(id)}/proxy`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, proxy }),
  }).then((body) => body.result);
}

export function installPlaygroundCa(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/ca`, { method: "POST" }).then((body) => body.result);
}

export function uploadPlaygroundCa(id, payload) {
  return request(`/api/playground/${encodeURIComponent(id)}/ca/upload`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function setPlaygroundFrida(id, action) {
  return request(`/api/playground/${encodeURIComponent(id)}/frida`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action }),
  }).then((body) => body.result);
}

export function listPlaygroundFridaScripts(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/frida/scripts`).then((body) => body.scripts || []);
}

export function uploadPlaygroundFridaScript(id, payload) {
  return request(`/api/playground/${encodeURIComponent(id)}/frida/upload`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function startPlaygroundFridaChain(id, payload) {
  return request(`/api/playground/${encodeURIComponent(id)}/frida/chain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function stopPlaygroundFridaChain(id, packageName) {
  return request(`/api/playground/${encodeURIComponent(id)}/frida/stop`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: packageName }),
  }).then((body) => body.result);
}

export function runPlaygroundScan(id, payload = {}) {
  return request(`/api/playground/${encodeURIComponent(id)}/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function getPlaygroundScan(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/scan`);
}

export function cancelPlaygroundScan(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/scan/cancel`, {
    method: "POST",
  }).then((body) => body.result);
}

export function selectPlaygroundPackage(id, packageName) {
  return request(`/api/playground/${encodeURIComponent(id)}/package`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: packageName }),
  });
}

export function getPlaygroundComponents(id, packageName = "") {
  const query = packageName ? `?package=${encodeURIComponent(packageName)}` : "";
  return request(`/api/playground/${encodeURIComponent(id)}/components${query}`).then((body) => body.result);
}

export function launchPlaygroundComponent(id, payload) {
  return request(`/api/playground/${encodeURIComponent(id)}/component`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function fuzzPlaygroundComponents(id, payload = {}) {
  return request(`/api/playground/${encodeURIComponent(id)}/fuzz-components`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.result);
}

export function unpinPlaygroundDevice(id, duration = 300) {
  return request(`/api/playground/${encodeURIComponent(id)}/unpin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ duration }),
  }).then((body) => body.result);
}

export function stopPlaygroundUnpin(id) {
  return request(`/api/playground/${encodeURIComponent(id)}/unpin/stop`, { method: "POST" }).then((body) => body.result);
}

export function getPlaygroundUnpinLog(id, log) {
  return request(`/api/playground/${encodeURIComponent(id)}/unpin/log?log=${encodeURIComponent(log)}`).then((body) => body.result);
}

export function getAndroidDeviceStatus(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/status`).then((body) => body.device);
}

export function startAndroidDevice(id, payload = {}) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.device);
}

export function stopAndroidDevice(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/stop`, { method: "POST" }).then((body) => body.device);
}

export function sendAndroidDeviceInput(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/input`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function runAndroidDeviceAdb(id, command) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/adb`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ command, manual: true }),
  }).then((body) => body.result);
}

export function getAndroidProxyFlows(id, { limit = 200, includeNoise = false } = {}) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/proxy/flows?limit=${encodeURIComponent(limit)}&include_noise=${includeNoise ? "1" : "0"}`);
}

export function replayAndroidProxy(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/proxy/replay`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function getAndroidDeviceMitmLog(id, lines = 100, includeNoise = false) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/mitm/log?lines=${encodeURIComponent(lines)}&include_noise=${includeNoise ? "1" : "0"}`);
}

export function runAndroidDeviceExec(id, command) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/exec`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ command }),
  }).then((body) => body.result);
}

export function getReviewActivity(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/activity`).then((body) => body.activity || []);
}

export function addReviewActivity(id, entry) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/activity`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ entries: Array.isArray(entry) ? entry : [entry] }),
  }).then((body) => body.activity || []);
}

export function clearReviewActivity(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/activity`, {
    method: "DELETE",
  }).then((body) => body.activity || []);
}

export function pullAndroidDeviceFile(id, devicePath) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/pull`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path: devicePath }),
  }).then((body) => body.result);
}

export function androidDeviceFileUrl(id, relativePath) {
  assertReviewId(id);
  return `/api/reviews/${encodeURIComponent(id)}/device/file?path=${encodeURIComponent(relativePath)}`;
}

export function getAndroidDeviceTools(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/tools`).then((body) => body.tools);
}

export function setAndroidDeviceProxy(id, action, proxy = "") {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/proxy`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, proxy }),
  }).then((body) => body.result);
}

export function installAndroidDeviceCa(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/ca`, { method: "POST" }).then((body) => body.result);
}

export function uploadAndroidDeviceCa(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/ca/upload`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function setAndroidDeviceFrida(id, action) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/frida`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action }),
  }).then((body) => body.result);
}

export function listAndroidDeviceFridaScripts(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/frida/scripts`).then((body) => body.scripts || []);
}

export function uploadAndroidDeviceFridaScript(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/frida/upload`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function startAndroidDeviceFridaChain(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/frida/chain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function stopAndroidDeviceFridaChain(id, packageName) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/frida/stop`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: packageName }),
  }).then((body) => body.result);
}

export function uninstallAndroidDevice(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/uninstall`, { method: "POST" }).then((body) => body.result);
}

export function cleanAndroidDevice(id, keepPackage = null) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/clean`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ keep: keepPackage || null }),
  }).then((body) => body.result);
}

export function rootAndroidDevice(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/root`, { method: "POST" }).then((body) => body.result);
}

export function unrootAndroidDevice(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/unroot`, { method: "POST" }).then((body) => body.result);
}

export function getAndroidComponents(id, packageName = "") {
  assertReviewId(id);
  const query = packageName ? `?package=${encodeURIComponent(packageName)}` : "";
  return request(`/api/reviews/${encodeURIComponent(id)}/device/components${query}`).then((body) => body.result);
}

export function launchAndroidComponent(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/component`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }).then((body) => body.result);
}

export function fuzzAndroidComponents(id, payload = {}) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/fuzz-components`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.result);
}

export function unpinAndroidDevice(id, duration = 300) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/unpin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ duration }),
  }).then((body) => body.result);
}

export function stopAndroidUnpin(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/unpin/stop`, { method: "POST" }).then((body) => body.result);
}

export function getAndroidUnpinLog(id, log) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/unpin/log?log=${encodeURIComponent(log)}`).then((body) => body.result);
}

export function installAndroidDeviceApp(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/device/install`, { method: "POST" }).then((body) => body.result);
}

export async function uploadAndroidDeviceApk(id, file) {
  assertReviewId(id);
  const form = new FormData();
  form.append("apk", file);
  const response = await fetch(`/api/reviews/${encodeURIComponent(id)}/device/install-upload`, {
    method: "POST",
    body: form,
  });
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = null; }
  if (!response.ok) throw new Error(body?.error || `Upload failed (${response.status}).`);
  return body?.result || {};
}

export async function getAndroidDeviceScreenshot(id) {
  assertReviewId(id);
  const response = await fetch(`/api/reviews/${encodeURIComponent(id)}/device/screenshot`, { cache: "no-store" });
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    let message = `Screenshot failed (${response.status}).`;
    try { message = JSON.parse(text).error || message; } catch { /* ignore */ }
    throw new Error(message);
  }
  return response.blob();
}

export function listAndroidHelpers(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-helper`);
}

export function buildAndroidHelper(id, payload) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-helper`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function runAndroidHelper(id, helperId, payload = {}) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-helper/${encodeURIComponent(helperId)}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function deleteAndroidHelper(id, helperId) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-helper/${encodeURIComponent(helperId)}`, {
    method: "DELETE",
  });
}

export function deleteAndroidHelpers(id, { helperIds = [], all = false } = {}) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/android-helper/delete`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ helper_ids: Array.isArray(helperIds) ? helperIds : [], all: Boolean(all) }),
  });
}

export function androidHelperDownloadUrl(id, helperId) {
  return `/api/reviews/${encodeURIComponent(id)}/android-helper/${encodeURIComponent(helperId)}/download`;
}

export function cancelVerification(id) {
  assertReviewId(id);
  return request(`/api/reviews/${encodeURIComponent(id)}/verify/cancel`, { method: "POST" });
}

export function listSchedules() {
  return request("/api/schedules");
}

export function createSchedule(payload) {
  return request("/api/schedules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.schedule);
}

export function updateSchedule(id, payload) {
  return request(`/api/schedules/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.schedule);
}

export function removeSchedule(id) {
  return request(`/api/schedules/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function runScheduleNow(id) {
  return request(`/api/schedules/${encodeURIComponent(id)}/run`, { method: "POST" });
}

export function checkScheduleNow(id) {
  return request(`/api/schedules/${encodeURIComponent(id)}/check`, { method: "POST" });
}

export function listScheduleSources() {
  return request("/api/schedules/sources");
}

export function listScheduleProjects() {
  return request("/api/schedules/projects").then((body) => body.projects || []);
}

export function getWebProxyStatus(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/web-proxy`).then((body) => body.proxy);
}

export function startWebProxy(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/web-proxy/start`, { method: "POST" }).then((body) => body.proxy);
}

export function stopWebProxy(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/web-proxy/stop`, { method: "POST" }).then((body) => body.proxy);
}

export function getWebProxyFlows(id, limit = 500) {
  return request(`/api/reviews/${encodeURIComponent(id)}/web-proxy/flows?limit=${encodeURIComponent(limit)}`);
}

export function clearWebProxyFlows(id) {
  return request(`/api/reviews/${encodeURIComponent(id)}/web-proxy/flows`, { method: "DELETE" });
}

export function replayWebProxy(id, payload) {
  return request(`/api/reviews/${encodeURIComponent(id)}/web-proxy/replay`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).then((body) => body.response);
}

export function webProxyCaUrl(id) {
  return `/api/reviews/${encodeURIComponent(id)}/web-proxy/ca`;
}
