import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import yauzl from "yauzl";
import { config, reviewDir } from "../config.js";
import {
  applyProguardMappingToSources,
  detectMappingFormat,
  readMappingMeta,
  resolveReviewMapping,
  writeMappingMeta,
} from "./apk-mapping.js";

const execFileAsync = promisify(execFile);

const CONTAINER_RE = /\.(apk|aab|apks|xapk|apkm)$/i;
const MAX_ZIP_ENTRIES = 5000;
const MAX_PREVIEW_BYTES = 512 * 1024;
const MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024;
const MAX_DECODED_ENTRIES = 60000;

const TEXT_EXTENSIONS = new Set([
  ".xml", ".json", ".txt", ".md", ".html", ".htm", ".js", ".mjs", ".cjs",
  ".ts", ".tsx", ".css", ".java", ".kt", ".kts", ".smali", ".gradle", ".properties",
  ".yml", ".yaml", ".csv", ".sql", ".sh", ".bat", ".ps1", ".pro", ".cfg",
  ".ini", ".conf", ".plist", ".svg", ".webmanifest", ".map", ".sln", ".csproj",
  ".pem", ".cer", ".crt",
]);

const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg"]);

const CONTENT_TYPES = {
  ".xml": "application/xml; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

const decoding = new Map();
const decodeControllers = new Map();

// A decode can run in the API process or in the worker process. The lock and
// heartbeat are shared through the review volume so both processes agree on
// which decode is live and when a crashed decode should be retried.
const DECODE_HEARTBEAT_MS = 5000;
const DECODE_STALE_MS = 120000;
const DECODE_TEMP_FALLBACK_MS = 120000;

function removeQuiet(file) {
  try { fs.rmSync(file, { recursive: true, force: true }); } catch { /* ignore */ }
}

function isFresh(file, maxAgeMs) {
  try { return Date.now() - fs.statSync(file).mtimeMs <= maxAgeMs; } catch { return false; }
}

function tempDirs(root) {
  const parent = path.dirname(root);
  const base = path.basename(root);
  try {
    return fs.readdirSync(parent)
      .filter((name) => name.startsWith(`${base}.tmp-`))
      .map((name) => path.join(parent, name));
  } catch {
    return [];
  }
}

function removeStaleTempDirs(root) {
  for (const dir of tempDirs(root)) removeQuiet(dir);
}

function hasRecentTempDir(root, maxAgeMs) {
  return tempDirs(root).some((dir) => isFresh(dir, maxAgeMs));
}

function countTreeFiles(root, limit = MAX_DECODED_ENTRIES) {
  let count = 0;
  const stack = [root];
  while (stack.length && count < limit) {
    const dir = stack.pop();
    let children;
    try { children = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const child of children) {
      if (child.isSymbolicLink()) continue;
      if (child.isDirectory()) stack.push(path.join(dir, child.name));
      else if (child.isFile()) {
        count += 1;
        if (count >= limit) break;
      }
    }
  }
  return count;
}

function countTempFiles(root) {
  return tempDirs(root).reduce((sum, dir) => sum + countTreeFiles(dir), 0);
}

function decodeProgress(root) {
  let started = 0;
  try {
    const meta = JSON.parse(fs.readFileSync(`${root}.lock`, "utf8"));
    started = Date.parse(meta.started_at) || 0;
  } catch { /* no lock metadata */ }
  return {
    files: countTempFiles(root),
    elapsed_ms: started ? Date.now() - started : null,
  };
}

function withTimeout(promise, ms, message) {
  let timer = null;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error(message), { status: 504 }));
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function acquireDecodeLock(root, review, kind) {
  const lock = `${root}.lock`;
  const heartbeat = `${root}.heartbeat`;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = fs.openSync(lock, "wx");
      fs.writeFileSync(fd, JSON.stringify({
        pid: process.pid,
        review_id: review.id,
        kind,
        started_at: new Date().toISOString(),
      }));
      fs.closeSync(fd);
      return lock;
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
      // Another process owns a live decode. The lock mtime covers the short
      // window before the first heartbeat is written.
      let lockAge = Infinity;
      try { lockAge = Date.now() - fs.statSync(lock).mtimeMs; } catch { /* missing */ }
      if (isFresh(heartbeat, DECODE_STALE_MS) || lockAge <= DECODE_STALE_MS) return null;
      // A crashed process left the lock and temp tree behind. Remove both and
      // retry so the explorer can start a fresh decode.
      removeQuiet(lock);
      removeQuiet(heartbeat);
      removeStaleTempDirs(root);
    }
  }
  throw Object.assign(new Error("Could not acquire the APK decode lock."), { status: 409 });
}

function extOf(file) {
  return path.extname(String(file || "")).toLowerCase();
}

export function isContainerPath(file) {
  return CONTAINER_RE.test(String(file || ""));
}

export function isTextPath(file) {
  return TEXT_EXTENSIONS.has(extOf(file));
}

export function isImagePath(file) {
  return IMAGE_EXTENSIONS.has(extOf(file));
}

export function contentTypeFor(file) {
  return CONTENT_TYPES[extOf(file)] || "application/octet-stream";
}

function safeInside(root, candidate) {
  const resolved = path.resolve(root, candidate);
  const relative = path.relative(root, resolved);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative)) ? resolved : null;
}

/**
 * Find the uploaded APK/AAB container for a review. The upload lives in the
 * review directory; a zip extract may have placed it in the review workspace.
 */
export function resolveApkPath(review, context = null) {
  if (context?.ios && !context?.apk) return null;
  const dir = reviewDir(review.id);
  const workspace = path.join(config.workspacesDir, review.id);
  const candidates = [];
  const addCandidate = (root, name) => {
    if (!name) return;
    const resolved = safeInside(root, name);
    if (resolved) candidates.push(resolved);
  };
  // Prefer an extracted APK in the workspace (zip uploads that contain a
  // package), then the original filename, then the stored upload (APKs are
  // often saved as upload.zip). Every candidate is constrained to its root:
  // review.filename is client-supplied and must never escape the review dir.
  addCandidate(workspace, context?.apk?.source_file);
  addCandidate(dir, review.filename);
  addCandidate(dir, review.upload_path);
  try {
    for (const name of fs.readdirSync(dir)) {
      if (name.startsWith("_")) continue;
      if (CONTAINER_RE.test(name)) addCandidate(dir, name);
    }
  } catch {
    // Missing review directory is handled below.
  }
  const explicitSet = new Set();
  for (const [root, name] of [
    [workspace, context?.apk?.source_file],
    [dir, review.filename],
    [dir, review.upload_path],
  ]) {
    const resolved = name ? safeInside(root, name) : null;
    if (resolved) explicitSet.add(resolved);
  }
  for (const candidate of candidates) {
    if (!isContainerPath(candidate) && !explicitSet.has(candidate)) continue;
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile() && stat.size > 0) return candidate;
    } catch {
      // Try the next candidate.
    }
  }
  return null;
}

export function zipEntries(zipPath) {
  return new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true }, (error, zipfile) => {
      if (error) return reject(error);
      const entries = [];
      let truncated = false;
      zipfile.on("entry", (entry) => {
        if (entries.length >= MAX_ZIP_ENTRIES) {
          truncated = true;
          zipfile.close();
          resolve({ count: entries.length, truncated, entries });
          return;
        }
        entries.push({
          path: entry.fileName,
          size: Number(entry.uncompressedSize) || 0,
          compressed: Number(entry.compressedSize) || 0,
          directory: /\/$/.test(entry.fileName) || Boolean(entry.fileName.endsWith("\\")),
          kind: isImagePath(entry.fileName) ? "image" : isTextPath(entry.fileName) ? "text" : "binary",
        });
        zipfile.readEntry();
      });
      zipfile.on("end", () => resolve({ count: entries.length, truncated, entries }));
      zipfile.on("error", reject);
      zipfile.readEntry();
    });
  });
}

export async function listApkEntries(review, context = null) {
  const decodedEntries = listDecodedApkEntries(review);
  const stored = context?.apk?.file_entries;
  if (stored && Array.isArray(stored.entries) && stored.entries.length) {
    const entries = mergeApkEntries(stored.entries.map((entry) => ({
      path: entry.path,
      size: Number(entry.size) || 0,
      compressed: Number(entry.compressed) || 0,
      directory: Boolean(entry.directory),
      kind: isImagePath(entry.path) ? "image" : isTextPath(entry.path) ? "text" : "binary",
    })), decodedEntries);
    warmNestedPreviewCache(review, context, entries);
    return {
      count: entries.length,
      truncated: Boolean(stored.truncated),
      source: decodedEntries.length ? "apk+decoded" : (context?.apk?.file_entries_scope || "apk"),
      entries,
    };
  }
  const apkPath = resolveApkPath(review, context);
  if (!apkPath) {
    if (decodedEntries.length) {
      return { count: decodedEntries.length, truncated: false, source: "decoded", entries: decodedEntries };
    }
    return { count: 0, truncated: false, source: "missing", entries: [], error: "APK container not found." };
  }
  const listed = await zipEntries(apkPath);
  const entries = mergeApkEntries(listed.entries, decodedEntries);
  warmNestedPreviewCache(review, context, entries);
  return { ...listed, count: entries.length, source: decodedEntries.length ? "apk+decoded" : "apk", entries };
}

export function readZipEntry(zipPath, entryPath, maxBytes) {
  return new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true, validateEntrySizes: true }, (error, zipfile) => {
      if (error) return reject(error);
      let found = false;
      zipfile.on("entry", (entry) => {
        if (entry.fileName !== entryPath) {
          zipfile.readEntry();
          return;
        }
        found = true;
        if (Number(entry.uncompressedSize) > maxBytes) {
          zipfile.close();
          const tooLarge = new Error("Entry is too large to preview.");
          tooLarge.code = "ENTRY_TOO_LARGE";
          tooLarge.size = Number(entry.uncompressedSize) || 0;
          reject(tooLarge);
          return;
        }
        zipfile.openReadStream(entry, (streamError, stream) => {
          if (streamError) return reject(streamError);
          const chunks = [];
          let total = 0;
          stream.on("data", (chunk) => {
            total += chunk.length;
            if (total > maxBytes) {
              stream.destroy();
              const tooLarge = new Error("Entry is too large to preview.");
              tooLarge.code = "ENTRY_TOO_LARGE";
              tooLarge.size = Number(entry.uncompressedSize) || total;
              reject(tooLarge);
              return;
            }
            chunks.push(chunk);
          });
          stream.on("end", () => resolve({ data: Buffer.concat(chunks), size: Number(entry.uncompressedSize) || total }));
          stream.on("error", reject);
        });
      });
      zipfile.on("end", () => {
        if (!found) {
          const missing = new Error("Entry not found in the APK.");
          missing.code = "ENTRY_NOT_FOUND";
          reject(missing);
        }
      });
      zipfile.on("error", reject);
      zipfile.readEntry();
    });
  });
}

function nestedEntryPath(entryPath) {
  const match = String(entryPath || "").match(/^(.+?\.(?:apk|aab))!\/(.+)$/i);
  return match ? { container: match[1], inner: match[2] } : null;
}

async function cacheNestedContainer(apkPath, containerEntry, cacheDir) {
  fs.mkdirSync(cacheDir, { recursive: true });
  const digest = crypto.createHash("sha1").update(`${apkPath}\0${containerEntry}`).digest("hex").slice(0, 12);
  const name = `${digest}-${path.basename(containerEntry).replace(/[^A-Za-z0-9._-]/g, "_")}`;
  const cached = path.join(cacheDir, name);
  let valid = false;
  try {
    valid = fs.statSync(cached).size > 0;
  } catch {
    valid = false;
  }
  if (valid) return cached;
  const { data } = await readZipEntry(apkPath, containerEntry, 200 * 1024 * 1024);
  const temp = `${cached}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temp, data);
  try {
    fs.renameSync(temp, cached);
  } catch {
    fs.rmSync(temp, { force: true });
  }
  return cached;
}

function warmNestedPreviewCache(review, context, entries) {
  const first = (entries || []).find((entry) => nestedEntryPath(entry?.path));
  if (!first) return;
  const nested = nestedEntryPath(first.path);
  const apkPath = resolveApkPath(review, context);
  if (!apkPath) return;
  const cacheDir = path.join(reviewDir(review.id), "_split-cache");
  void cacheNestedContainer(apkPath, nested.container, cacheDir).catch(() => null);
}

async function readNestedEntry(apkPath, containerEntry, innerEntry, maxBytes, cacheDir = null) {
  // Reading one asset from a split APK used to extract the entire 100+ MB
  // inner APK to /tmp, open it, and delete it on every preview. Cache the
  // inner container once per review so the second and later previews are
  // cheap.
  if (cacheDir) {
    const cached = await cacheNestedContainer(apkPath, containerEntry, cacheDir);
    return readZipEntry(cached, innerEntry, maxBytes);
  }
  const { data } = await readZipEntry(apkPath, containerEntry, 200 * 1024 * 1024);
  const temp = path.join(os.tmpdir(), `helio-scan-split-${crypto.randomUUID()}.apk`);
  fs.writeFileSync(temp, data);
  try {
    return await readZipEntry(temp, innerEntry, maxBytes);
  } finally {
    try { fs.rmSync(temp, { force: true }); } catch { /* best effort */ }
  }
}

export async function previewApkEntry(review, context, entryPath, { maxBytes = MAX_PREVIEW_BYTES } = {}) {
  const apkPath = resolveApkPath(review, context);
  if (!apkPath) throw Object.assign(new Error("APK container not found."), { status: 404 });
  // The ZIP's AndroidManifest.xml is compiled AXML. Show the decoded document
  // in the file browser too, not a binary blob.
  if (entryPath === "AndroidManifest.xml") {
    const manifest = await readManifest(context, apkPath);
    if (manifest) {
      return {
        path: entryPath,
        size: Buffer.byteLength(manifest),
        kind: "text",
        text: manifest,
        truncated: false,
        decoded: true,
      };
    }
  }
  const tree = await listApkEntries(review, context);
  const entry = tree.entries.find((item) => item.path === entryPath);
  if (!entry) {
    throw Object.assign(new Error("Entry not found in the APK."), { status: 404 });
  }
  const nested = nestedEntryPath(entryPath);
  const decodedFile = nested ? null : decodedApkPath(review, entryPath);
  if (decodedFile) {
    try {
      const stat = fs.statSync(decodedFile);
      if (stat.isFile()) {
        if (stat.size > maxBytes) throw Object.assign(new Error("Entry is too large to preview."), { status: 413, size: stat.size });
        const data = fs.readFileSync(decodedFile);
        const hasNul = data.subarray(0, 4096).includes(0);
        const text = isTextPath(entryPath) && !hasNul ? data.toString("utf8") : null;
        return {
          path: entryPath,
          size: stat.size,
          kind: isImagePath(entryPath) ? "image" : text != null ? "text" : "binary",
          text,
          truncated: false,
          decoded: true,
        };
      }
    } catch (error) {
      if (error.status) throw error;
    }
  }
  // DEX is bytecode; never stream it into a text preview. Send the size so the
  // UI can offer the Java/Smali views and a download.
  if (entryPath.toLowerCase().endsWith(".dex")) {
    return {
      path: entryPath,
      size: entry.size,
      kind: "dex",
      text: null,
      truncated: false,
    };
  }
  const { data, size } = nested
    ? await readNestedEntry(apkPath, nested.container, nested.inner, maxBytes, path.join(reviewDir(review.id), "_split-cache"))
    : await readZipEntry(apkPath, entryPath, maxBytes);
  const hasNul = data.subarray(0, 4096).includes(0);
  const text = isTextPath(entryPath) && !hasNul ? data.toString("utf8") : null;
  const kind = isImagePath(entryPath) ? "image" : text != null ? "text" : "binary";
  return {
    path: entryPath,
    size,
    kind,
    text,
    truncated: false,
    // Compiled AXML keeps the .xml name but is binary; point the UI at the
    // decoded views instead of pretending it is source.
    compiled: kind === "binary" && entryPath.toLowerCase().endsWith(".xml"),
  };
}

export async function readApkEntryBuffer(review, context, entryPath, { maxBytes = MAX_DOWNLOAD_BYTES } = {}) {
  const apkPath = resolveApkPath(review, context);
  if (!apkPath) throw Object.assign(new Error("APK container not found."), { status: 404 });
  const nested = nestedEntryPath(entryPath);
  const decodedFile = nested ? null : decodedApkPath(review, entryPath);
  if (decodedFile && fs.existsSync(decodedFile)) {
    const stat = fs.statSync(decodedFile);
    if (stat.size > maxBytes) throw Object.assign(new Error("Entry is too large to download."), { status: 413, size: stat.size });
    return { data: fs.readFileSync(decodedFile), size: stat.size };
  }
  const tree = await listApkEntries(review, context);
  if (!tree.entries.some((entry) => entry.path === entryPath)) {
    throw Object.assign(new Error("Entry not found in the APK."), { status: 404 });
  }
  if (nested) return readNestedEntry(apkPath, nested.container, nested.inner, maxBytes, path.join(reviewDir(review.id), "_split-cache"));
  return readZipEntry(apkPath, entryPath, maxBytes);
}

export function readManifest(context, apkPath) {
  const inline = context?.apk?._evidence?.manifest_xml
    || context?.apk?.evidence?.manifest_xml
    || context?.apk?.manifest_xml;
  if (inline) return Promise.resolve(String(inline));
  if (!apkPath) return Promise.resolve(null);
  const decodedManifest = path.join(path.dirname(apkPath), "_apktool", "AndroidManifest.xml");
  if (fs.existsSync(decodedManifest)) {
    try { return Promise.resolve(fs.readFileSync(decodedManifest, "utf8")); } catch { /* fall through */ }
  }
  const code = [
    "import sys",
    "import xml.etree.ElementTree as ET",
    "from androguard.core.apk import APK",
    "ET.register_namespace('android', 'http://schemas.android.com/apk/res/android')",
    "print(ET.tostring(APK(sys.argv[1]).get_android_manifest_xml(), encoding='unicode'))",
  ].join("; ");
  return execFileAsync(config.apkPythonBin, ["-c", code, apkPath], {
    timeout: Math.min(config.apkDecodeTimeoutMs, 120000),
    maxBuffer: 16 * 1024 * 1024,
  }).then((result) => String(result.stdout || "").trim() || null).catch(() => null);
}

function zipEntryList(zipPath) {
  return new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true }, (error, zipfile) => {
      if (error) return reject(error);
      const entries = [];
      zipfile.on("entry", (entry) => {
        entries.push({ name: entry.fileName, size: Number(entry.uncompressedSize) || 0 });
        zipfile.readEntry();
      });
      zipfile.on("end", () => resolve(entries));
      zipfile.on("error", reject);
      zipfile.readEntry();
    });
  });
}

function extractZipEntryToFile(zipPath, entryName, destination) {
  return new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true }, (error, zipfile) => {
      if (error) return reject(error);
      let found = false;
      zipfile.on("entry", (entry) => {
        if (entry.fileName !== entryName) {
          zipfile.readEntry();
          return;
        }
        found = true;
        zipfile.openReadStream(entry, (streamError, stream) => {
          if (streamError) return reject(streamError);
          const out = fs.createWriteStream(destination);
          stream.pipe(out);
          out.on("finish", () => { zipfile.close(); resolve(); });
          out.on("error", reject);
        });
      });
      zipfile.on("end", () => {
        if (!found) reject(new Error(`Entry ${entryName} was not found in the split container.`));
      });
      zipfile.on("error", reject);
      zipfile.readEntry();
    });
  });
}

async function resolveDecodeSource(review, apkPath) {
  const extension = path.extname(apkPath).toLowerCase();
  let split = [".apkm", ".apks", ".xapk"].includes(extension);
  let entries = null;
  if (!split) {
    // Split packages are often stored as upload.zip, so inspect the archive
    // contents instead of trusting the filename extension. XAPK/APKS bundles
    // do not always name the base APK `base.apk`; any archive containing APK
    // splits without a top-level AndroidManifest.xml is a split container.
    entries = await zipEntryList(apkPath).catch(() => []);
    const apkEntries = entries.filter((entry) => /\.apk$/i.test(entry.name));
    split = entries.some((entry) => /(^|\/)base\.apk$/i.test(entry.name))
      || (apkEntries.length > 0 && !entries.some((entry) => /^AndroidManifest\.xml$/i.test(entry.name)));
  }
  if (!split) return apkPath;
  const cached = path.join(reviewDir(review.id), "_base.apk");
  try {
    if (fs.statSync(cached).size > 0) return cached;
  } catch { /* not cached yet */ }
  if (!entries) entries = await zipEntryList(apkPath);
  const apks = entries.filter((entry) => /\.apk$/i.test(entry.name));
  if (!apks.length) throw Object.assign(new Error("No base APK was found in the split container."), { status: 422 });
  const base = apks.find((entry) => /(^|\/)base\.apk$/i.test(entry.name))
    || apks.find((entry) => !/(^|\/)split_config[._-]/i.test(entry.name))
    || [...apks].sort((left, right) => right.size - left.size)[0];
  const temporary = `${cached}.tmp-${process.pid}-${Date.now()}`;
  fs.mkdirSync(path.dirname(cached), { recursive: true });
  await extractZipEntryToFile(apkPath, base.name, temporary);
  fs.renameSync(temporary, cached);
  return cached;
}

function decodedRoot(reviewId, kind) {
  return path.join(reviewDir(reviewId), kind === "smali" ? "_apktool" : "_decompiled");
}

function decodedApkDir(review) {
  return path.join(reviewDir(review.id), "_apktool");
}

function decodedApkPath(review, entryPath) {
  const root = decodedApkDir(review);
  const relative = String(entryPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  if (!/^(?:res|assets|unknown|lib)\//i.test(relative)) return null;
  return safeInside(root, relative);
}

function listDecodedApkEntries(review) {
  const root = decodedApkDir(review);
  if (!fs.existsSync(root)) return [];
  const listing = walkDecoded(root);
  return listing.entries
    .filter((entry) => /^(?:res|assets|unknown|lib)\//i.test(entry.path))
    .map((entry) => ({
      path: entry.path,
      size: entry.size,
      compressed: 0,
      directory: false,
      kind: isImagePath(entry.path) ? "image" : isTextPath(entry.path) ? "text" : "binary",
      decoded: true,
    }));
}

function decodedTreeUsable(root, listing, kind) {
  const entries = listing?.entries || [];
  if (!entries.length) return false;
  if (kind === "smali") return entries.some((entry) => /\.smali$/i.test(String(entry.path || "")));
  if (kind === "java") return entries.some((entry) => /\.(?:java|kt|kts)$/i.test(String(entry.path || "")));
  return true;
}

function mergeApkEntries(entries, decodedEntries) {
  const merged = new Map();
  for (const entry of entries || []) merged.set(entry.path, entry);
  const basePaths = new Set(merged.keys());
  for (const entry of decodedEntries || []) {
    const decodedPath = String(entry?.path || "");
    // A decode accidentally run on the outer XAPK/APKS container leaves the
    // original split files under unknown/. Those duplicate the container
    // entries and are not decoded app resources.
    if (decodedPath.startsWith("unknown/") && basePaths.has(decodedPath.slice("unknown/".length))) continue;
    merged.set(entry.path, { ...merged.get(entry.path), ...entry });
  }
  return [...merged.values()].sort((left, right) => left.path.localeCompare(right.path));
}

const DECODE_PROFILE_RANK = { fast: 1, moderate: 2, full: 3 };

function decodeProfileRank(profile) {
  return DECODE_PROFILE_RANK[profile] || 3;
}

function readDecodeProfile(root) {
  try {
    const parsed = JSON.parse(fs.readFileSync(`${root}.profile`, "utf8"));
    return DECODE_PROFILE_RANK[parsed?.profile] ? parsed.profile : "full";
  } catch {
    return null;
  }
}

function writeDecodeProfile(root, profile) {
  try {
    fs.writeFileSync(
      `${root}.profile`,
      JSON.stringify({ profile, at: new Date().toISOString() }),
      "utf8",
    );
  } catch {
    // A missing marker only costs a future re-decode.
  }
}

function pruneDecodedTree(root, profile) {
  if (profile === "full") return;
  for (const name of ["res", "assets", "lib", "unknown", "original", "META-INF", "resources"]) {
    fs.rmSync(path.join(root, name), { recursive: true, force: true });
  }
}

async function prepareFastDecodeInputs(review, decodeSource, finalOut) {
  const entries = await zipEntryList(decodeSource).catch(() => []);
  const dexEntries = entries
    .filter((entry) => /^classes\d*\.dex$/i.test(entry.name))
    .sort((left, right) => {
      if (left.name === "classes.dex") return -1;
      if (right.name === "classes.dex") return 1;
      return left.name.localeCompare(right.name);
    })
    .slice(0, 2);
  if (!dexEntries.length) return { inputs: [decodeSource], cleanup: null };
  const dir = `${finalOut}.dex-${process.pid}-${Date.now()}`;
  fs.mkdirSync(dir, { recursive: true });
  const inputs = [];
  for (const entry of dexEntries) {
    const destination = path.join(dir, entry.name);
    await extractZipEntryToFile(decodeSource, entry.name, destination);
    inputs.push(destination);
  }
  return { inputs, cleanup: dir };
}

function walkDecoded(root, limit = MAX_DECODED_ENTRIES) {
  const entries = [];
  const stack = [root];
  while (stack.length && entries.length < limit) {
    const dir = stack.pop();
    let children;
    try {
      children = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const child of children) {
      if (child.isSymbolicLink()) continue;
      const full = path.join(dir, child.name);
      if (child.isDirectory()) stack.push(full);
      else if (child.isFile()) {
        let size = 0;
        let mtimeMs = 0;
        try {
          const stat = fs.statSync(full);
          size = stat.size;
          mtimeMs = stat.mtimeMs;
        } catch { /* keep zero */ }
        entries.push({
          path: path.relative(root, full).split(path.sep).join("/"),
          size,
          mtimeMs,
          kind: isImagePath(child.name) ? "image" : isTextPath(child.name) ? "text" : "binary",
        });
      }
    }
  }
  entries.sort((left, right) => left.path.localeCompare(right.path));
  return { count: entries.length, truncated: entries.length >= limit, entries };
}

export function listDecoded(reviewId, kind) {  if (!["java", "smali"].includes(kind)) {
    throw Object.assign(new Error("Decode kind must be java or smali."), { status: 400 });
  }
  const root = decodedRoot(reviewId, kind);
  const lock = `${root}.lock`;
  const heartbeat = `${root}.heartbeat`;
  const key = `${reviewId}:${kind}`;

  // A published tree is authoritative. Check it before liveness so a stale
  // heartbeat from a previous decode cannot hide a complete result.
  if (fs.existsSync(root)) {
    const listing = walkDecoded(root);
    if (listing.count > 0 && decodedTreeUsable(root, listing, kind)) {
      return {
        available: true,
        preparing: false,
        profile: readDecodeProfile(root) || "full",
        ...listing,
      };
    }
    // Empty or unusable trees (for example apktool run against an outer XAPK
    // container) are removed so the decoder can rebuild the base APK.
    removeQuiet(root);
  }

  let preparing = decoding.has(key) || isFresh(heartbeat, DECODE_STALE_MS);
  if (!preparing && fs.existsSync(lock)) {
    let lockAge = Infinity;
    try { lockAge = Date.now() - fs.statSync(lock).mtimeMs; } catch { /* missing */ }
    preparing = lockAge <= DECODE_STALE_MS;
  }
  if (!preparing) {
    // A temp tree without a heartbeat is either a decode from an older build
    // or a crashed process. Keep it only for a short grace period, then clean.
    if (hasRecentTempDir(root, DECODE_TEMP_FALLBACK_MS)) {
      preparing = true;
    } else {
      removeStaleTempDirs(root);
      removeQuiet(lock);
      removeQuiet(heartbeat);
    }
  }

  if (preparing) {
    return { available: false, preparing: true, count: 0, truncated: false, entries: [], progress: decodeProgress(root) };
  }
  return { available: false, preparing: false, count: 0, truncated: false, entries: [] };
}

export function readDecodedFile(reviewId, kind, relativePath, { maxBytes = 2 * 1024 * 1024 } = {}) {
  if (!["java", "smali"].includes(kind)) {
    throw Object.assign(new Error("Decode kind must be java or smali."), { status: 400 });
  }
  const root = decodedRoot(reviewId, kind);
  const resolved = safeInside(root, relativePath);
  if (!resolved) throw Object.assign(new Error("Invalid path."), { status: 400 });
  let real;
  try {
    real = fs.realpathSync(resolved);
  } catch {
    throw Object.assign(new Error("File not found."), { status: 404 });
  }
  if (!safeInside(fs.realpathSync(root), real)) {
    throw Object.assign(new Error("Invalid path."), { status: 400 });
  }
  const stat = fs.statSync(real);
  if (!stat.isFile()) throw Object.assign(new Error("Not a file."), { status: 400 });
  if (stat.size > maxBytes) {
    throw Object.assign(new Error("File is too large to preview."), { status: 413, size: stat.size });
  }
  const buffer = fs.readFileSync(real);
  const text = isImagePath(relativePath) ? null : buffer.toString("utf8");
  return {
    path: relativePath,
    size: stat.size,
    kind: text != null ? "text" : "image",
    text,
  };
}

async function countFiles(root) {
  const result = walkDecoded(root);
  return result.count;
}

function progressOf(root) {
  const result = walkDecoded(root);
  let newest = 0;
  for (const entry of result.entries) {
    if (entry.mtimeMs > newest) newest = entry.mtimeMs;
  }
  return { count: result.count, newest };
}

/**
 * Decode the APK on demand. Java uses jadx (already in the server image);
 * smali uses apktool. Output is cached in the review directory.
 */
export function apkDecodeProgress(review, kind = "java") {
  const root = decodedRoot(review.id, kind);
  const progress = decodeProgress(root);
  return {
    ...progress,
    preparing: isFresh(`${root}.heartbeat`, DECODE_STALE_MS),
  };
}

export async function decodeApk(review, kind, { force = false, timeoutMs = null, onProgress = null, profile = "full" } = {}) {
  if (!["java", "smali"].includes(kind)) {
    throw Object.assign(new Error("Decode kind must be java or smali."), { status: 400 });
  }
  const requestedProfile = DECODE_PROFILE_RANK[profile] ? profile : "full";
  const key = `${review.id}:${kind}`;
  if (decoding.has(key)) return decoding.get(key);
  let heartbeatTimer = null;
  let decodeInputCleanup = null;
  const controller = new AbortController();
  decodeControllers.set(key, controller);
  const run = (async () => {
    const apkPath = resolveApkPath(review, null);
    if (!apkPath) throw Object.assign(new Error("APK container not found."), { status: 404 });
    // jadx/apktool expect an APK. Split containers (APKM/APKS/XAPK) need their
    // base.apk extracted first, otherwise the decoder exits without a tree.
    const finalOut = decodedRoot(review.id, kind);
    let effectiveForce = force;
    if (!force && fs.existsSync(finalOut)) {
      const existingProfile = readDecodeProfile(finalOut) || "full";
      const existingListing = walkDecoded(finalOut);
      if (existingListing.count > 0
        && decodedTreeUsable(finalOut, existingListing, kind)
        && decodeProfileRank(existingProfile) >= decodeProfileRank(requestedProfile)) {
        return {
          ok: true,
          cached: true,
          kind,
          files: existingListing.count,
          path: path.basename(finalOut),
          profile: existingProfile,
        };
      }
      // A faster/wrong tree cannot satisfy a deeper or usable request. Replace
      // it with the requested profile instead of treating it as complete.
      effectiveForce = true;
    }
    const lock = acquireDecodeLock(finalOut, review, kind);
    if (!lock) {
      // Another process (API or worker) is already decoding this tree. The UI
      // polls listDecoded(), so report the live progress instead of starting a
      // duplicate jadx/apktool run that would compete for memory.
      return {
        ok: true,
        cached: false,
        preparing: true,
        kind,
        files: countTempFiles(finalOut),
        path: path.basename(finalOut),
      };
    }
    const heartbeat = `${finalOut}.heartbeat`;
    const touchHeartbeat = () => {
      try { fs.writeFileSync(heartbeat, new Date().toISOString()); } catch { /* ignore */ }
    };
    touchHeartbeat();
    heartbeatTimer = setInterval(touchHeartbeat, DECODE_HEARTBEAT_MS);
    heartbeatTimer.unref?.();
    // Write to a private directory and publish with rename so the API never
    // serves a half-written tree and the worker/API can decode concurrently.
    const out = `${finalOut}.tmp-${process.pid}-${Date.now()}`;
    fs.rmSync(out, { recursive: true, force: true });
    fs.mkdirSync(out, { recursive: true });
    let decodeSource;
    try {
      decodeSource = await withTimeout(
        resolveDecodeSource(review, apkPath),
        300000,
        "Timed out while preparing the APK decode source.",
      );
    } catch (sourceError) {
      fs.rmSync(out, { recursive: true, force: true });
      throw sourceError;
    }
    const home = "/tmp/apk-decode-home";
    fs.mkdirSync(home, { recursive: true });
    fs.mkdirSync("/tmp/apk-decode-cache", { recursive: true });
    const env = {
      ...process.env,
      HOME: home,
      // Java resolves user.home from the passwd entry, not $HOME. The API
      // container's rootfs is read-only, so send both tools to tmpfs.
      JAVA_TOOL_OPTIONS: `-Duser.home=/tmp/apk-decode-home -Xmx${config.apkDecodeXmx}`,
      XDG_CACHE_HOME: "/tmp/apk-decode-cache",
      XDG_CONFIG_HOME: "/tmp/apk-decode-cache/config",
      XDG_DATA_HOME: "/tmp/apk-decode-cache/data",
      JADX_CONFIG_DIR: "/tmp/apk-decode-cache/jadx",
    };
    const bin = kind === "smali" ? config.apktoolBin : config.jadxBin;
    const jadxThreads = Math.max(2, Math.min(8, Number(config.apkJadxThreads) || 4));
    let decodeInputs = [decodeSource];
    if (kind === "java" && requestedProfile === "fast") {
      const prepared = await prepareFastDecodeInputs(review, decodeSource, finalOut);
      decodeInputs = prepared.inputs;
      decodeInputCleanup = prepared.cleanup;
    }
    // Fast mode decodes only the primary DEX files. Moderate and full decode
    // the whole package. Resources are required for the APK explorer and for
    // resource-backed credential capture; DEX-only scanning cannot see
    // res/values/strings.xml.
    const reviewPath = reviewDir(review.id);
    const mappingInfo = kind === "java" ? resolveReviewMapping(reviewPath, review) : null;
    const mappingFormat = mappingInfo
      ? (mappingInfo.meta?.format || detectMappingFormat(path.basename(mappingInfo.absolute), fs.readFileSync(mappingInfo.absolute, "utf8").slice(0, 8000)))
      : null;
    const useDeobf = kind === "java" && Boolean(mappingInfo || review?.mapping_path);
    const jadxMappingArgs = [];
    if (useDeobf) {
      jadxMappingArgs.push("--deobf");
      if (mappingInfo && (mappingFormat === "tiny" || mappingFormat === "enigma")) {
        jadxMappingArgs.push("--mappings-path", mappingInfo.absolute);
      }
    }
    const args = kind === "smali"
      ? ["d", "-f", "-o", out, decodeSource]
      : [
        "-d", out,
        "--no-res",
        "--no-debug-info",
        "--no-imports",
        "--no-inline-anonymous",
        "--no-inline-methods",
        "--no-move-inner-classes",
        "--no-inline-kotlin-lambda",
        "--no-finally",
        "--comments-level", "none",
        "-j", String(jadxThreads),
        ...jadxMappingArgs,
        ...decodeInputs,
      ];
    const publish = async (warning = null) => {
      if (effectiveForce) fs.rmSync(finalOut, { recursive: true, force: true });
      try {
        fs.renameSync(out, finalOut);
      } catch (renameError) {
        // Another decoder may have published first. Prefer the complete tree.
        const existing = fs.existsSync(finalOut) ? await countFiles(finalOut).catch(() => 0) : 0;
        fs.rmSync(out, { recursive: true, force: true });
        if (!existing) throw renameError;
      }
      pruneDecodedTree(finalOut, requestedProfile);
      writeDecodeProfile(finalOut, requestedProfile);
      let mappingWarning = null;
      if (kind === "java" && mappingInfo && mappingFormat === "proguard") {
        try {
          const sources = path.join(finalOut, "sources");
          const mappingText = fs.readFileSync(mappingInfo.absolute, "utf8");
          const applied = applyProguardMappingToSources(sources, mappingText);
          const meta = {
            ...(mappingInfo.meta || {}),
            path: mappingInfo.relative,
            format: "proguard",
            applied: Boolean(applied.applied),
            renamed: applied.renamed || 0,
            rewritten: applied.rewritten || 0,
            classes: applied.classes || 0,
            applied_at: new Date().toISOString(),
            error: applied.error || null,
          };
          writeMappingMeta(reviewPath, meta);
          if (applied.error && !applied.applied) mappingWarning = applied.error;
        } catch (mapError) {
          mappingWarning = String(mapError?.message || mapError).slice(0, 400);
          try {
            writeMappingMeta(reviewPath, {
              ...(readMappingMeta(reviewPath) || {}),
              applied: false,
              error: mappingWarning,
            });
          } catch { /* ignore */ }
        }
      } else if (kind === "java" && mappingInfo && (mappingFormat === "tiny" || mappingFormat === "enigma")) {
        writeMappingMeta(reviewPath, {
          ...(mappingInfo.meta || {}),
          path: mappingInfo.relative,
          format: mappingFormat,
          applied: true,
          applied_via: "jadx-mappings-path",
          applied_at: new Date().toISOString(),
        });
      }
      const files = await countFiles(finalOut);
      const combinedWarning = [warning, mappingWarning].filter(Boolean).join(" ") || null;
      return {
        ok: true,
        cached: false,
        kind,
        files,
        path: path.basename(finalOut),
        profile: requestedProfile,
        mapping_applied: Boolean(mappingInfo),
        ...(combinedWarning ? { warning: combinedWarning } : {}),
      };
    };
    // A single pathological class can stop jadx from ever finishing. Watch the
    // output tree and abort when it stops growing, then publish the Java that
    // was already produced instead of making the review wait for the full
    // timeout.
    const stallMs = Math.max(60000, Number(config.apkDecodeStallMs) || 180000);
    const firstOutputMs = Math.max(stallMs, Number(config.apkDecodeFirstOutputMs) || 600000);
    const profileCap = requestedProfile === "fast"
      ? 180000
      : requestedProfile === "moderate"
        ? 600000
        : config.apkDecodeTimeoutMs;
    const decodeTimeoutMs = Math.min(
      Math.max(Number(timeoutMs) || config.apkDecodeTimeoutMs, 30000),
      config.apkDecodeTimeoutMs,
      profileCap,
    );
    const decodeStarted = Date.now();
    let lastFiles = -1;
    let lastNewest = 0;
    let lastProgress = Date.now();
    let counting = false;
    const monitor = setInterval(async () => {
      if (counting) return;
      counting = true;
      try {
        const progress = progressOf(out);
        if (progress.count > lastFiles || progress.newest > lastNewest) {
          lastFiles = progress.count;
          lastNewest = progress.newest;
          lastProgress = Date.now();
          onProgress?.({ files: progress.count, elapsed_ms: Date.now() - decodeStarted, stalled: false });
        } else {
          // jadx parses the whole APK before emitting the first Java file.
          // Large packages can spend many minutes in that load phase. The
          // short stall window only applies once output has started.
          const idleFor = progress.count === 0
            ? Date.now() - decodeStarted
            : Date.now() - lastProgress;
          const limit = progress.count === 0 ? firstOutputMs : stallMs;
          if (idleFor >= limit) {
            controller.abort();
            onProgress?.({ files: progress.count, elapsed_ms: Date.now() - decodeStarted, stalled: true });
          }
        }
      } finally {
        counting = false;
      }
    }, 15000);
    monitor.unref?.();
    try {
      await execFileAsync(bin, args, {
        timeout: decodeTimeoutMs,
        maxBuffer: 16 * 1024 * 1024,
        env,
        signal: controller.signal,
      });
    } catch (error) {
      const stalled = controller.signal.aborted;
      const timedOut = !stalled && (error?.killed === true || error?.signal === "SIGTERM");
      const message = stalled
        ? `Decode stalled after ${Math.round(stallMs / 1000)}s without new output; kept the partial Java tree.`
        : timedOut
          ? `Decode timed out after ${Math.round(decodeTimeoutMs / 1000)}s; kept the partial Java tree.`
          : error?.code === "ENOENT"
            ? `${bin} is not installed in the review container.`
            : String(error?.stderr || error?.message || error).slice(0, 800);
      // apktool and jadx can exit non-zero after writing partial output (for
      // example a resource table error after baksmaling). Keep usable output.
      const partial = await countFiles(out).catch(() => 0);
      if (partial > 0) return publish(message);
      fs.rmSync(out, { recursive: true, force: true });
      throw Object.assign(new Error(message), { status: 500 });
    } finally {
      clearInterval(monitor);
    }
    return publish();
  })().finally(() => {
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    for (const dir of [decodeInputCleanup]) {
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
    }
    decoding.delete(key);
    decodeControllers.delete(key);
    removeQuiet(`${decodedRoot(review.id, kind)}.lock`);
    removeQuiet(`${decodedRoot(review.id, kind)}.heartbeat`);
  });
  decoding.set(key, run);
  return run;
}

/**
 * Abort any in-process Java/smali decode for a review. This is used when a
 * draft project is started: the review worker owns the authoritative decode,
 * and an explorer-triggered decode must not compete with it for CPU.
 */
export function cancelApkDecode(reviewId, kind = null) {
  const id = String(reviewId || "");
  if (!id) return 0;
  let cancelled = 0;
  for (const [key, controller] of decodeControllers) {
    if (!key.startsWith(`${id}:`)) continue;
    if (kind && key !== `${id}:${kind}`) continue;
    try { controller.abort(); cancelled += 1; } catch { /* ignore */ }
  }
  // execFile abort sends SIGTERM, which the JVM may ignore. Kill only decoders
  // that are working on this review.
  void execFileAsync("pkill", ["-9", "-f", `jadx.cli.JadxCLI.*${id}`]).catch(() => null);
  void execFileAsync("pkill", ["-9", "-f", `apktool.*${id}`]).catch(() => null);
  return cancelled;
}

/**
 * Decode APK resources only (no smali) for resource-backed credential scanning.
 * This is deliberately separate from the explorer's Java/smali decode so the
 * static secret lane never depends on whether the explorer was opened.
 */
export async function decodeApkResources(review, { timeoutMs = null } = {}) {
  const apkPath = resolveApkPath(review, null);
  if (!apkPath) throw Object.assign(new Error("APK container not found."), { status: 404 });
  const finalOut = path.join(reviewDir(review.id), "_apktool-resources");
  if (fs.existsSync(path.join(finalOut, "res"))) {
    return { ok: true, cached: true, files: await countFiles(finalOut), path: path.basename(finalOut) };
  }
  const out = `${finalOut}.tmp-${process.pid}-${Date.now()}`;
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(out, { recursive: true });
  const home = "/tmp/apk-decode-home";
  fs.mkdirSync(home, { recursive: true });
  const env = {
    ...process.env,
    HOME: home,
    JAVA_TOOL_OPTIONS: `-Duser.home=${home} -Xmx${config.apkDecodeXmx}`,
  };
  const timeout = Math.min(
    Math.max(Number(timeoutMs) || 300000, 30000),
    Number(config.apkDecodeTimeoutMs) || 300000,
  );
  try {
    await execFileAsync(config.apktoolBin, ["d", "-f", "-s", "-o", out, apkPath], {
      timeout,
      maxBuffer: 16 * 1024 * 1024,
      env,
    });
  } catch (error) {
    // apktool can write usable resources before a non-zero exit.
    if (!fs.existsSync(path.join(out, "res"))) {
      fs.rmSync(out, { recursive: true, force: true });
      throw Object.assign(new Error(String(error?.stderr || error?.message || error).slice(0, 800)), { status: 500 });
    }
  }
  fs.rmSync(finalOut, { recursive: true, force: true });
  fs.renameSync(out, finalOut);
  return { ok: true, cached: false, files: await countFiles(finalOut), path: path.basename(finalOut) };
}
