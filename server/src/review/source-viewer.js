import fs from "node:fs";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { config, reviewDir } from "../config.js";
import { extractZip } from "../archive.js";

const MAX_TREE_ENTRIES = 500;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const DEFAULT_WINDOW_LINES = 400;
const MAX_WINDOW_LINES = 2000;
const BINARY_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".zip", ".apk", ".aab", ".so", ".dex", ".jar", ".class", ".pdf", ".ttf", ".woff", ".woff2", ".keystore", ".jks", ".kdbx", ".db", ".sqlite"]);

function safeResolve(root, relative) {
  const candidate = path.resolve(root, String(relative || ""));
  const rel = path.relative(root, candidate);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  try {
    const real = fs.realpathSync(candidate);
    const realRoot = fs.realpathSync(root);
    const realRel = path.relative(realRoot, real);
    if (realRel.startsWith("..") || path.isAbsolute(realRel)) return null;
    return real;
  } catch {
    return null;
  }
}

export async function ensureSourceArchive(review) {
  const reviewPath = reviewDir(review.id);
  const destination = path.join(reviewPath, "_source");
  try { if (fs.statSync(destination).isDirectory()) return; } catch { /* extract below */ }
  const filename = String(review.filename || "").toLowerCase();
  if (/\.(apk|aab|apks|xapk|apkm|ipa)$/i.test(filename)) return;
  const upload = path.join(reviewPath, review.upload_path || "upload.zip");
  if (!fs.existsSync(upload)) return;
  try {
    await extractZip(upload, destination, config);
  } catch {
    // A non-ZIP source artifact cannot be extracted into a tree.
  }
}

export function sourceRoots(review) {
  const workspace = path.join(config.workspacesDir, review.id);
  const reviewPath = reviewDir(review.id);
  const companion = review.companion_source_path
    ? path.join(reviewPath, review.companion_source_path)
    : path.join(reviewPath, "_companion-source");
  return [
    { id: "repo", label: "Uploaded source", base: path.join(workspace, "repo") },
    { id: "companion", label: "Project source", base: companion },
    { id: "ai-workspace", label: "AI workspace", base: path.join(workspace, "ai-workspace") },
    { id: "apk-java", label: "Decompiled Java", base: path.join(reviewPath, "_decompiled") },
    { id: "apk-smali", label: "Decompiled Smali", base: path.join(reviewPath, "_apktool") },
    { id: "review-evidence", label: "Review evidence", base: path.join(reviewPath, ".review-evidence"), prefix: ".review-evidence" },
    { id: "archive", label: "Uploaded archive", base: path.join(reviewPath, "_source") },
  ].filter((root) => {
    try { return fs.statSync(root.base).isDirectory(); } catch { return false; }
  });
}

// APK findings may cite paths relative to the review root (_decompiled/...),
// while the apk-java root lives inside _decompiled. Accept both forms.
function rootRelativeRequests(root, requested) {
  let value = requested;
  if (root.prefix && (value === root.prefix || value.startsWith(`${root.prefix}/`))) {
    value = value.slice(root.prefix.length).replace(/^\/+/, "");
  }
  if (root.id === "apk-java" && value.startsWith("_decompiled/")) {
    value = value.slice("_decompiled/".length);
  }
  if (root.id === "apk-smali" && value.startsWith("_apktool/")) {
    value = value.slice("_apktool/".length);
  }
  return value;
}

function displayRootPath(root, relativePath) {
  const value = String(relativePath || "").replace(/^\/+/, "");
  if (root.prefix) return [root.prefix, value].filter(Boolean).join("/");
  return value;
}

export function resolveSourceFile(review, requestedPath, rootHint = "auto") {
  const requested = String(requestedPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  if (!requested) throw Object.assign(new Error("A source path is required."), { status: 400 });
  const roots = sourceRoots(review);
  const candidates = rootHint && rootHint !== "auto" ? roots.filter((root) => root.id === rootHint) : roots;
  for (const root of candidates) {
    const relativeRequest = rootRelativeRequests(root, requested);
    const attempts = [relativeRequest];
    if (root.id === "apk-java" && !relativeRequest.startsWith("sources/")) attempts.push(`sources/${relativeRequest}`);
    if (root.id === "apk-smali" && !relativeRequest.startsWith("smali")) {
      attempts.push(`smali/${relativeRequest}`, `smali_classes2/${relativeRequest}`, `smali_classes3/${relativeRequest}`);
    }
    for (const attempt of attempts) {
      const resolved = safeResolve(root.base, attempt);
      if (!resolved) continue;
      try {
        if (!fs.statSync(resolved).isFile()) continue;
      } catch { continue; }
      const relative = path.relative(root.base, resolved).split(path.sep).join("/");
      return { root: root.id, root_label: root.label, base: root.base, absolute: resolved, path: displayRootPath(root, relative) };
    }
  }
  throw Object.assign(new Error(`Source file not found: ${requested}`), { status: 404 });
}

export function listSourceTree(review, rootId = "auto", requestedPath = "") {
  const roots = sourceRoots(review);
  const root = rootId && rootId !== "auto" ? roots.find((item) => item.id === rootId) : roots[0];
  if (!root) throw Object.assign(new Error("No source view is available for this review yet."), { status: 404 });
  const rawRelative = String(requestedPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  const relative = rootRelativeRequests(root, rawRelative);
  const directory = safeResolve(root.base, relative);
  if (!directory) throw Object.assign(new Error("Invalid source directory."), { status: 400 });
  let stat;
  try { stat = fs.statSync(directory); } catch { throw Object.assign(new Error("Source directory not found."), { status: 404 }); }
  if (!stat.isDirectory()) throw Object.assign(new Error("Not a directory."), { status: 400 });
  const entries = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    if (entry.name.startsWith(".") && entry.name !== ".env.example") continue;
    if (entries.length >= MAX_TREE_ENTRIES) break;
    const full = path.join(directory, entry.name);
    let size = 0;
    try { size = entry.isFile() ? fs.statSync(full).size : 0; } catch { /* ignore */ }
    const relativeEntry = path.relative(root.base, full).split(path.sep).join("/");
    entries.push({
      name: entry.name,
      path: displayRootPath(root, relativeEntry),
      type: entry.isDirectory() ? "directory" : "file",
      size,
    });
  }
  entries.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === "directory" ? -1 : 1));
  return { root: root.id, root_label: root.label, path: rawRelative, entries };
}

function readHead(absolute, bytes) {
  const fd = fs.openSync(absolute, "r");
  try {
    const buffer = Buffer.alloc(bytes);
    const read = fs.readSync(fd, buffer, 0, bytes, 0);
    return buffer.subarray(0, read);
  } finally {
    fs.closeSync(fd);
  }
}

// Stream a large file and keep only the requested line window. Returns the
// window text plus the true line count so the caller can page through it.
function readTextWindow(absolute, wantedLine, context) {
  const start = Math.max(1, wantedLine - context);
  const end = wantedLine + context;
  const fd = fs.openSync(absolute, "r");
  const chunk = Buffer.alloc(256 * 1024);
  const decoder = new StringDecoder("utf8");
  const lines = [];
  let position = 0;
  let leftover = "";
  let newlines = 0;
  const push = (line) => {
    const number = newlines + 1;
    if (number >= start && number <= end) lines.push(line.endsWith("\r") ? line.slice(0, -1) : line);
  };
  try {
    for (;;) {
      const read = fs.readSync(fd, chunk, 0, chunk.length, position);
      if (!read) break;
      position += read;
      const text = leftover + decoder.write(chunk.subarray(0, read));
      const parts = text.split("\n");
      leftover = parts.pop();
      for (const part of parts) {
        push(part);
        newlines += 1;
      }
    }
    push(leftover + decoder.end());
  } finally {
    fs.closeSync(fd);
  }
  const lineCount = newlines + 1;
  return { lines, lineCount, lineStart: Math.min(start, lineCount), lineEnd: Math.min(end, lineCount) };
}

export function readSourceFile(review, requestedPath, rootHint = "auto", maxBytes = MAX_FILE_BYTES, options = {}) {
  const resolved = resolveSourceFile(review, requestedPath, rootHint);
  const stat = fs.statSync(resolved.absolute);
  const ext = path.extname(resolved.absolute).toLowerCase();
  const limit = Math.min(Number(maxBytes) || MAX_FILE_BYTES, 8 * 1024 * 1024);
  const targetLine = Math.max(1, Number(options.line) || 1);
  const context = Math.min(Math.max(Number(options.context) || DEFAULT_WINDOW_LINES, 50), MAX_WINDOW_LINES);
  const head = readHead(resolved.absolute, 8192);
  const binary = BINARY_EXTENSIONS.has(ext) || head.includes(0);
  if (binary) {
    throw Object.assign(new Error("Binary files cannot be shown in the source viewer."), { status: 415 });
  }
  if (stat.size <= limit) {
    const text = fs.readFileSync(resolved.absolute, "utf8");
    return {
      root: resolved.root,
      root_label: resolved.root_label,
      path: resolved.path,
      text,
      line_count: text.split(/\r?\n/).length,
      line_start: 1,
      line_end: text.split(/\r?\n/).length,
      size: stat.size,
      language: languageFor(ext),
      windowed: false,
    };
  }
  let window = readTextWindow(resolved.absolute, targetLine, context);
  if (window.lines.length === 0 && window.lineCount > 0) {
    window = readTextWindow(resolved.absolute, window.lineCount, context);
  }
  return {
    root: resolved.root,
    root_label: resolved.root_label,
    path: resolved.path,
    text: window.lines.join("\n"),
    line_count: window.lineCount,
    line_start: window.lineStart,
    line_end: window.lineEnd,
    size: stat.size,
    language: languageFor(ext),
    windowed: true,
    window_context: context,
  };
}

function languageFor(ext) {
  return {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".json": "json", ".java": "java",
    ".kt": "kotlin", ".kts": "kotlin", ".smali": "smali", ".xml": "xml", ".html": "xml",
    ".css": "css", ".scss": "scss", ".py": "python", ".rb": "ruby", ".go": "go",
    ".php": "php", ".sh": "bash", ".yml": "yaml", ".yaml": "yaml", ".sql": "sql",
    ".md": "markdown", ".swift": "swift", ".c": "c", ".h": "c", ".cpp": "cpp", ".cs": "csharp",
  }[ext] || "plaintext";
}
