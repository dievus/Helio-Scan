import fs from "node:fs";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import yauzl from "yauzl";
import { config } from "./config.js";
import { isEnvFileName, scanEnvText } from "./env-audit.js";
import { redactSecretHit, scanBufferForSecrets } from "./secrets/scan.js";

const IGNORED_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt",
  ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache",
  "target", "vendor", "__MACOSX",
]);

const SENSITIVE_BASENAMES = new Set([
  ".env", ".env.local", ".env.production", ".env.development", ".ds_store", "opencode-auth.json", "opencode-auth",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
]);

const SENSITIVE_EXTENSIONS = new Set([
  ".pem", ".key", ".p12", ".pfx", ".jks",
  ".db", ".sqlite", ".sqlite3", ".log",
]);

// Large test/document assets such as PDFs, images, fonts, and media can be
// highly compressible without being zip bombs. Keep the ratio guard for code
// and unknown file types, but allow these known document/media extensions.
const SAFE_HIGH_RATIO_EXTENSION = /\.(?:pdf|png|jpe?g|gif|webp|bmp|tiff?|ico|svg|woff2?|ttf|otf|eot|mp[34]|m4a|wav|ogg|webm|mov|avi|zip|gz|tgz|bz2|xz|7z|tar)$/i;

// App bundles (APKS/XAPK/APKM) and ZIPs that contain split APKs are packages,
// not source trees. Detect them before extraction so a large split APK is not
// rejected by the source per-file limit.
export function inspectAndroidBundle(zipPath) {
  return new Promise((resolve) => {
    yauzl.open(zipPath, { lazyEntries: true }, (error, zipfile) => {
      if (error || !zipfile) return resolve(false);
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        try { zipfile.close(); } catch { /* ignore */ }
        resolve(value);
      };
      zipfile.on("entry", (entry) => {
        const name = String(entry.fileName || "").replace(/\\/g, "/");
        const lower = name.toLowerCase();
        const parts = lower.split("/").filter(Boolean);
        const depth = parts.length;
        const baseName = parts[parts.length - 1] || "";
        const isBaseOrSplit = /^(?:base|split_config[^/]*)\.apk$/i.test(baseName);
        // Accept APKs at the ZIP root or inside one top-level folder. Windows
        // "Send to -> Compressed folder" on a folder commonly produces the
        // latter, and a split bundle must not be mistaken for source files.
        const rootApk = (lower.endsWith(".apk") || lower.endsWith(".aab"))
          && (depth === 1 || (depth === 2 && isBaseOrSplit));
        const rootManifest = baseName === "androidmanifest.xml" && depth <= 2;
        const aabBase = lower === "base/manifest/androidmanifest.xml" || lower.startsWith("base/dex/");
        if (rootApk || rootManifest || aabBase) {
          finish(true);
          return;
        }
        zipfile.readEntry();
      });
      zipfile.on("end", () => finish(false));
      zipfile.on("error", () => finish(false));
      zipfile.readEntry();
    });
  });
}


// iOS packages are ZIP containers with Payload/<App>.app. Detect them before
// extraction so the original IPA is analyzed in place, like an APK.
export function inspectIosBundle(zipPath) {
  return new Promise((resolve) => {
    yauzl.open(zipPath, { lazyEntries: true }, (error, zipfile) => {
      if (error || !zipfile) return resolve(false);
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        try { zipfile.close(); } catch { /* ignore */ }
        resolve(value);
      };
      zipfile.on("entry", (entry) => {
        const name = String(entry.fileName || "").replace(/\\/g, "/");
        const lower = name.toLowerCase();
        if (/^payload\/[^/]+\.app\/info\.plist$/.test(lower) || /^[^/]+\.app\/info\.plist$/.test(lower)) {
          finish(true);
          return;
        }
        if (lower === "payload/" || lower === "itunesmetadata.plist") {
          finish(true);
          return;
        }
        zipfile.readEntry();
      });
      zipfile.on("end", () => finish(false));
      zipfile.on("error", () => finish(false));
      zipfile.readEntry();
    });
  });
}

export class ArchiveError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

export function safeRelativePath(input) {
  const raw = String(input ?? "").replace(/\\/g, "/");
  if (!raw || raw.includes("\0")) throw new ArchiveError("A file has an empty or invalid path.");
  if (raw.startsWith("/") || /^[A-Za-z]:/.test(raw) || raw.startsWith("//")) {
    throw new ArchiveError(`Absolute paths are not allowed: ${raw}`);
  }
  const parts = raw.split("/");
  if (parts.some((part) => part === ".." || part === "." || part === "")) {
    throw new ArchiveError(`Unsafe path rejected: ${raw}`);
  }
  const lower = parts.map((part) => part.toLowerCase());
  if (lower.some((part) => part.endsWith(":") || /[<>:"|?*]/.test(part))) {
    throw new ArchiveError(`Unsafe Windows path rejected: ${raw}`);
  }
  return parts.join("/");
}

export function isSensitivePath(relativePath) {
  const parts = String(relativePath || "").split("/");
  const base = (parts[parts.length - 1] || "").toLowerCase();
  if (SENSITIVE_BASENAMES.has(base)) return true;
  // Example/template environment files contain placeholders, not secrets.
  if (base.startsWith(".env.") && !/\.(example|sample|template|dist)$/i.test(base)) return true;
  return SENSITIVE_EXTENSIONS.has(path.extname(base));
}

export function classifyPath(relativePath) {
  const parts = String(relativePath || "").split("/");
  if (parts.some((part) => IGNORED_DIRS.has(part.toLowerCase()))) return "ignored";
  if (isSensitivePath(relativePath)) return "sensitive";
  return "normal";
}

export function isIgnoredPath(relativePath) {
  return classifyPath(relativePath) !== "normal";
}

function isSymlinkEntry(entry) {
  const mode = (entry.externalFileAttributes >>> 16) & 0o170000;
  return mode === 0o120000;
}

function entryMode(entry) {
  const mode = (entry.externalFileAttributes >>> 16) & 0o777;
  return mode ? mode.toString(8).padStart(3, "0") : null;
}

function assertInside(root, candidate) {
  const resolved = path.resolve(candidate);
  const base = path.resolve(root);
  if (resolved !== base && !resolved.startsWith(`${base}${path.sep}`)) {
    throw new ArchiveError("Archive entry escapes the workspace.");
  }
  return resolved;
}

function readEntryBuffer(zipfile, entry, maxBytes) {
  return new Promise((resolve, reject) => {
    zipfile.openReadStream(entry, (error, stream) => {
      if (error || !stream) {
        reject(error || new Error("Could not read archive entry."));
        return;
      }
      const chunks = [];
      let size = 0;
      let settled = false;
      const fail = (readError) => {
        if (settled) return;
        settled = true;
        try { stream.destroy(); } catch { /* ignore */ }
        reject(readError);
      };
      stream.on("data", (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
          fail(new Error("Environment file is too large to inspect."));
          return;
        }
        chunks.push(chunk);
      });
      stream.on("end", () => {
        if (settled) return;
        settled = true;
        resolve(Buffer.concat(chunks));
      });
      stream.on("error", fail);
    });
  });
}

export async function extractZip(zipPath, destination, limits = config) {
  fs.mkdirSync(destination, { recursive: true });
  const stats = {
    extracted: 0,
    bytes: 0,
    skipped: 0,
    sensitive_skipped: 0,
    ignored_skipped: 0,
    sensitive_artifacts: [],
    sensitive_scan: [],
    sensitive_hits: [],
    env_audits: [],
    symlinks_skipped: 0,
    symlinks: [],
  };
  const seen = new Set();

  return new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true, decodeStrings: true, validateEntrySizes: true }, (openError, zipfile) => {
      if (openError || !zipfile) {
        reject(new ArchiveError("The ZIP archive could not be opened."));
        return;
      }

      let settled = false;
      const fail = (error) => {
        if (settled) return;
        settled = true;
        try { zipfile.close(); } catch { /* ignore */ }
        reject(error instanceof ArchiveError ? error : new ArchiveError("Archive extraction failed."));
      };

      zipfile.on("error", (error) => fail(new ArchiveError(`Invalid ZIP archive: ${error?.message || error}`)));
      zipfile.on("end", () => {
        if (settled) return;
        settled = true;
        resolve(stats);
      });

      zipfile.on("entry", async (entry) => {
        try {
          const rawName = entry.fileName;
          const isDirectoryEntry = /\/$/.test(rawName);
          const relative = safeRelativePath(rawName.replace(/\/+$/, ""));
          if (isSymlinkEntry(entry)) {
            // Symlinks are common in real repositories (icons, pnpm links,
            // vendored assets). Skip the link instead of failing the review;
            // never follow it outside the extracted workspace.
            stats.skipped += 1;
            stats.symlinks_skipped += 1;
            if (stats.symlinks.length < 20) stats.symlinks.push(relative);
            zipfile.readEntry();
            return;
          }
          if (isDirectoryEntry) {
            zipfile.readEntry();
            return;
          }

          const pathKind = classifyPath(relative);
          if (pathKind !== "normal") {
            stats.skipped += 1;
            if (pathKind === "ignored") {
              stats.ignored_skipped += 1;
            } else {
              stats.sensitive_skipped += 1;
              stats.sensitive_artifacts.push({
                path: relative,
                size: Number(entry.uncompressedSize || 0),
                mode: entryMode(entry),
                kind: "zip",
              });
              if (isEnvFileName(relative) && Number(entry.uncompressedSize || 0) <= 128 * 1024) {
                try {
                  const buffer = await readEntryBuffer(zipfile, entry, 128 * 1024);
                  stats.env_audits.push(...scanEnvText(relative, buffer));
                } catch {
                  // Environment inspection is best-effort; the artifact is
                  // still reported and its contents are never written to disk.
                }
              }
            }
            zipfile.readEntry();
            return;
          }

          const key = relative.toLowerCase();
          if (seen.has(key)) throw new ArchiveError(`Duplicate archive path rejected: ${relative}`);
          seen.add(key);

          if (relative.endsWith("/")) {
            zipfile.readEntry();
            return;
          }

          const uncompressed = Number(entry.uncompressedSize || 0);
          const compressed = Number(entry.compressedSize || 0);
          if (uncompressed > limits.maxFileBytes) {
            throw new ArchiveError(`File exceeds the per-file limit: ${relative}`);
          }
          if (uncompressed > 1024 * 1024
            && compressed > 0
            && uncompressed / compressed > limits.maxCompressionRatio
            && !SAFE_HIGH_RATIO_EXTENSION.test(relative)) {
            throw new ArchiveError(`Suspicious compression ratio rejected: ${relative}`);
          }
          stats.bytes += uncompressed;
          if (stats.bytes > limits.maxUncompressedBytes) {
            throw new ArchiveError("Archive exceeds the uncompressed size limit.");
          }
          stats.extracted += 1;
          if (stats.extracted > limits.maxFiles) {
            throw new ArchiveError("Archive exceeds the file-count limit.");
          }

          const target = assertInside(destination, path.join(destination, relative));
          fs.mkdirSync(path.dirname(target), { recursive: true });

          zipfile.openReadStream(entry, async (streamError, readStream) => {
            if (streamError || !readStream) {
              fail(new ArchiveError(`Could not read archive entry: ${relative}`));
              return;
            }
            try {
              await pipeline(readStream, fs.createWriteStream(target, { flags: "wx" }));
              zipfile.readEntry();
            } catch (error) {
              fail(error);
            }
          });
        } catch (error) {
          fail(error);
        }
      });

      zipfile.readEntry();
    });
  });
}

export async function copyUploadedFiles(files, manifestJson, destination, limits = config) {
  let manifest;
  try {
    manifest = JSON.parse(manifestJson || "[]");
  } catch {
    throw new ArchiveError("The upload manifest is invalid.");
  }
  if (!Array.isArray(manifest) || manifest.length !== files.length) {
    throw new ArchiveError("The upload manifest does not match the uploaded files.");
  }

  fs.mkdirSync(destination, { recursive: true });
  const seen = new Set();
  const stats = {
    extracted: 0,
    bytes: 0,
    skipped: 0,
    sensitive_skipped: 0,
    ignored_skipped: 0,
    sensitive_artifacts: [],
    sensitive_scan: [],
    sensitive_hits: [],
    env_audits: [],
  };

  for (let index = 0; index < files.length; index += 1) {
    const file = files[index];
    const relative = safeRelativePath(manifest[index]);
    const pathKind = classifyPath(relative);
    if (pathKind !== "normal") {
      stats.skipped += 1;
      if (pathKind === "ignored") {
        stats.ignored_skipped += 1;
      } else {
        stats.sensitive_skipped += 1;
        const sensitiveSize = Number(file.size || 0);
        stats.sensitive_artifacts.push({
          path: relative,
          size: sensitiveSize,
          mode: null,
          kind: "upload",
        });
        if (sensitiveSize <= 25 * 1024 * 1024) {
          try {
            const buffer = fs.readFileSync(file.path);
            const scan = scanBufferForSecrets(buffer, relative);
            stats.sensitive_hits.push(...scan.hits);
            stats.sensitive_scan.push({
              path: relative,
              size: buffer.length,
              scanned: !scan.skipped,
              ...(scan.skipped ? { skipped: scan.skipped } : {}),
              binary: Boolean(scan.binary),
              hits: scan.hits.map((hit) => redactSecretHit(hit, relative)),
            });
            if (isEnvFileName(relative) && sensitiveSize <= 128 * 1024) {
              stats.env_audits.push(...scanEnvText(relative, buffer));
            }
          } catch {
            stats.sensitive_scan.push({ path: relative, size: sensitiveSize, scanned: false, skipped: "unreadable", hits: [] });
          }
        } else {
          stats.sensitive_scan.push({ path: relative, size: sensitiveSize, scanned: false, skipped: "too_large", hits: [] });
        }
      }
      fs.rmSync(file.path, { force: true });
      continue;
    }

    const key = relative.toLowerCase();
    if (seen.has(key)) throw new ArchiveError(`Duplicate upload path rejected: ${relative}`);
    seen.add(key);

    if (file.size > limits.maxFileBytes) {
      throw new ArchiveError(`File exceeds the per-file limit: ${relative}`);
    }
    stats.bytes += file.size;
    if (stats.bytes > limits.maxUncompressedBytes) {
      throw new ArchiveError("Upload exceeds the uncompressed size limit.");
    }
    stats.extracted += 1;
    if (stats.extracted > limits.maxFiles) {
      throw new ArchiveError("Upload exceeds the file-count limit.");
    }

    const target = assertInside(destination, path.join(destination, relative));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(file.path, target);
  }

  return stats;
}
