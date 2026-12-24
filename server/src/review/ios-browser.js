import fs from "node:fs";
import path from "node:path";
import { config, reviewDir } from "../config.js";
import { isImagePath, isTextPath, readZipEntry, zipEntries } from "./apk-browser.js";

const IOS_CONTAINER_RE = /\.(ipa|app)$/i;
const MAX_PREVIEW_BYTES = 2 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024;

function safeInside(root, candidate) {
  const resolved = path.resolve(root, candidate);
  const relative = path.relative(root, resolved);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative)) ? resolved : null;
}

export function resolveIosPath(review, context = null) {
  if (context?.apk && !context?.ios) return null;
  const dir = reviewDir(review.id);
  const workspace = path.join(config.workspacesDir, review.id);
  const candidates = [];
  const add = (root, name) => {
    if (!name) return;
    const resolved = safeInside(root, name);
    if (resolved) candidates.push(resolved);
  };
  add(workspace, context?.ios?.source_file);
  add(dir, review.filename);
  add(dir, review.upload_path);
  try {
    for (const name of fs.readdirSync(dir)) {
      if (name.startsWith("_")) continue;
      if (IOS_CONTAINER_RE.test(name)) add(dir, name);
    }
  } catch {
    // Missing directory is handled below.
  }
  for (const candidate of candidates) {
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile() && stat.size > 0) return candidate;
    } catch {
      // Try the next candidate.
    }
  }
  return null;
}

function kindFor(file) {
  return isImagePath(file) ? "image" : isTextPath(file) ? "text" : "binary";
}

export async function listIosEntries(review, context = null) {
  const stored = context?.ios?.file_entries;
  if (stored && Array.isArray(stored.entries) && stored.entries.length) {
    return {
      count: Number(stored.count) || stored.entries.length,
      truncated: Boolean(stored.truncated),
      source: "ios",
      entries: stored.entries.map((entry) => ({
        path: entry.path,
        size: Number(entry.size) || 0,
        compressed: Number(entry.compressed) || 0,
        directory: Boolean(entry.directory),
        kind: kindFor(entry.path),
      })),
    };
  }
  const iosPath = resolveIosPath(review, context);
  if (!iosPath) return { count: 0, truncated: false, source: "missing", entries: [], error: "iOS container not found." };
  const listed = await zipEntries(iosPath);
  return { ...listed, source: "ios" };
}

export async function previewIosEntry(review, context, entryPath, { maxBytes = MAX_PREVIEW_BYTES } = {}) {
  const iosPath = resolveIosPath(review, context);
  if (!iosPath) throw Object.assign(new Error("iOS container not found."), { status: 404 });
  const tree = await listIosEntries(review, context);
  const entry = tree.entries.find((item) => item.path === entryPath);
  if (!entry) throw Object.assign(new Error("Entry not found in the iOS package."), { status: 404 });
  const { data, size } = await readZipEntry(iosPath, entryPath, maxBytes);
  const hasNul = data.subarray(0, 4096).includes(0);
  const lower = entryPath.toLowerCase();
  let text = null;
  if (isTextPath(entryPath) && !hasNul) text = data.toString("utf8");
  const kind = isImagePath(entryPath) ? "image" : text != null ? "text" : "binary";
  return {
    path: entryPath,
    size,
    kind,
    text,
    truncated: false,
    compiled: false,
  };
}

export async function readIosEntryBuffer(review, context, entryPath, { maxBytes = MAX_DOWNLOAD_BYTES } = {}) {
  const iosPath = resolveIosPath(review, context);
  if (!iosPath) throw Object.assign(new Error("iOS container not found."), { status: 404 });
  const tree = await listIosEntries(review, context);
  if (!tree.entries.some((entry) => entry.path === entryPath)) {
    throw Object.assign(new Error("Entry not found in the iOS package."), { status: 404 });
  }
  return readZipEntry(iosPath, entryPath, maxBytes);
}

export function iosInfo(context = null) {
  if (!context?.ios) return null;
  return {
    app: context.ios.app || {},
    signing: context.ios.signing || {},
    entitlements: context.ios.entitlements || {},
    privacy: context.ios.privacy || null,
    frameworks: context.ios.frameworks || [],
    extensions: context.ios.extensions || [],
    binaries: context.ios.binaries || [],
    managed_assemblies: context.ios.managed_assemblies || [],
    managed_bytes: Number(context.ios.managed_bytes) || 0,
    config_hits: context.ios.config_hits || [],
    defenses: context.ios.defenses || {},
    coverage: context.ios.coverage || null,
    summary: context.ios.summary || null,
  };
}
