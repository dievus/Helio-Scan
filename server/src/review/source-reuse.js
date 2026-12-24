import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { config, reviewDir } from "../config.js";
import { copyVaultEntriesForReview } from "../vault.js";

const SOURCE_HASH_VERSION = "helioscan-source-v1";
const DECODE_CACHE_ENTRIES = ["_decompiled", "_decompiled.profile", "_apktool", "_apktool-resources", "_apktool.profile"];

export async function hashFileSha256(filePath) {
  const hash = crypto.createHash("sha256");
  for await (const chunk of fs.createReadStream(filePath)) hash.update(chunk);
  return hash.digest("hex");
}

export async function hashDirectorySha256(root) {
  const hash = crypto.createHash("sha256");
  let files = 0;
  const walk = async (dir, relativeBase) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const relativePath = relativeBase ? `${relativeBase}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        await walk(full, relativePath);
        continue;
      }
      if (entry.isSymbolicLink()) {
        const target = fs.readlinkSync(full);
        hash.update(`link\0${relativePath}\0${target}\n`);
        files += 1;
        continue;
      }
      if (!entry.isFile()) continue;
      const digest = await hashFileSha256(full);
      hash.update(`file\0${relativePath}\0${digest}\n`);
      files += 1;
    }
  };
  await walk(root, "");
  return { sha256: hash.digest("hex"), files };
}

export async function computeReviewSourceHashes(reviewId, review) {
  const root = reviewDir(reviewId);
  const mode = review?.upload_mode === "files" ? "files" : "zip";
  let artifactSha256 = "";
  let fileCount = 0;
  if (mode === "zip") {
    const relative = String(review?.upload_path || "upload.zip");
    const file = path.join(root, relative);
    if (!fs.existsSync(file)) throw new Error("The retained upload archive is missing.");
    artifactSha256 = await hashFileSha256(file);
    fileCount += 1;
  } else {
    const manifestRelative = String(review?.manifest_path || "manifest.json");
    const manifestFile = path.join(root, manifestRelative);
    if (!fs.existsSync(manifestFile)) throw new Error("The retained upload manifest is missing.");
    const manifestText = fs.readFileSync(manifestFile, "utf8");
    let manifest = [];
    try { manifest = JSON.parse(manifestText); } catch { manifest = []; }
    if (!Array.isArray(manifest)) manifest = [];
    const uploadFiles = Array.isArray(review?.upload_files) ? review.upload_files : [];
    const pairs = uploadFiles.map((relative, index) => ({
      logical: String(manifest[index] ?? relative),
      relative: String(relative),
    })).sort((a, b) => a.logical.localeCompare(b.logical));
    const hash = crypto.createHash("sha256");
    hash.update(`files-upload\0${pairs.length}\0`);
    for (const pair of pairs) {
      const file = path.join(root, pair.relative);
      if (!fs.existsSync(file)) throw new Error(`The retained uploaded file is missing: ${pair.relative}`);
      const digest = await hashFileSha256(file);
      hash.update(`\nfile\0${pair.logical}\0${digest}`);
      fileCount += 1;
    }
    artifactSha256 = hash.digest("hex");
  }

  const extras = [];
  const companionRelative = review?.companion_source_path ? String(review.companion_source_path) : "";
  if (companionRelative) {
    const companionRoot = path.join(root, companionRelative);
    if (fs.existsSync(companionRoot) && fs.statSync(companionRoot).isDirectory()) {
      const tree = await hashDirectorySha256(companionRoot);
      extras.push(`companion:${review?.companion_source_mode || "dir"}:${tree.sha256}`);
      fileCount += tree.files;
    }
  }
  const mappingRelative = review?.mapping_path ? String(review.mapping_path).replace(/\\/g, "/") : "";
  if (mappingRelative) {
    const mappingFile = path.join(root, mappingRelative);
    if (fs.existsSync(mappingFile) && fs.statSync(mappingFile).isFile()) {
      const digest = await hashFileSha256(mappingFile);
      extras.push(`mapping:${mappingRelative}:${digest}`);
      fileCount += 1;
    }
  }
  let sourceSha256 = artifactSha256;
  if (extras.length) {
    sourceSha256 = crypto.createHash("sha256")
      .update(`${SOURCE_HASH_VERSION}\nprimary:${artifactSha256}\n${extras.join("\n")}\n`)
      .digest("hex");
  }
  return {
    source_sha256: sourceSha256,
    artifact_sha256: artifactSha256,
    source_hash_algorithm: "sha256",
    source_file_count: fileCount,
    source_hashed_at: new Date().toISOString(),
  };
}

function hasRetainedUpload(reviewId, review) {
  const root = reviewDir(reviewId);
  if (!fs.existsSync(root)) return false;
  if (review?.upload_mode === "files") {
    const manifest = path.join(root, review.manifest_path || "manifest.json");
    return fs.existsSync(manifest) && (Array.isArray(review.upload_files) ? review.upload_files : []).some((relative) => fs.existsSync(path.join(root, String(relative))));
  }
  return fs.existsSync(path.join(root, review?.upload_path || "upload.zip"));
}

export async function ensureReviewSourceHashes(store, reviewId, { log = false } = {}) {
  const current = store.get(reviewId);
  if (!current) return null;
  if (current.source_sha256 && current.artifact_sha256) return current;
  if (!hasRetainedUpload(reviewId, current)) return null;
  const hashes = await computeReviewSourceHashes(reviewId, current);
  const updated = store.update(reviewId, hashes) || { ...current, ...hashes };
  if (log) store.log(reviewId, "info", `Uploaded source SHA-256: ${hashes.source_sha256.slice(0, 16)}… (${hashes.source_file_count} file${hashes.source_file_count === 1 ? "" : "s"} hashed).`);
  return updated;
}

export async function prepareSourceFingerprint(store, record, { compare = true } = {}) {
  const hashes = await computeReviewSourceHashes(record.id, record);
  Object.assign(record, hashes);
  if (compare && record.project_id) {
    try {
      record.source_compare = await compareSourceWithPrevious(store, record);
    } catch {
      record.source_compare = null;
    }
  }
  return record;
}

export function logSourceFingerprint(store, reviewId) {
  const review = store.get(reviewId);
  if (!review?.source_sha256) return;
  store.log(reviewId, "info", `Uploaded source SHA-256: ${review.source_sha256.slice(0, 16)}…${review.source_file_count ? ` (${review.source_file_count} file${review.source_file_count === 1 ? "" : "s"})` : ""}.`);
  const compare = review.source_compare;
  if (!compare?.previous_review_id) return;
  const previous = String(compare.previous_review_id).slice(0, 8);
  if (compare.same_source) {
    store.log(reviewId, "info", `Uploaded source SHA-256 matches review ${previous}; identical source.`);
  } else if (compare.same_artifact) {
    store.log(reviewId, "info", `Primary upload SHA-256 matches review ${previous}, but companion source or mapping differs.`);
  } else {
    store.log(reviewId, "info", `Uploaded source SHA-256 differs from review ${previous} (${String(compare.previous_source_sha256 || "").slice(0, 12)}… → ${String(review.source_sha256 || "").slice(0, 12)}…).`);
  }
}

export async function compareSourceWithPrevious(store, current) {
  if (!current?.project_id || !current?.source_sha256) return null;
  const previousReviews = store.list()
    .filter((item) => item.id !== current.id && item.project_id === current.project_id)
    .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
  for (const previous of previousReviews.slice(0, 12)) {
    let candidate = previous;
    if (!candidate.source_sha256 || !candidate.artifact_sha256) {
      try {
        candidate = await ensureReviewSourceHashes(store, previous.id) || previous;
      } catch {
        continue;
      }
    }
    if (!candidate.source_sha256) continue;
    return {
      previous_review_id: candidate.id,
      previous_created_at: candidate.created_at || null,
      previous_status: candidate.status || null,
      previous_source_sha256: candidate.source_sha256,
      previous_artifact_sha256: candidate.artifact_sha256 || null,
      same_source: candidate.source_sha256 === current.source_sha256,
      same_artifact: Boolean(candidate.artifact_sha256 && candidate.artifact_sha256 === current.artifact_sha256),
      compared_at: new Date().toISOString(),
    };
  }
  return null;
}

function copyDecodeCache(sourceReview, targetReview) {
  const sourceDir = reviewDir(sourceReview.id);
  const targetDir = reviewDir(targetReview.id);
  fs.mkdirSync(targetDir, { recursive: true });
  let copied = 0;
  for (const name of DECODE_CACHE_ENTRIES) {
    const from = path.join(sourceDir, name);
    if (!fs.existsSync(from)) continue;
    fs.cpSync(from, path.join(targetDir, name), { recursive: true, force: true, dereference: false });
    copied += 1;
  }
  return copied;
}

function factsForCache(context) {
  const facts = {};
  if (context?.stats) facts.stats = context.stats;
  if (Array.isArray(context?.packages)) facts.packages = context.packages;
  if (context?.stack) facts.stack = context.stack;
  if (context?.apk && typeof context.apk === "object") facts.apk = context.apk;
  if (context?.ios && typeof context.ios === "object") facts.ios = context.ios;
  if (context?.request_map && typeof context.request_map === "object") facts.request_map = context.request_map;
  if (context?.web_defenses && typeof context.web_defenses === "object") facts.web_defenses = context.web_defenses;
  return facts;
}

/**
 * Reuse only the expensive front-end decomposition and fact-gathering output:
 * decompiled APK trees, resource decode, package inventory, APK/iOS facts,
 * request map, and web-defense inventory. All audit commands, syntax checks,
 * SAST, route-control checks, deterministic findings, AI analysis, enrichment,
 * validation, and rendering are recomputed fresh by the scan pipeline.
 */
export async function prepareReusableFacts(store, reviewId, { fresh = false } = {}) {
  if (fresh) return null;
  let target = store.get(reviewId);
  if (!target?.project_id) return null;
  if (target.facts_reused_from_review_id) {
    const cacheFile = path.join(reviewDir(reviewId), "fact-cache.json");
    if (fs.existsSync(cacheFile)) return target;
  }
  if (!target.source_sha256 || !target.artifact_sha256) {
    try {
      target = await ensureReviewSourceHashes(store, reviewId) || target;
    } catch {
      return null;
    }
  }
  if (!target?.source_sha256) return null;
  const candidates = store.list()
    .filter((item) => item.id !== target.id
      && item.project_id === target.project_id
      && item.status === "completed")
    .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
  for (const candidate of candidates) {
    let source = candidate;
    if (!source.source_sha256 || !source.artifact_sha256) {
      try {
        source = await ensureReviewSourceHashes(store, source.id) || source;
      } catch {
        continue;
      }
    }
    if (source.source_sha256 !== target.source_sha256) continue;
    const sourceContextFile = path.join(reviewDir(source.id), "context.json");
    if (!fs.existsSync(sourceContextFile)) continue;
    let sourceContext;
    try {
      sourceContext = JSON.parse(fs.readFileSync(sourceContextFile, "utf8"));
    } catch {
      continue;
    }
    if (!sourceContext || typeof sourceContext !== "object") continue;
    try {
      const targetDir = reviewDir(reviewId);
      fs.mkdirSync(targetDir, { recursive: true });
      const cacheEntries = copyDecodeCache(source, target);
      const facts = factsForCache(sourceContext);
      const cacheFile = path.join(targetDir, "fact-cache.json");
      fs.writeFileSync(cacheFile, `${JSON.stringify({
        version: 1,
        source_sha256: target.source_sha256,
        from_review_id: source.id,
        from_created_at: source.created_at || null,
        created_at: new Date().toISOString(),
        facts,
      }, null, 2)}\n`, "utf8");
      let vaultCopied = null;
      try { vaultCopied = copyVaultEntriesForReview(source, target); } catch { vaultCopied = null; }
      const steps = ["package_inventory", "source_inventory"];
      if (facts.apk) steps.push("apk_facts");
      if (facts.ios) steps.push("ios_facts");
      if (cacheEntries) steps.push("decompilation");
      if (facts.request_map) steps.push("request_map");
      if (facts.web_defenses) steps.push("web_defenses");
      const now = new Date().toISOString();
      const updated = store.update(reviewId, {
        facts_reused_from_review_id: source.id,
        facts_reused_at: now,
        facts_reused_sha256: target.source_sha256,
        facts_reused_steps: [...new Set(steps)],
        ...(vaultCopied != null ? { vault_secret_count: vaultCopied } : {}),
      }) || target;
      store.log(reviewId, "info", `Reused cached decompilation and front-end facts from review ${source.id.slice(0, 8)} (identical source SHA-256 ${String(target.source_sha256).slice(0, 16)}…); deterministic and AI vulnerability analysis will run fresh.`);
      return updated;
    } catch (error) {
      store.log(reviewId, "warn", `Could not reuse cached facts from review ${source.id.slice(0, 8)}: ${String(error?.message || error).slice(0, 300)}`);
      return null;
    }
  }
  return null;
}
