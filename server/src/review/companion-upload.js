import fs from "node:fs";
import path from "node:path";
import { config } from "../config.js";
import { extractZip, safeRelativePath } from "../archive.js";
import {
  MAX_MAPPING_BYTES,
  countMappingEntries,
  detectMappingFormat,
  writeMappingMeta,
} from "./apk-mapping.js";

function cleanupTemp(file) {
  if (!file?.path) return;
  try { fs.rmSync(file.path, { force: true }); } catch { /* ignore */ }
}

/**
 * Persist optional companion source and ProGuard/R8 (or Tiny/Enigma) mapping
 * alongside an APK upload. Returns fields to merge onto the review record.
 */
export async function persistCompanionArtifacts(destination, files = {}, body = {}) {
  const result = {
    companion_source_path: null,
    companion_source_mode: null,
    mapping_path: null,
    mapping_format: null,
    mapping_entries: 0,
    mapping_file_name: null,
  };

  const mappingFile = files.mapping?.[0] || null;
  if (mappingFile) {
    if (Number(mappingFile.size) > MAX_MAPPING_BYTES) {
      cleanupTemp(mappingFile);
      throw new Error("Mapping file exceeds the 64 MB limit.");
    }
    const mapDir = path.join(destination, "_mapping");
    fs.mkdirSync(mapDir, { recursive: true });
    const original = path.basename(String(mappingFile.originalname || "mapping.txt")).replace(/\0/g, "") || "mapping.txt";
    const storedName = /mapping|proguard|\.map$|\.tiny$|\.txt$/i.test(original) ? original : "mapping.txt";
    const target = path.join(mapDir, storedName);
    fs.renameSync(mappingFile.path, target);
    const sample = fs.readFileSync(target, "utf8").slice(0, 16000);
    const format = detectMappingFormat(storedName, sample);
    const entries = countMappingEntries(fs.readFileSync(target, "utf8"), format === "unknown" ? "proguard" : format);
    const relative = path.join("_mapping", storedName).split(path.sep).join("/");
    writeMappingMeta(destination, {
      path: relative,
      format,
      entries,
      file_name: storedName,
      applied: false,
      uploaded_at: new Date().toISOString(),
    });
    result.mapping_path = relative;
    result.mapping_format = format;
    result.mapping_entries = entries;
    result.mapping_file_name = storedName;
  }

  const companionArchive = files.companion_archive?.[0] || null;
  const companionFiles = Array.isArray(files.companion_files) ? files.companion_files : [];
  if (companionArchive && companionFiles.length) {
    cleanupTemp(companionArchive);
    for (const file of companionFiles) cleanupTemp(file);
    throw new Error("Provide either a companion archive or companion files, not both.");
  }

  if (companionArchive) {
    if (!Number(companionArchive.size)) {
      cleanupTemp(companionArchive);
      throw new Error("The companion source archive is empty.");
    }
    if (companionArchive.size > config.maxUploadBytes) {
      cleanupTemp(companionArchive);
      throw new Error("Companion source exceeds the upload limit.");
    }
    const companionRoot = path.join(destination, "_companion-source");
    fs.mkdirSync(companionRoot, { recursive: true });
    const archivePath = path.join(destination, "_companion-source.zip");
    fs.renameSync(companionArchive.path, archivePath);
    await extractZip(archivePath, companionRoot, config);
    result.companion_source_path = "_companion-source";
    result.companion_source_mode = "zip";
  } else if (companionFiles.length) {
    let manifest;
    try {
      manifest = JSON.parse(body.companion_manifest || "[]");
    } catch {
      for (const file of companionFiles) cleanupTemp(file);
      throw new Error("The companion upload manifest is invalid.");
    }
    if (!Array.isArray(manifest) || manifest.length !== companionFiles.length) {
      for (const file of companionFiles) cleanupTemp(file);
      throw new Error("The companion upload manifest does not match the uploaded files.");
    }
    const companionRoot = path.join(destination, "_companion-source");
    fs.mkdirSync(companionRoot, { recursive: true });
    let total = 0;
    companionFiles.forEach((file, index) => {
      total += file.size;
      const relative = safeRelativePath(manifest[index] || file.originalname || `file-${index}`);
      const target = path.join(companionRoot, relative);
      if (!target.startsWith(`${companionRoot}${path.sep}`)) {
        throw new Error("Invalid companion file path.");
      }
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.renameSync(file.path, target);
    });
    if (total > config.maxUploadBytes) throw new Error("Companion source exceeds the upload limit.");
    result.companion_source_path = "_companion-source";
    result.companion_source_mode = "files";
  }

  return result;
}

export function hasCompanionSource(review, reviewPath = null) {
  if (review?.companion_source_path) {
    const base = reviewPath || null;
    if (!base) return true;
    try {
      return fs.statSync(path.join(base, review.companion_source_path)).isDirectory();
    } catch {
      return false;
    }
  }
  return false;
}
