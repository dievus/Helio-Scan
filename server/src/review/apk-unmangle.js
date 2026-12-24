import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { config } from "../config.js";

const execFileAsync = promisify(execFile);
const MAX_FALLBACK_JAVA_FILES = 5000;
const PSEUDO_DIR = path.join("_decompiled", "unmangled");

function countJavaFiles(root, limit = MAX_FALLBACK_JAVA_FILES + 1) {
  let count = 0;
  const stack = [root];
  while (stack.length && count < limit) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else if (entry.isFile() && entry.name.toLowerCase().endsWith(".java")) {
        count += 1;
        if (count >= limit) break;
      }
    }
  }
  return count;
}

export function pseudoMappingOutputDir(reviewDir) {
  return path.join(reviewDir, PSEUDO_DIR);
}

/**
 * Read the generated pseudo-mapping for the explorer. Rows are bounded so a
 * very large package cannot send an unbounded JSON payload to the browser.
 */
export function readPseudoMapping(reviewDir, { rowLimit = 5000 } = {}) {
  const file = path.join(pseudoMappingOutputDir(reviewDir), "pseudo_mapping.json");
  if (!fs.existsSync(file)) return null;
  const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  const source = parsed?.mappings && typeof parsed.mappings === "object" ? parsed.mappings : {};
  const bound = (rows) => (Array.isArray(rows) ? rows.slice(0, rowLimit) : []);
  const totals = {
    classes: Array.isArray(source.classes) ? source.classes.length : 0,
    methods: Array.isArray(source.methods) ? source.methods.length : 0,
    fields: Array.isArray(source.fields) ? source.fields.length : 0,
  };
  return {
    status: "generated",
    input: parsed?.input || null,
    generated_at: parsed?.generated_at || null,
    disclaimer: parsed?.disclaimer || "These names are inferred by static heuristics. They are NOT the original developer names and cannot replace a lost mapping file.",
    summary: parsed?.summary || {},
    totals,
    truncated: {
      classes: totals.classes > rowLimit,
      methods: totals.methods > rowLimit,
      fields: totals.fields > rowLimit,
    },
    mappings: {
      classes: bound(source.classes),
      methods: bound(source.methods),
      fields: bound(source.fields),
    },
  };
}

/**
 * Pick the bounded app source subset when present. The full decoded tree can
 * contain tens of thousands of bundled SDK classes; running the heuristic
 * unmangler on that would waste time and produce mostly library suggestions.
 */
export function resolvePseudoMappingSource(reviewDir) {
  const appSources = path.join(reviewDir, "_decompiled", "app-sources");
  const appCount = countJavaFiles(appSources);
  if (appCount > 0) {
    return {
      root: appSources,
      relative: "_decompiled/app-sources",
      java_files: appCount,
      truncated: appCount > MAX_FALLBACK_JAVA_FILES,
    };
  }
  const sources = path.join(reviewDir, "_decompiled", "sources");
  const sourceCount = countJavaFiles(sources);
  if (sourceCount > 0 && sourceCount <= MAX_FALLBACK_JAVA_FILES) {
    return {
      root: sources,
      relative: "_decompiled/sources",
      java_files: sourceCount,
      truncated: false,
    };
  }
  return null;
}

function removeOutput(reviewDir) {
  try {
    fs.rmSync(pseudoMappingOutputDir(reviewDir), { recursive: true, force: true });
  } catch {
    // Best-effort cleanup of a stale pseudo-mapping directory.
  }
}

/**
 * Generate a read-only heuristic pseudo-mapping when no genuine mapping file
 * is available. Never modifies decompiled sources, the APK, or real mappings.
 */
export async function runApkPseudoMapping({
  reviewDir,
  mappingFile = null,
  mappingUploaded = false,
  timeoutMs = 180000,
} = {}) {
  const started = Date.now();
  const finish = (payload) => ({
    ...payload,
    source: payload.source || null,
    output_dir: payload.status === "generated" ? PSEUDO_DIR.split(path.sep).join("/") : null,
    duration_ms: Date.now() - started,
    generated_at: new Date().toISOString(),
    heuristic_only: true,
  });

  if (mappingFile || mappingUploaded) {
    removeOutput(reviewDir);
    return finish({
      status: "skipped_real_mapping",
      reason: "a genuine deobfuscation mapping file is available",
      mapping_file: mappingFile || "uploaded",
    });
  }

  const source = resolvePseudoMappingSource(reviewDir);
  if (!source) {
    removeOutput(reviewDir);
    return finish({
      status: "skipped_no_sources",
      reason: "decompiled Java sources are unavailable",
    });
  }

  const script = path.join(config.reviewKitDir, "scripts", "apk-unmangle.py");
  try {
    const { stdout } = await execFileAsync(config.apkPythonBin, [
      script,
      source.root,
      "--out",
      pseudoMappingOutputDir(reviewDir),
    ], {
      timeout: Math.max(30000, Number(timeoutMs) || 180000),
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, PYTHONIOENCODING: "utf-8" },
    });
    const line = String(stdout || "").trim().split(/\r?\n/).filter(Boolean).pop();
    const parsed = line ? JSON.parse(line) : null;
    if (!parsed || typeof parsed !== "object") {
      removeOutput(reviewDir);
      return finish({
        status: "failed",
        reason: "pseudo-mapping helper returned no status",
        source: source.relative,
      });
    }
    if (parsed.status !== "generated") removeOutput(reviewDir);
    return finish({
      ...parsed,
      source: source.relative,
      files: parsed.status === "generated"
        ? {
          json: `${PSEUDO_DIR.split(path.sep).join("/")}/pseudo_mapping.json`,
          csv: `${PSEUDO_DIR.split(path.sep).join("/")}/pseudo_mapping.csv`,
          report: `${PSEUDO_DIR.split(path.sep).join("/")}/report.md`,
        }
        : null,
    });
  } catch (error) {
    const message = String(error?.stderr || error?.message || error).replace(/\s+/g, " ").trim().slice(0, 400);
    return finish({
      status: "failed",
      reason: message || "pseudo-mapping helper failed",
      source: source.relative,
    });
  }
}
