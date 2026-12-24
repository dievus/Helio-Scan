import fs from "node:fs";
import path from "node:path";

export const MAX_MAPPING_BYTES = 64 * 1024 * 1024;

/**
 * Detect ProGuard/R8, Tiny, or Enigma mapping formats from content/name.
 */
export function detectMappingFormat(fileName = "", sample = "") {
  const name = String(fileName || "").toLowerCase();
  const head = String(sample || "").slice(0, 8000);
  if (/\.tiny$/i.test(name) || /^tiny\t/im.test(head) || /^v1\t/im.test(head)) return "tiny";
  if (/\.mapping$/i.test(name) || /^CLASS\s+/im.test(head) || /^METHOD\s+/im.test(head)) return "enigma";
  // ProGuard/R8: "com.foo.Bar -> a:" class blocks and "    void method(...) -> a"
  if (
    /mapping\.txt$/i.test(name)
    || /\.map$/i.test(name)
    || /->\s*[^\s:]+:\s*$/m.test(head)
    || /^\S+ -> \S+:$/m.test(head)
  ) {
    return "proguard";
  }
  if (head.includes("->")) return "proguard";
  return "unknown";
}

export function countMappingEntries(text = "", format = "proguard") {
  const lines = String(text || "").split(/\r?\n/);
  let count = 0;
  if (format === "proguard") {
    for (const line of lines) {
      if (!line || line.startsWith("#")) continue;
      if (line.includes("->")) count += 1;
    }
    return count;
  }
  for (const line of lines) {
    if (!line || line.startsWith("#")) continue;
    count += 1;
  }
  return count;
}

/**
 * Parse ProGuard/R8 class mappings: obfuscated name -> original name.
 * Returns Map from obfuscated FQCN to original FQCN (and relative .java path helpers).
 */
export function parseProguardClassMap(text) {
  const classes = new Map();
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trimEnd();
    if (!line || line.startsWith("#") || line.startsWith(" ")) continue;
    const match = /^(\S+)\s+->\s+(\S+):\s*$/.exec(line);
    if (!match) continue;
    const original = match[1];
    const obfuscated = match[2];
    classes.set(obfuscated, original);
  }
  return classes;
}

function classToRelativeJava(fqcn) {
  return `${String(fqcn).replace(/\./g, "/")}.java`;
}

function rewriteJavaTypes(source, classMap) {
  let text = String(source || "");
  // Longest obfuscated names first so nested prefixes do not collide.
  const entries = [...classMap.entries()].sort((a, b) => b[0].length - a[0].length);
  for (const [obfuscated, original] of entries) {
    if (!obfuscated || !original || obfuscated === original) continue;
    const from = obfuscated.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    text = text.replace(new RegExp(`\\b${from}\\b`, "g"), original);
  }
  return text;
}

/**
 * Apply a ProGuard/R8 class map to a jadx sources tree.
 * Renames .java files and rewrites type references where safe.
 */
export function applyProguardMappingToSources(sourceRoot, mappingText, { maxFiles = 20000 } = {}) {
  if (!sourceRoot || !fs.existsSync(sourceRoot)) {
    return { applied: false, renamed: 0, rewritten: 0, error: "Decompiled sources not found." };
  }
  const classMap = parseProguardClassMap(mappingText);
  if (!classMap.size) {
    return { applied: false, renamed: 0, rewritten: 0, error: "No class mappings found in the ProGuard map." };
  }

  const files = [];
  const stack = [sourceRoot];
  while (stack.length && files.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
        continue;
      }
      if (/\.java$/i.test(entry.name)) files.push(full);
    }
  }

  let renamed = 0;
  let rewritten = 0;
  // First rewrite contents using obfuscated FQCNs, then rename files.
  for (const file of files) {
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const next = rewriteJavaTypes(text, classMap);
    if (next !== text) {
      try {
        fs.writeFileSync(file, next, "utf8");
        rewritten += 1;
      } catch {
        // Best effort.
      }
    }
  }

  for (const [obfuscated, original] of classMap.entries()) {
    const fromRel = classToRelativeJava(obfuscated);
    const toRel = classToRelativeJava(original);
    const fromAbs = path.join(sourceRoot, fromRel);
    const toAbs = path.join(sourceRoot, toRel);
    if (!fs.existsSync(fromAbs)) continue;
    if (fromAbs === toAbs) continue;
    try {
      fs.mkdirSync(path.dirname(toAbs), { recursive: true });
      if (fs.existsSync(toAbs)) fs.rmSync(toAbs, { force: true });
      fs.renameSync(fromAbs, toAbs);
      renamed += 1;
    } catch {
      // Skip collisions / unreadable paths.
    }
  }

  return {
    applied: renamed > 0 || rewritten > 0,
    renamed,
    rewritten,
    classes: classMap.size,
    error: null,
  };
}

export function mappingMetaPath(reviewDir) {
  return path.join(reviewDir, "_mapping", "mapping_meta.json");
}

export function readMappingMeta(reviewDir) {
  try {
    return JSON.parse(fs.readFileSync(mappingMetaPath(reviewDir), "utf8"));
  } catch {
    return null;
  }
}

export function writeMappingMeta(reviewDir, meta) {
  const dir = path.join(reviewDir, "_mapping");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(mappingMetaPath(reviewDir), `${JSON.stringify(meta, null, 2)}\n`, "utf8");
}

/**
 * Resolve the on-disk mapping file for a review, if any.
 */
export function resolveReviewMapping(reviewDir, review = null) {
  const meta = readMappingMeta(reviewDir);
  const relative = review?.mapping_path || meta?.path || null;
  if (!relative) return null;
  const absolute = path.join(reviewDir, relative);
  if (!fs.existsSync(absolute)) return null;
  return { absolute, relative, meta };
}
