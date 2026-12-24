/**
 * Static check: for each server route/module under review, flag identifiers
 * that look like local API helpers but are neither imported nor declared.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TARGETS = [
  "src/routes/reviews/android-scan.js",
  "src/routes/reviews/dynamic.js",
  "src/routes/reviews/route-helpers.js",
  "src/routes/reviews/web-scan.js",
  "src/routes/reviews.js",
  "src/routes/vault.js",
  "src/vault-capture.js",
  "src/review/runner.js",
  "src/review/verify.js",
];

const BUILTINS = new Set([
  "Array", "Boolean", "Buffer", "Date", "Error", "JSON", "Map", "Math", "Number",
  "Object", "Promise", "Proxy", "RegExp", "Set", "String", "Symbol", "URL",
  "WeakMap", "WeakSet", "console", "crypto", "fetch", "fs", "path", "process",
  "setTimeout", "clearTimeout", "setInterval", "clearInterval", "AbortController",
  "TextEncoder", "TextDecoder", "Uint8Array", "Int32Array", "BigInt", "parseInt",
  "parseFloat", "isNaN", "encodeURIComponent", "decodeURIComponent", "atob", "btoa",
  "structuredClone", "queueMicrotask", "globalThis", "module", "exports", "require",
  "undefined", "NaN", "Infinity", "arguments", "this", "true", "false", "null",
  "res", "req", "next", "err", "error", "router", "api", "store", "config",
]);

function stripComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

function collectImportsAndDecls(src) {
  const names = new Set();
  for (const match of src.matchAll(/\bimport\s+([\s\S]*?)\s+from\s+["'][^"']+["']/g)) {
    const clause = match[1];
    for (const part of clause.split(",")) {
      const cleaned = part.replace(/[{}]/g, " ").trim();
      if (!cleaned || cleaned === "*") continue;
      if (/^type\s+/.test(cleaned)) continue;
      const asMatch = cleaned.match(/\bas\s+([A-Za-z_$][\w$]*)/);
      if (asMatch) names.add(asMatch[1]);
      const def = cleaned.match(/^([A-Za-z_$][\w$]*)/);
      if (def && def[1] !== "type") names.add(def[1]);
      for (const ident of cleaned.matchAll(/([A-Za-z_$][\w$]*)/g)) names.add(ident[1]);
    }
  }
  for (const match of src.matchAll(/\b(?:function|class|const|let|var)\s+([A-Za-z_$][\w$]*)/g)) {
    names.add(match[1]);
  }
  for (const match of src.matchAll(/\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/g)) {
    names.add(match[1]);
  }
  for (const match of src.matchAll(/\bexport\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g)) {
    names.add(match[1]);
  }
  return names;
}

function collectCallTargets(src) {
  const targets = new Set();
  // bare calls: foo(  — skip member calls like obj.foo(
  for (const match of src.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) {
    targets.add(match[1]);
  }
  return targets;
}

const suspiciousPrefixes = /^(androidDevice|storeVault|capture|waitFor|runAndroid|buildAndroid|buildHelper|runHelper|readFindings|readReview|androidScan|releaseReview|listHelper|activeCounts|recoverAndroid|captureMitm|settleCancelled|sanitizeRuntime|expandAndroid|applyAndroid|deriveIdor|filterModule|mastg|insideData|mergeSecret|scrubDocument|extractAndroid|renderHtml|archiveRun|findProject|recordAudit)/;

let failed = 0;
for (const rel of TARGETS) {
  const absolute = path.join(ROOT, rel);
  if (!fs.existsSync(absolute)) {
    console.log(`SKIP missing ${rel}`);
    continue;
  }
  const raw = fs.readFileSync(absolute, "utf8");
  const src = stripComments(raw);
  const declared = collectImportsAndDecls(src);
  const called = collectCallTargets(src);
  const missing = [...called]
    .filter((name) => suspiciousPrefixes.test(name))
    .filter((name) => !declared.has(name) && !BUILTINS.has(name))
    .sort();
  if (missing.length) {
    failed += 1;
    console.log(`MISS ${rel}`);
    for (const name of missing) console.log(`  - ${name}`);
  } else {
    console.log(`OK   ${rel}`);
  }
}
process.exit(failed ? 1 : 0);
