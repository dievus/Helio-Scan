import fs from "node:fs";
import path from "node:path";

// Decompiled APK trees contain the app plus every bundled SDK. Opengrep and
// the AI workspace need the application's own code, not thousands of
// framework files. These heuristics select the app package, jadx's
// `defpackage` bucket (obfuscated classes), and short/obfuscated top-level
// roots, while excluding well-known third-party trees.
const THIRD_PARTY_ROOTS = new Set([
  "android",
  "androidx",
  "com",
  "org",
  "okhttp3",
  "okio",
  "io",
  "kotlin",
  "kotlinx",
  "java",
  "javax",
  "dagger",
  "retrofit2",
  "butterknife",
  "reactivex",
]);

const THIRD_PARTY_PREFIXES = [
  "com/google/",
  "com/facebook/",
  "com/yandex/",
  "com/appdynamics/",
  "com/pendo/",
  "com/microsoft/",
  "com/unity3d/",
  "com/adjust/",
  "com/appsflyer/",
  "com/crashlytics/",
  "com/squareup/",
  "com/bumptech/",
  "com/airbnb/",
  "com/google/android/",
  "org/jetbrains/",
  "org/bouncycastle/",
  "org/apache/",
  "org/json/",
  "org/jsoup/",
  "org/chromium/",
  "org/slf4j/",
  "io/reactivex/",
  "io/sentry/",
  "androidx/",
  "android/",
  "kotlin/",
  "kotlinx/",
  "okhttp3/",
  "okio/",
  "retrofit2/",
];

function normalized(value) {
  return String(value || "").replace(/\\/g, "/").replace(/^\.?\//, "");
}

function packagePrefix(packageName) {
  const parts = String(packageName || "").split(".").filter(Boolean);
  return parts.length ? `${parts.join("/")}/` : null;
}

function isThirdParty(relative) {
  const value = normalized(relative);
  if (THIRD_PARTY_PREFIXES.some((prefix) => value.startsWith(prefix))) return true;
  const root = value.split("/")[0];
  return THIRD_PARTY_ROOTS.has(root) && value.includes("/");
}

function walkJava(root, limit = 20000) {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < limit) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const absolute = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(absolute);
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith(".java")) {
        files.push(absolute);
        if (files.length >= limit) break;
      }
    }
  }
  return files;
}

export function selectApkSources(sourceRoot, { packageName = null, maxFiles = 2500, maxBytes = 40 * 1024 * 1024 } = {}) {
  if (!sourceRoot || !fs.existsSync(sourceRoot)) return { files: [], bytes: 0, total: 0 };
  const prefix = packagePrefix(packageName);
  const total = walkJava(sourceRoot, 20000);
  const candidates = [];
  for (const absolute of total) {
    const relative = normalized(path.relative(sourceRoot, absolute));
    if (!relative || relative.startsWith("..")) continue;
    const appOwned = prefix && (relative === prefix.slice(0, -1) || relative.startsWith(prefix));
    if (!appOwned && isThirdParty(relative)) continue;
    const root = relative.split("/")[0];
    const priority = appOwned
      ? 0
      : (relative === "defpackage" || relative.startsWith("defpackage/") ? 1 : 2);
    // Non-app, non-defpackage code is only included when it looks like an
    // obfuscated class tree (short first segment) or a root-level class.
    if (!appOwned && priority === 2 && root.length > 2 && relative.includes("/")) continue;
    let size = 0;
    try { size = fs.statSync(absolute).size; } catch { continue; }
    candidates.push({ absolute, relative, priority, size });
  }
  candidates.sort((a, b) => a.priority - b.priority || a.relative.localeCompare(b.relative));
  const selected = [];
  let bytes = 0;
  for (const file of candidates) {
    if (selected.length >= maxFiles) break;
    if (bytes + file.size > maxBytes && selected.length) continue;
    selected.push(file);
    bytes += file.size;
  }
  return { files: selected, bytes, total: total.length };
}

export function materializeApkSources(sourceRoot, targetRoot, options = {}) {
  const selection = selectApkSources(sourceRoot, options);
  if (!selection.files.length || !targetRoot) {
    return { root: null, files: 0, bytes: 0, total: selection.total };
  }
  try { fs.rmSync(targetRoot, { recursive: true, force: true }); } catch { /* best effort */ }
  for (const file of selection.files) {
    const destination = path.join(targetRoot, file.relative);
    try {
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.copyFileSync(file.absolute, destination);
    } catch {
      // A single unreadable class must not abort the source lane.
    }
  }
  return { root: targetRoot, files: selection.files.length, bytes: selection.bytes, total: selection.total };
}

export function decompiledSourceRoot(...roots) {
  for (const root of roots) {
    if (!root) continue;
    const candidate = path.join(root, "_decompiled", "sources");
    if (fs.existsSync(candidate)) return candidate;
    const fallback = path.join(root, "_decompiled");
    if (fs.existsSync(fallback)) return fallback;
  }
  return null;
}
