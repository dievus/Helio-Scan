import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { storeVaultEntries } from "./vault.js";
import {
  detectSecrets,
  fingerprintSecret,
  isBinaryPath,
  isOpaqueSensitivePath,
  isProbablyBinary,
  maskPreview,
} from "./secrets/detector.js";
import { redactSecretHit, scanBufferForSecrets } from "./secrets/scan.js";
import { isLowValueSecretPath } from "./secrets/junk.js";
import { mergeResourceSecretHits } from "./review/apk-secrets.js";

const execFileAsync = promisify(execFile);
const MAX_FILE_BYTES = 25 * 1024 * 1024;
const MAX_FILES = Number.MAX_SAFE_INTEGER;
const MAX_SOURCE_BYTES = 25 * 1024 * 1024;
const MAX_SOURCE_FILES = Number.MAX_SAFE_INTEGER;

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".review",
  ".next", ".nuxt", "vendor", "target", ".venv",
  "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".opencode",
  ".opencode-runtime", ".cache", "site-packages", "dist-packages",
]);

function isText(buffer) {
  if (!buffer?.length) return true;
  if (buffer.subarray(0, 4096).includes(0)) return false;
  const text = buffer.toString("utf8");
  const replacement = (text.match(/\uFFFD/g) || []).length;
  return text.length > 0 && replacement / text.length < 0.02;
}

function isLowValueVaultPath(relativePath) {
  return isLowValueSecretPath(relativePath);
}

function walkRepo(root) {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < MAX_SOURCE_FILES) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (files.length >= MAX_SOURCE_FILES) break;
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        stack.push(full);
      } else if (entry.isFile()) {
        files.push(full);
      }
    }
  }
  return files;
}

async function readArchiveEntry(archivePath, entryPath) {
  const result = await execFileAsync("unzip", ["-p", archivePath, entryPath], {
    encoding: "buffer",
    maxBuffer: MAX_FILE_BYTES + 1024,
    timeout: 30000,
  });
  return result.stdout;
}

export async function captureReviewSecrets({ review, context, archivePath = null }) {
  if (!review?.id || !context) return { stored: 0, apk: 0, ios: 0, files: 0, entries: [], hits: [] };
  // Decoded resources may hold API keys and tokens that the DEX scanner cannot
  // see. Merge them before the APK secret loop so they reach the Vault.
  mergeResourceSecretHits(context.apk, review);
  const entries = [];
  const hits = [];
  const sensitiveScan = [];
  let apkSecrets = 0;
  let iosSecrets = 0;

  const secretHits = Array.isArray(context.apk?.dex?.secret_hits) ? context.apk.dex.secret_hits : [];
  const byFingerprint = new Map();
  for (const hit of secretHits) {
    if (!hit?.value) continue;
    const value = String(hit.value);
    const kind = String(hit.type || "secret");
    apkSecrets += 1;
    const fingerprint = hit.fingerprint || fingerprintSecret(kind, value);
    const occurrence = {
      path: hit.path || null,
      line: hit.line || null,
      source: hit.source || null,
      asset: Boolean(hit.asset),
    };
    hit.preview = maskPreview(value);
    hit.fingerprint = fingerprint;
    // Keep hit.value until storeVaultEntries succeeds so a vault-key failure
    // does not permanently drop the only copy of the secret.
    const existing = byFingerprint.get(fingerprint);
    if (existing) {
      const occurrences = existing.metadata.occurrences;
      const seen = occurrences.some((item) => (
        item.path === occurrence.path && item.line === occurrence.line && item.source === occurrence.source
      ));
      if (!seen) occurrences.push(occurrence);
      const first = occurrences[0] || occurrence;
      existing.label = `${kind} in ${first.path || first.source || "APK"}${occurrences.length > 1 ? ` (+${occurrences.length - 1} more)` : ""}`;
      continue;
    }
    const entry = {
      source: "apk",
      kind,
      label: `${kind} in ${hit.source || "APK"}`,
      value,
      encoding: "utf8",
      fingerprint,
      metadata: {
        apk_source: hit.source || null,
        path: hit.path || null,
        line: hit.line || null,
        preview: maskPreview(value),
        detector: "apk",
        redacted: hit.redacted || null,
        asset: Boolean(hit.asset),
        occurrences: [occurrence],
      },
    };
    byFingerprint.set(fingerprint, entry);
    entries.push(entry);
  }

  const iosSecretHits = Array.isArray(context.ios?.secret_hits) ? context.ios.secret_hits : [];
  for (const hit of iosSecretHits) {
    if (!hit?.value) continue;
    const value = String(hit.value);
    const kind = String(hit.type || "secret");
    const classification = String(hit.kind || "secret").toLowerCase();
    iosSecrets += 1;
    entries.push({
      source: "ios",
      kind,
      label: `${kind} in ${hit.source || "iOS package"}`,
      value,
      encoding: "utf8",
      fingerprint: hit.fingerprint || fingerprintSecret(kind, value),
      metadata: {
        ios_source: hit.source || null,
        preview: maskPreview(value),
        detector: "ios",
        redacted: hit.redacted || null,
        classification,
        config: classification === "config",
      },
    });
    hit.preview = maskPreview(value);
    hit.fingerprint = hit.fingerprint || fingerprintSecret(kind, value);
  }

  let files = 0;
  const artifacts = Array.isArray(context.sensitive_artifacts) ? context.sensitive_artifacts : [];
  if (archivePath && fs.existsSync(archivePath)) {
    for (const artifact of artifacts.slice(0, MAX_FILES)) {
      const size = Number(artifact?.size) || 0;
      const relative = String(artifact?.path || "").replace(/\\/g, "/");
      if (!relative || size <= 0) continue;
      if (size > MAX_FILE_BYTES) {
        sensitiveScan.push({ path: relative, size, scanned: false, skipped: "too_large", hits: [] });
        continue;
      }
      try {
        const buffer = await readArchiveEntry(archivePath, relative);
        if (!buffer?.length) {
          sensitiveScan.push({ path: relative, size, scanned: false, skipped: "empty", hits: [] });
          continue;
        }
        const scan = scanBufferForSecrets(buffer, relative);
        const redactedHits = scan.hits.map((hit) => redactSecretHit(hit, relative));
        sensitiveScan.push({
          path: relative,
          size: buffer.length,
          scanned: !scan.skipped,
          ...(scan.skipped ? { skipped: scan.skipped } : {}),
          binary: Boolean(scan.binary),
          hits: redactedHits,
        });
        for (const hit of scan.hits) {
          hits.push(hit);
          entries.push({
            source: "file",
            kind: hit.kind,
            label: `${hit.kind} in ${relative}:${hit.line || 1}`,
            value: hit.value,
            encoding: "utf8",
            fingerprint: hit.fingerprint,
            metadata: {
              path: relative,
              line: hit.line || 1,
              preview: hit.preview,
              detector: hit.kind,
              confidence: hit.confidence,
            },
          });
        }
        // Keep the whole-file vault entry for small sensitive files. Large
        // databases and logs are still scanned and their individual hits are
        // stored, but the full file is not duplicated into the Vault.
        if (buffer.length <= 1024 * 1024) {
          const text = isText(buffer);
          const value = text ? buffer.toString("utf8") : buffer.toString("base64");
          entries.push({
            source: "file",
            kind: text ? "sensitive-file" : "binary-file",
            label: relative,
            value,
            encoding: text ? "utf8" : "base64",
            fingerprint: fingerprintSecret("sensitive-file", value),
            preview: `${relative} (${buffer.length} bytes)`,
            metadata: {
              path: relative,
              size: buffer.length,
              preview: `${relative} (${buffer.length} bytes)`,
              detector: "sensitive-file",
            },
          });
        }
        files += 1;
      } catch {
        sensitiveScan.push({ path: relative, size, scanned: false, skipped: "unreadable", hits: [] });
      }
    }
  }

  if (sensitiveScan.length) {
    const existing = Array.isArray(context.sensitive_scan) ? context.sensitive_scan : [];
    const merged = new Map([...existing, ...sensitiveScan].map((row) => [row.path, row]));
    context.sensitive_scan = [...merged.values()];
  }

  if (!entries.length) return { stored: 0, apk: 0, ios: 0, files: 0, entries: [], hits };
  const stored = storeVaultEntries({ review, entries });
  for (const hit of secretHits) {
    if (hit && Object.prototype.hasOwnProperty.call(hit, "value")) delete hit.value;
  }
  for (const hit of iosSecretHits) {
    if (hit && Object.prototype.hasOwnProperty.call(hit, "value")) delete hit.value;
  }
  return { stored: stored.stored, apk: apkSecrets, ios: iosSecrets, files, entries: stored.entries, hits };
}

export function captureSourceSecrets({ review, repo }) {
  if (!review?.id || !repo || !fs.existsSync(repo)) {
    return { stored: 0, entries: [], hits: [], sensitive_artifacts: [], sensitive_scan: [] };
  }
  const entries = [];
  const hits = [];
  const sensitiveArtifacts = [];
  const sensitiveScan = [];
  const seen = new Set();

  for (const file of walkRepo(repo)) {
    const relative = path.relative(repo, file).split(path.sep).join("/");
    if (!relative || relative.startsWith("..")) continue;
    let buffer;
    let stat;
    try {
      stat = fs.statSync(file);
      if (!stat.isFile() || stat.size > MAX_SOURCE_BYTES) continue;
      buffer = fs.readFileSync(file);
    } catch {
      continue;
    }
    const sensitive = isOpaqueSensitivePath(relative);
    if (sensitive) {
      sensitiveArtifacts.push({ path: relative, size: stat.size, mode: null, kind: "repo" });
    }
    let found = [];
    if (sensitive) {
      const scan = scanBufferForSecrets(buffer, relative, { maxBytes: MAX_SOURCE_BYTES });
      found = scan.hits;
      sensitiveScan.push({
        path: relative,
        size: buffer.length,
        scanned: !scan.skipped,
        ...(scan.skipped ? { skipped: scan.skipped } : {}),
        binary: Boolean(scan.binary),
        hits: found.map((hit) => redactSecretHit(hit, relative)),
      });
    } else {
      if (isBinaryPath(relative) || isProbablyBinary(buffer)) continue;
      let text;
      try {
        text = buffer.toString("utf8");
      } catch {
        continue;
      }
      found = detectSecrets(text, { path: relative, source: "source" });
    }
    const lowValueContext = isLowValueVaultPath(relative);
    for (const hit of found) {
      hits.push(hit);
      if (seen.has(hit.fingerprint)) continue;
      // Test fixtures, locales, licenses, templates, and docs are noisy: they
      // often contain fake keys, dummy passwords, and sample tokens. Keep the
      // finding, but do not put these values in the Vault. Private keys are
      // retained because a test key can still be a real usable key.
      if (lowValueContext && hit.kind !== "private-key") continue;
      seen.add(hit.fingerprint);
      entries.push({
        source: "source",
        kind: hit.kind,
        label: `${hit.kind} in ${relative}:${hit.line}`,
        value: hit.value,
        encoding: "utf8",
        fingerprint: hit.fingerprint,
        metadata: {
          path: relative,
          line: hit.line,
          preview: hit.preview,
          detector: hit.kind,
          confidence: hit.confidence,
        },
      });
    }
  }

  if (!entries.length) {
    return { stored: 0, entries: [], hits, sensitive_artifacts: sensitiveArtifacts, sensitive_scan: sensitiveScan };
  }
  const stored = storeVaultEntries({ review, entries });
  return { stored: stored.stored, entries: stored.entries, hits, sensitive_artifacts: sensitiveArtifacts, sensitive_scan: sensitiveScan };
}

export function captureRuntimeSecrets({ review, entries = [] }) {
  if (!review?.id || !Array.isArray(entries) || !entries.length) return { stored: 0, entries: [] };
  const stored = storeVaultEntries({
    review,
    entries: entries.map((entry) => ({
      source: entry.source || "runtime",
      kind: entry.kind || "runtime-secret",
      label: entry.label || "Runtime secret",
      value: entry.value,
      encoding: "utf8",
      fingerprint: entry.fingerprint || null,
      metadata: {
        ...(entry.metadata && typeof entry.metadata === "object" ? entry.metadata : {}),
        preview: entry.preview || (entry.value ? maskPreview(entry.value) : null),
        detector: entry.detector || "runtime",
      },
    })),
  });
  return { stored: stored.stored, entries: stored.entries };
}

export function captureSecretHit({ review, hit, source = "ai-output" }) {
  if (!review?.id || !hit?.value) return null;
  const kind = hit.kind || "secret";
  const stored = storeVaultEntries({
    review,
    entries: [{
      source,
      kind,
      label: `${kind}${hit.path ? ` in ${hit.path}` : ""}${hit.line ? `:${hit.line}` : ""}`,
      value: hit.value,
      encoding: "utf8",
      fingerprint: hit.fingerprint || fingerprintSecret(kind, hit.value),
      metadata: {
        path: hit.path || null,
        line: hit.line || null,
        preview: hit.preview || maskPreview(hit.value),
        detector: kind,
        confidence: hit.confidence || "medium",
      },
    }],
  });
  return stored.entries[0] || null;
}
