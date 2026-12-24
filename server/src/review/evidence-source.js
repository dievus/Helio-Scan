import fs from "node:fs";
import path from "node:path";

// Evidence that only points at a DEX/manifest evidence dump. Links for these
// should resolve to the decompiled Java/Smali line when the cited value appears
// in code; otherwise the evidence remains an artifact reference for the APK
// explorer.
const DEX_EVIDENCE = /^(?:\.review-evidence\/(?:dex-strings|native-strings)\.txt|apk-facts\/(?:dex-strings|native-strings)\.txt|classes\d*\.dex)$/i;

const SOURCE_EXTENSIONS = new Set([".java", ".kt", ".kts", ".smali"]);

function normalizeWhitespace(value) {
  return String(value ?? "").replace(/\s+/g, " ").trim();
}

export function dedupeFindingEvidence(finding) {
  if (!finding || !Array.isArray(finding.evidence)) return false;
  const seen = new Set();
  const out = [];
  for (const item of finding.evidence) {
    if (!item || typeof item !== "object") continue;
    const key = [
      String(item.path || "").replace(/\\/g, "/"),
      Number(item.line_start) || 0,
      Number(item.line_end) || 0,
      normalizeWhitespace(item.excerpt),
    ].join("|");
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  if (out.length !== finding.evidence.length) {
    finding.evidence = out;
    return true;
  }
  return false;
}

export function dedupeDocumentEvidence(document) {
  let changed = 0;
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    if (dedupeFindingEvidence(finding)) changed += 1;
  }
  return changed;
}

function addCandidate(out, value) {
  const text = String(value || "").trim().replace(/^['"`]+|['"`]+$/g, "");
  if (!text || text.length < 4 || text.length > 180) return;
  if (/[\r\n\t]/.test(text)) return;
  if (/^(?:true|false|null|undefined|none|null)$/i.test(text)) return;
  if (/\[object Object\]|object Object|review the cited|evidence reported/i.test(text)) return;
  if (/^(?:https?:\/\/(?:schemas\.android\.com|www\.w3\.org|developer\.android\.com)\b)/i.test(text)) return;
  if (!/[A-Za-z0-9]/.test(text)) return;
  out.add(text);
}

export function dexEvidenceCandidates(finding, item = {}) {
  const out = new Set();
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [item];
  const text = [
    finding?.title,
    finding?.impact,
    finding?.recommendation,
    item?.claim,
    ...evidence.map((entry) => entry?.claim),
    ...(Array.isArray(finding?.claims) ? finding.claims.flatMap((claim) => [claim?.statement, claim?.reason]) : []),
  ].filter(Boolean).join("\n");
  for (const match of text.matchAll(/['"`]([^'"`\n]{4,180})['"`]/g)) addCandidate(out, match[1]);
  for (const match of text.matchAll(/https?:\/\/[^\s'"`<>)]+/gi)) {
    addCandidate(out, match[0]);
    try {
      const parsed = new URL(match[0]);
      if (parsed.host) addCandidate(out, parsed.host);
      if (parsed.host && parsed.pathname && parsed.pathname !== "/") addCandidate(out, `${parsed.host}${parsed.pathname}`);
    } catch { /* ignore */ }
  }
  for (const match of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) addCandidate(out, match[0]);
  for (const match of text.matchAll(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|co|gl|xyz)\b/gi)) addCandidate(out, match[0]);
  for (const entry of evidence) {
    const excerpt = String(entry?.excerpt || "");
    if (!excerpt || excerpt.includes("…")) continue;
    const parts = excerpt.split("\t");
    if (parts.length >= 2) addCandidate(out, parts[parts.length - 1]);
  }
  return [...out];
}

function sourceSearchRoots(reviewDir) {
  const roots = [];
  const decompiled = path.join(reviewDir, "_decompiled");
  if (fs.existsSync(decompiled)) {
    const sources = path.join(decompiled, "sources");
    // `_decompiled/sources` is the comprehensive jadx tree; app-sources is a
    // duplicate subset and would double the scan without adding hits.
    roots.push({ base: decompiled, dir: fs.existsSync(sources) ? sources : decompiled });
  }
  const apktool = path.join(reviewDir, "_apktool");
  if (fs.existsSync(apktool)) {
    roots.push({ base: apktool, dir: apktool });
  }
  return roots;
}

function walkSourceFiles(root, output, maxFiles = 25000) {
  const stack = [root];
  while (stack.length && output.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (output.length >= maxFiles) break;
      if (entry.isSymbolicLink()) continue;
      if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "unmangled") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      if (!SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) continue;
      output.push(full);
    }
  }
}

function packageRelativePrefix(packageName) {
  const parts = String(packageName || "").split(".").filter(Boolean);
  return parts.length ? `${parts.join("/")}/` : "";
}

function lineMatches(text, candidate) {
  const lines = text.split(/\r\n|\r|\n/);
  let commentMatch = null;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (!line.includes(candidate)) continue;
    const trimmed = line.trim();
    if (/^(?:\/\/|\/\*|\*)/.test(trimmed)) {
      if (commentMatch == null) commentMatch = { line: index + 1, text: line.trim() };
      continue;
    }
    return { line: index + 1, text: line.trim() };
  }
  return commentMatch;
}

export function relocateDexEvidenceToSource(document, reviewDir, { packageName = "" } = {}) {
  const rootDir = path.resolve(reviewDir || "");
  if (!rootDir || !fs.existsSync(rootDir)) return 0;
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  const targets = [];
  const wanted = new Map();
  for (const finding of findings) {
    dedupeFindingEvidence(finding);
    for (const item of Array.isArray(finding.evidence) ? finding.evidence : []) {
      if (!item || item.artifact === true) continue;
      const evidencePath = String(item.path || "").replace(/\\/g, "/");
      if (!DEX_EVIDENCE.test(evidencePath)) continue;
      const candidates = dexEvidenceCandidates(finding, item);
      if (!candidates.length) continue;
      targets.push({ finding, item, candidates });
      for (const candidate of candidates) {
        if (!wanted.has(candidate)) wanted.set(candidate, []);
        wanted.get(candidate).push({ finding, item });
      }
    }
  }
  if (!targets.length) return 0;

  const packagePrefix = packageRelativePrefix(packageName);
  const hits = new Map();
  const files = [];
  for (const root of sourceSearchRoots(rootDir)) walkSourceFiles(root.dir, files);
  // Prefer app-package files, then defpackage, then short-risk files.
  const scoreFile = (file) => {
    const rel = path.relative(rootDir, file).replace(/\\/g, "/");
    if (packagePrefix && (rel.includes(`/_decompiled/sources/${packagePrefix}`) || rel.startsWith(`_decompiled/sources/${packagePrefix}`))) return 0;
    if (/(?:^|\/)defpackage\//.test(rel)) return 1;
    if (/(?:Activity|Service|Receiver|Provider|WebView|Crypto|Cipher|Network|Http|Tls|Ssl|SharedPref|Database|Sql|File|Key|Auth|Token|Secret|Bridge|Intent|Uri|DeepLink)/i.test(path.basename(rel))) return 2;
    return 3;
  };
  // Limit to a reasonable set before reading; app package files and
  // high-signal names are scanned first so a large decompiled tree cannot
  // stall the review.
  const maxScanFiles = 25000;
  if (files.length > maxScanFiles) {
    const prioritized = files
      .map((file) => ({ file, score: scoreFile(file) }))
      .sort((a, b) => a.score - b.score || a.file.localeCompare(b.file))
      .slice(0, maxScanFiles)
      .map((entry) => entry.file);
    files.length = 0;
    files.push(...prioritized);
  } else {
    files.sort((a, b) => scoreFile(a) - scoreFile(b) || a.localeCompare(b));
  }
  const unmatched = new Set(wanted.keys());
  for (const file of files) {
    if (!unmatched.size) break;
    let text;
    try {
      const stat = fs.statSync(file);
      if (!stat.isFile() || stat.size > 2 * 1024 * 1024) continue;
      text = fs.readFileSync(file, "utf8");
      if (text.includes("\0")) continue;
    } catch { continue; }
    const relative = path.relative(rootDir, file).split(path.sep).join("/");
    for (const candidate of [...unmatched]) {
      if (!text.includes(candidate)) continue;
      const found = lineMatches(text, candidate);
      if (!found) continue;
      const list = hits.get(candidate) || [];
      if (list.length < 4) {
        list.push({ relative, line: found.line, text: found.text, candidate });
        hits.set(candidate, list);
      }
      unmatched.delete(candidate);
    }
  }
  let changed = 0;
  for (const target of targets) {
    const { finding, item, candidates } = target;
    let chosen = null;
    for (const candidate of candidates) {
      const list = hits.get(candidate) || [];
      if (!list.length) continue;
      chosen = list[0];
      break;
    }
    if (!chosen) continue;
    const originalPath = String(item.path || "");
    item.path = chosen.relative;
    item.line_start = chosen.line;
    item.line_end = chosen.line;
    item.excerpt = chosen.text.slice(0, 2000);
    item.claim = /^Evidence reported by the review agent\.?$/i.test(String(item.claim || "")) || !item.claim
      ? `Decompiled source contains the cited value "${chosen.candidate}".`
      : String(item.claim);
    delete item.artifact;
    item.repaired = true;
    item.relocated = true;
    changed += 1;
  }
  return changed;
}

// Move DEX-only evidence that cannot be located in source to an APK explorer
// artifact reference instead of a redacted evidence dump or a dead link.
export function normalizeUnlocatedDexEvidence(document) {
  let changed = 0;
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    for (const item of Array.isArray(finding.evidence) ? finding.evidence : []) {
      if (!item || typeof item !== "object") continue;
      const evidencePath = String(item.path || "").replace(/\\/g, "/");
      if (!/^(?:\.review-evidence\/(?:dex-strings|native-strings)\.txt|apk-facts\/(?:dex-strings|native-strings)\.txt)$/i.test(evidencePath)) continue;
      const match = String(item.excerpt || "").match(/#(\d+)/);
      item.path = "classes.dex";
      item.line_start = match ? Math.max(1, Number(match[1]) || 1) : 1;
      item.line_end = item.line_start;
      item.artifact = true;
      item.repaired = true;
      changed += 1;
    }
  }
  return changed;
}

export function defaultRecommendation(finding) {
  const title = `${finding?.title || ""} ${finding?.impact || ""}`;
  if (/hardcoded (?:ip|ip address)|10\.0\.2\.2|emulator (?:host )?ip|loopback (?:ip|address)/i.test(title)) {
    return "Remove hardcoded IP addresses from the client. Use configurable HTTPS endpoints and keep emulator/loopback hosts limited to debug builds.";
  }
  if (/hardcoded (?:url|uri|endpoint|domain|host)|url.*dex strings|endpoint.*dex strings/i.test(title)) {
    return "Review embedded URLs and endpoints, remove stale/staging or cleartext hosts from release builds, and load environment-specific endpoints from signed configuration.";
  }
  if (/secret|api key|credential|password|token|private key/i.test(title)) {
    return "Remove the embedded secret, rotate any exposed value, and load credentials from a server-side exchange or secure runtime configuration.";
  }
  if (/weak crypt|sha-?1|md5|\bdes\b|\becb\b/i.test(title)) {
    return "Replace the weak cryptographic algorithm or mode with a current standard such as SHA-256 and AES-GCM.";
  }
  if (/random/i.test(title)) {
    return "Use SecureRandom for security-sensitive values; keep non-cryptographic random only for non-security UI or sampling.";
  }
  if (/backup/i.test(title)) {
    return "Set android:allowBackup=\"false\" or provide restrictive backup rules for sensitive app data.";
  }
  if (/cleartext|http\b/i.test(title)) {
    return "Require HTTPS/TLS for production endpoints and disable cleartext traffic in the network security configuration.";
  }
  return "Review the cited evidence, apply the appropriate control, and re-test the affected path.";
}
