import fs from "node:fs";
import path from "node:path";
import { reviewDir } from "../config.js";
import { fingerprintSecret, maskPreview } from "../secrets/detector.js";

const MAX_RESOURCE_FILES = 400;
const MAX_VALUE_BYTES = 4096;

function decodeXml(value) {
  return String(value || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code) => String.fromCharCode(parseInt(code, 16)));
}

function walkResourceDir(dir, files) {
  if (files.length >= MAX_RESOURCE_FILES) return;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (files.length >= MAX_RESOURCE_FILES) break;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkResourceDir(full, files);
    } else if (entry.isFile() && /\.(?:xml|json|txt|properties|yml|yaml)$/i.test(entry.name)) {
      files.push(full);
    }
  }
}

function resourceFiles(base) {
  const files = [];
  // Decoded resources live under res/ and assets/. Keep the walk bounded so a
  // large assets tree cannot turn a review into a filesystem crawl.
  for (const name of ["res", "assets"]) {
    const dir = path.join(base, name);
    if (fs.existsSync(dir)) walkResourceDir(dir, files);
  }
  return files;
}

function secretKind(name, value) {
  const key = String(name || "").toLowerCase();
  if (/private[_-]?key|signing[_-]?key/i.test(key) || /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(value)) return "private-key";
  if (/crypto|aes|encryption|document[_-]?key/i.test(key)) return "crypto-key";
  if (/api[_-]?key|apikey|client[_-]?secret|access[_-]?key/i.test(key)) return "api-key";
  if (/admin[_-]?token|auth[_-]?token|bearer|token/i.test(key)) return "token";
  if (/password|passwd|pwd|credential/i.test(key)) return "password";
  if (/secret/i.test(key)) return "secret";
  return "credential";
}

function looksSecret(name, value) {
  const key = String(name || "");
  const text = String(value || "").trim();
  if (!text || text.length < 8 || text.length > MAX_VALUE_BYTES) return false;
  if (/^(?:true|false|null|none|default|example|changeme|placeholder)$/i.test(text)) return false;
  if (/^https?:\/\//i.test(text) && !/(?:key|token|secret|password)/i.test(key)) return false;
  // Resource strings are mostly UI copy, content descriptions, vector paths,
  // and names. Only keep values that look like credentials, not text that
  // happens to live under a key containing "password" or "auth".
  if (/^[Mm][-\d.,\sA-Za-z]+$/.test(text) && text.includes(",") && text.length >= 16) return false;
  if (/%\d*\$?[sd@]|\{\d+\}|<[^>]+>/.test(text)) return false;
  if (/(?:content[_-]?description|toggle|_author$|^error_|_title$|_message$|_label$|_path_|^path_|_description$|_text$|_hint$|_summary$|_instructions$)/i.test(key)) return false;
  if (text.split(/\s+/).filter(Boolean).length > 1 && !/^-----BEGIN /.test(text)) return false;
  if (/^(?:FLAG|LAB|ACME|TEST)[-_]/i.test(text)) return true;
  if (/^sk-[A-Za-z0-9_-]{8,}/.test(text)) return true;
  if (/^AKIA[0-9A-Z]{16}$/.test(text)) return true;
  if (/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) return true;
  if (/(?:^|[_-])(?:api[_-]?key|apikey|token|secret|password|passwd|credential|crypto|signing|auth)(?:[_-]|$)/i.test(key)) return true;
  // High-entropy values assigned to a neutral name are still worth surfacing.
  if (text.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(text) && /[A-Z]/.test(text) && /[a-z]/.test(text) && /\d/.test(text)) return true;
  return false;
}

function parseStringResources(text) {
  const matches = [];
  const pattern = /<string\b[^>]*\bname\s*=\s*"([^"]+)"[^>]*>([\s\S]*?)<\/string>/gi;
  let match;
  while ((match = pattern.exec(text))) {
    matches.push({
      name: match[1],
      value: decodeXml(match[2]).trim(),
      index: match.index,
    });
  }
  return matches;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === "\n") line += 1;
  }
  return line;
}

export function collectResourceSecretHits(reviewOrId) {
  const id = typeof reviewOrId === "string" ? reviewOrId : reviewOrId?.id;
  if (!id) return [];
  const bases = [
    path.join(reviewDir(id), "_apktool"),
    path.join(reviewDir(id), "_apktool-resources"),
  ].filter((base) => fs.existsSync(base));
  if (!bases.length) return [];
  const hits = [];
  const seen = new Set();
  for (const base of bases) {
  for (const file of resourceFiles(base)) {
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    if (!text || text.includes("\u0000")) continue;
    const relative = path.relative(base, file).split(path.sep).join("/");
    const candidates = /\.xml$/i.test(file)
      ? parseStringResources(text)
      : [];
    // Also handle simple key/value assets where the key names a credential.
    if (!candidates.length && /\.(?:json|properties|yml|yaml)$/i.test(file)) {
      for (const match of text.matchAll(/^\s*["']?([A-Za-z0-9_.-]*(?:key|token|secret|password|credential)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']?([^"'\r\n,}]{8,})/gim)) {
        candidates.push({ name: match[1], value: match[2].trim(), index: match.index });
      }
    }
    for (const candidate of candidates) {
      const value = String(candidate.value || "").trim();
      if (!looksSecret(candidate.name, value)) continue;
      const kind = secretKind(candidate.name, value);
      const fingerprint = fingerprintSecret(kind, value);
      if (seen.has(fingerprint)) continue;
      seen.add(fingerprint);
      const line = lineNumberAt(text, candidate.index);
      hits.push({
        type: kind,
        kind,
        source: `${relative}:${line}`,
        path: relative,
        line,
        value,
        redacted: maskPreview(value),
        preview: maskPreview(value),
        confidence: "high",
        fingerprint,
        resource: true,
      });
    }
  }
  }
  return hits;
}

export function mergeResourceSecretHits(apk, reviewOrId) {
  if (!apk || typeof apk !== "object") return apk;
  const hits = collectResourceSecretHits(reviewOrId);
  if (!hits.length) return apk;
  apk.dex = apk.dex && typeof apk.dex === "object" ? apk.dex : {};
  const existing = Array.isArray(apk.dex.secret_hits) ? apk.dex.secret_hits : [];
  const seen = new Set(existing.map((hit) => hit?.fingerprint || `${hit?.type}\0${hit?.source}\0${hit?.redacted}`));
  for (const hit of hits) {
    const key = hit.fingerprint || `${hit.type}\0${hit.source}\0${hit.redacted}`;
    if (seen.has(key)) continue;
    seen.add(key);
    existing.push(hit);
  }
  apk.dex.secret_hits = existing.slice(0, 200);
  return apk;
}
