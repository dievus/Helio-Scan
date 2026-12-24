import crypto from "node:crypto";
import path from "node:path";

// Central credential detection used by the Vault capture, the AI firewall,
// log scrubbing, and report rendering. Every hit keeps the raw value in memory
// only; callers must store it in the Vault before sending anything to a model.

const PLACEHOLDER_RE = /\[(?:VAULT|REDACTED)[^\]]*\]/i;

const STRONG_KEYS = /^(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|session[_-]?id|cookie|credentials?)$/i;

export const WEAK_PASSWORDS = new Set([
  "password", "passw0rd", "pass", "admin", "administrator", "root", "letmein",
  "welcome", "changeme", "change-me", "secret", "qwerty", "123456", "12345678",
  "123456789", "test", "testing", "dev", "development", "default", "example",
  "postgres", "mysql", "redis", "mongo", "guest", "user", "demo", "sample",
]);

const OPAQUE_BASENAMES = new Set([
  ".env", ".env.local", ".env.production", ".env.development", ".ds_store",
  ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".htpasswd", ".pgpass",
  ".my.cnf", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
]);

const OPAQUE_EXTENSIONS = new Set([
  ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".p7b",
  ".db", ".sqlite", ".sqlite3", ".log", ".kdbx", ".ovpn",
]);

const BINARY_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
  ".pdf", ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar",
  ".apk", ".aab", ".apks", ".xapk", ".apkm", ".jar", ".class", ".dex",
  ".so", ".dll", ".dylib", ".exe", ".bin", ".woff", ".woff2", ".ttf",
  ".eot", ".otf", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".webm",
  ".sqlite", ".db", ".p12", ".pfx", ".jks", ".keystore",
]);

const HIGH_CONFIDENCE_PATTERNS = [
  {
    kind: "private-key",
    re: /-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----/g,
    confidence: "high",
    block: true,
  },
  { kind: "aws-access-key", re: /\b(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|APKA)[0-9A-Z]{16}\b/g, confidence: "high" },
  {
    kind: "aws-secret-key",
    re: /\b(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/g,
    confidence: "high",
    group: 1,
  },
  {
    kind: "aws-session-token",
    re: /\b(?:AWS_SESSION_TOKEN|aws_session_token)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40,})["']?/g,
    confidence: "high",
    group: 1,
  },
  { kind: "github-token", re: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, confidence: "high" },
  { kind: "github-fine-grained", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, confidence: "high" },
  { kind: "gitlab-token", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, confidence: "high" },
  { kind: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, confidence: "high" },
  { kind: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, confidence: "high" },
  { kind: "stripe-key", re: /\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g, confidence: "high" },
  { kind: "openai-key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g, confidence: "high" },
  { kind: "anthropic-key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, confidence: "high" },
  { kind: "npm-token", re: /\bnpm_[A-Za-z0-9]{30,}\b/g, confidence: "high" },
  { kind: "pypi-token", re: /\bpypi-[A-Za-z0-9_-]{30,}\b/g, confidence: "high" },
  { kind: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, confidence: "high" },
  { kind: "embedded-flag", re: /\b(?:FLAG|CTF|HTB|THM|PICOCTF)\{[A-Za-z0-9_@!#$%^&*()\-+=:;,.?/]{4,200}\}/gi, confidence: "high" },
  { kind: "basic-auth", re: /\bBasic\s+([A-Za-z0-9+/=]{8,})/gi, confidence: "high", group: 1 },
  { kind: "bearer-token", re: /\bBearer\s+([A-Za-z0-9._~+/=-]{12,})/gi, confidence: "high", group: 1 },
  { kind: "sendgrid-key", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, confidence: "high" },
  { kind: "twilio-key", re: /\bSK[0-9a-fA-F]{32}\b/g, confidence: "high" },
  { kind: "digitalocean-token", re: /\bdop_v1_[a-f0-9]{64}\b/g, confidence: "high" },
  { kind: "terraform-token", re: /\batlasv1\.[A-Za-z0-9_-]{60,}\b/g, confidence: "high" },
  { kind: "mailgun-key", re: /\bkey-[0-9a-zA-Z]{32}\b/g, confidence: "high" },
  { kind: "discord-token", re: /\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}\b/g, confidence: "high" },
  {
    kind: "basic-auth-url",
    re: /\b(https?:\/\/[^:/\s]+:)([^@\s/"']+)(@)/gi,
    confidence: "high",
    group: 2,
  },
  {
    kind: "connection-string-password",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|jdbc):\/\/[^:/\s]+:([^@\s/"']+)@/gi,
    confidence: "high",
    group: 1,
  },
  {
    kind: "query-secret",
    re: /([?&](?:password|passwd|pwd|token|access_token|refresh_token|api[_-]?key|secret|client_secret|session|auth)=)([^&\s#"'<>,}\]\[]+)/gi,
    confidence: "high",
    group: 2,
  },
];

const ASSIGNMENT_RE = /(?:^|[^A-Za-z0-9_])((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|session[_-]?id|cookie|credentials?)\s*[:=]\s*)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s"'`,;)}\]]{4,}))/gimd;

const HIGH_ENTROPY_RE = /\b[A-Za-z0-9+/=_-]{32,}\b/g;

// Comments and notes often write a credential pair as `credentials: user / pass`.
// ASSIGNMENT_RE intentionally stops at whitespace, so it only captures the user
// and misses the password after the separator. Capture the pair explicitly.
const CREDENTIAL_PAIR_RE = /(?:^|[^A-Za-z0-9_])((?:credentials?|login|account|user(?:name)?)\s*[:=]\s*["']?([A-Za-z0-9_.@+-]{2,})["']?\s*(?:\s*(?:\/|\\|\|)\s*|\s+,\s+)["']?([^\s"'`,;)}\]]{6,})["']?)/gimd;

function lineStarts(text) {
  const starts = [0];
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === "\n") starts.push(index + 1);
  }
  return starts;
}

function lineAt(starts, offset) {
  let low = 0;
  let high = starts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (starts[mid] <= offset) low = mid + 1;
    else high = mid - 1;
  }
  return Math.max(1, high + 1);
}

// A key ending a string literal (for example `", token=", this.b, "..."`)
// is log/template text, not an assignment. Scanning the line up to the key
// distinguishes a source-code key assignment from text inside a string.
function keyInsideStringLiteral(input, offset) {
  const lineStart = input.lastIndexOf("\n", Math.max(0, offset - 1)) + 1;
  let quote = "";
  for (let index = lineStart; index < offset; index += 1) {
    const char = input[index];
    if (quote) {
      if (char === "\\") {
        index += 1;
        continue;
      }
      if (char === quote) quote = "";
      continue;
    }
    if (char === '"' || char === "'" || char === "`") quote = char;
  }
  return Boolean(quote);
}

export function maskPreview(value) {
  const text = String(value || "");
  if (!text) return "";
  if (text.length <= 6) return "******";
  return `${text.slice(0, 2)}${"*".repeat(Math.min(40, Math.max(4, text.length - 4)))}${text.slice(-2)}`;
}

export function fingerprintSecret(kind, value) {
  return crypto.createHash("sha256").update(`${String(kind || "secret")}\0${String(value || "")}`).digest("hex");
}

export function looksLikePlaceholder(value) {
  const text = String(value || "").trim();
  if (!text) return true;
  if (PLACEHOLDER_RE.test(text)) return true;
  if (/^(?:<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|%[A-Z0-9_]+%|\$[A-Z0-9_]+)$/i.test(text)) return true;
  if (/^(?:process\.env|os\.environ|env\.|system\.getenv|getenv\(|import\.meta\.env)/i.test(text)) return true;
  if (/^(?:null|none|undefined|true|false|yes|no|on|off|0|1|-|—)$/i.test(text)) return true;
  if (/^[*x]+$/i.test(text)) return true;
  return false;
}

function looksLikeHash(value) {
  return /^[a-f0-9]{32}$/i.test(value) || /^[a-f0-9]{40}$/i.test(value) || /^[a-f0-9]{64}$/i.test(value);
}

// Word-like identifiers joined by underscores or hyphens (for example
// "certificate_pinning-X509TrustManager") have enough character variety to
// look random, but they are names, not secrets.
function looksLikeIdentifierPhrase(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return false;
  if (!/[_-]/.test(value)) return false;
  const segments = value.split(/[_-]+/).filter(Boolean);
  if (segments.length < 2) return false;
  if (!segments.every((segment) => /[A-Za-z]/.test(segment))) return false;
  return segments.some((segment) => /[A-Za-z]{8,}/.test(segment));
}

function looksLikeUuid(value) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

function entropy(value) {
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
  let result = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    result -= probability * Math.log2(probability);
  }
  return result;
}

export function isWeakSecretValue(value) {
  return WEAK_PASSWORDS.has(String(value || "").trim().toLowerCase());
}

export function isLikelySecretValue(value, key, options = {}) {
  let text = String(value || "").trim();
  if (!text) return false;
  if (looksLikePlaceholder(text)) return false;
  // A value that embeds a placeholder (for example the PoC header
  // `Cookie: helioscan_session=<TOKEN>`) is documentation, not a credential.
  if (/<[A-Za-z_][A-Za-z0-9_]*>|\{\{[^}]+\}\}|\$\{[^}]+\}|\[(?:VAULT|REDACTED)[^\]]*\]/i.test(text)) return false;
  if (text.length < 4 || text.length > 4096) return false;
  const keyText = String(key || "").trim();
  const quoted = Boolean(options.quoted);
  const source = String(options.source || "");
  const filePath = String(options.path || "");
  const sensitiveContext = STRONG_KEYS.test(keyText)
    || /(?:^|[/_.-])(?:secret|secrets|credential|credentials|password|passwd|token|auth|key)(?:$|[/_.-])/i.test(filePath)
    || /(?:^|\/)(?:\.env(?:\.|$)|id_(?:rsa|dsa|ecdsa|ed25519))/i.test(filePath);

  if (/^(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql|jdbc):\/\//i.test(text)) return false;
  if (/^[./~]/.test(text)) return false;
  if (/[(){}[\]]/.test(text)) return false;
  if (/[$%]/.test(text)) return false;
  if (/^[*x]+$/i.test(text)) return false;
  // Numeric/hex constants from generated resources (for example R.java
  // resource ids) are not credentials.
  if (/^0[xX][0-9a-fA-F]+$|^0[bB][01]+$/.test(text)) return false;
  if (/^(?:null|none|undefined|true|false|yes|no|on|off|0|1|-|—)$/i.test(text)) return false;
  if (looksLikeUuid(text) && !STRONG_KEYS.test(keyText)) return false;
  if (looksLikeHash(text) && !STRONG_KEYS.test(keyText)) return false;

  // Fetch/Request option values are not credentials. Without this guard,
  // `credentials: "same-origin"` is captured as a secret and then redacted
  // everywhere in reports and prompts.
  const nonSecretOption = /^(?:same-origin|cross-origin|no-cors|cors|include|omit|navigate|no-cache|reload|force-cache|only-if-cached|default)$/i.test(text)
    && /^(?:credentials|mode|cache|redirect|referrer|referrerpolicy)$/i.test(keyText);
  if (nonSecretOption) return false;

  const weak = WEAK_PASSWORDS.has(text.toLowerCase());
  if (weak) return true;

  const identifier = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(text);
  if (identifier) {
    if (/^(?:token|secret|password|passwd|pwd|apikey|api_key|auth|session|cookie|credentials?)$/i.test(text)) return false;
    // An unquoted identifier in source is a variable reference, not a literal
    // credential. `TOKEN: sessionToken` must not be captured as a secret.
    if (!quoted && source !== "env") return false;
    if (quoted && sensitiveContext && text.length >= 4) return true;
    if (source === "env" && sensitiveContext && text.length >= 4) return true;
    if (/^(?:password|passwd|pwd)$/i.test(keyText) && text.length >= 6) return true;
    if (sensitiveContext && text.length >= 8) return true;
    return false;
  }

  // Unquoted object/assignment expressions in minified source are code, not
  // credential values (for example `signing:state.signing` or `state.me=i.fid`).
  if (!quoted && /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\s*[=:]\s*[A-Za-z_$]/.test(text)) return false;

  if (quoted && sensitiveContext) return true;
  if (source === "env" && sensitiveContext) return true;
  if (sensitiveContext && text.length >= 6 && /[0-9!@#$%^&*_+=/.-]/.test(text)) return true;
  if (sensitiveContext && entropy(text) >= 3.2 && text.length >= 10) return true;
  return false;
}

export function isOpaqueSensitivePath(relativePath) {
  const normalized = String(relativePath || "").replace(/\\/g, "/");
  const base = path.basename(normalized).toLowerCase();
  if (OPAQUE_BASENAMES.has(base)) return true;
  if (base.startsWith(".env.") && !/\.(example|sample|template|dist)$/i.test(base)) return true;
  if (OPAQUE_EXTENSIONS.has(path.extname(base))) return true;
  if (/(^|\/)(?:\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.htpasswd|\.pgpass|\.my\.cnf)$/i.test(normalized)) return true;
  return false;
}

export function isBinaryPath(relativePath) {
  return BINARY_EXTENSIONS.has(path.extname(String(relativePath || "").toLowerCase()));
}

export function isProbablyBinary(buffer) {
  if (!buffer?.length) return false;
  const sample = buffer.subarray(0, 4096);
  if (sample.includes(0)) return true;
  const text = sample.toString("utf8");
  const replacement = (text.match(/\uFFFD/g) || []).length;
  return text.length > 0 && replacement / text.length > 0.1;
}

function confidenceRank(value) {
  return value === "high" ? 3 : value === "medium" ? 2 : 1;
}

function dedupeHits(hits) {
  const sorted = [...hits].sort((a, b) => {
    const rank = confidenceRank(b.confidence) - confidenceRank(a.confidence);
    if (rank) return rank;
    if (a.start !== b.start) return a.start - b.start;
    return (b.end - b.start) - (a.end - a.start);
  });
  const kept = [];
  const seen = new Set();
  for (const hit of sorted) {
    const key = `${hit.fingerprint}\0${hit.start}`;
    if (seen.has(key)) continue;
    const overlaps = kept.some((item) => hit.start < item.end && hit.end > item.start);
    if (overlaps) continue;
    seen.add(key);
    kept.push(hit);
  }
  return kept.sort((a, b) => a.start - b.start);
}

function addHit(hits, { kind, confidence, value, start, end, text, starts, path: filePath, source, block = false }) {
  const cleaned = String(value || "");
  if (!cleaned) return;
  if (looksLikePlaceholder(cleaned)) return;
  if (kind === "private-key") {
    // A source file can contain the BEGIN and END header strings in separate
    // assertions while the text between them is code. Require a real block of
    // base64-like PEM lines before treating it as a private key.
    const body = cleaned
      .replace(/-----BEGIN [^-]*PRIVATE KEY-----/i, "")
      .replace(/-----END [^-]*PRIVATE KEY-----/i, "")
      .trim();
    const lines = body.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    const base64Lines = lines.filter((line) => /^[A-Za-z0-9+/=]{20,}$/.test(line)).length;
    if (lines.length < 3 || base64Lines / lines.length < 0.6) return;
    if (/[;"'()]/.test(body) || /\b(?:append|for|new|return|String)\b/.test(body)) return;
  }
  // Code expressions are not secrets: ${token}, $("#id"), payload.credentials.
  if (/\$\{|#\{|%\(/.test(cleaned)) return;
  if (/^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+$/.test(cleaned) && !/^eyJ/.test(cleaned)) return;
  if (/\?\./.test(cleaned)) return;
  // Obfuscated Dart/JNI symbols from generated dex evidence are not secrets.
  if (/^L[A-Za-z0-9_$/{;]+;?$/.test(cleaned)) return;
  // Operators, separators, and punctuation-only fragments are not values.
  if (!/[A-Za-z0-9]/.test(cleaned)) return;
  const family = kind.startsWith("assigned-") ? "assigned-secret" : kind;
  hits.push({
    kind,
    confidence: confidence || "medium",
    value: cleaned,
    start,
    end,
    line: lineAt(starts, start),
    path: filePath || null,
    source: source || "source",
    preview: maskPreview(cleaned),
    fingerprint: fingerprintSecret(family, cleaned),
    block,
  });
}

export function detectSecrets(text, options = {}) {
  const input = String(text || "");
  if (!input) return [];
  const starts = lineStarts(input);
  const filePath = options.path || null;
  const source = options.source || "source";
  const hits = [];

  for (const pattern of HIGH_CONFIDENCE_PATTERNS) {
    const flags = new Set([...pattern.re.flags, "g", "d"]);
    const regex = new RegExp(pattern.re.source, [...flags].join(""));
    for (const match of input.matchAll(regex)) {
      const indices = match.indices;
      if (!indices) continue;
      const group = pattern.group ?? 0;
      const range = indices[group];
      if (!range) continue;
      const [start, end] = range;
      const value = input.slice(start, end);
      // `http://127.0.0.1:4566@host` is a URL-parsing fixture, not userinfo.
      // A numeric-only "password" is the port; redacting it would replace the
      // same number in unrelated URLs and break evidence validation.
      if (pattern.kind === "basic-auth-url" && /^\d{1,5}$/.test(value)) continue;
      addHit(hits, {
        kind: pattern.kind,
        confidence: pattern.confidence,
        value,
        start,
        end,
        starts,
        path: filePath,
        source,
        block: Boolean(pattern.block),
      });
    }
  }

  for (const match of input.matchAll(CREDENTIAL_PAIR_RE)) {
    const indices = match.indices;
    if (!indices || !indices[3]) continue;
    const [start, end] = indices[3];
    const value = input.slice(start, end);
    if (!isLikelySecretValue(value, "password", { quoted: false, source, path: filePath })) continue;
    addHit(hits, {
      kind: "assigned-password",
      confidence: "high",
      value,
      start,
      end,
      starts,
      path: filePath,
      source,
    });
  }

  for (const match of input.matchAll(ASSIGNMENT_RE)) {
    const indices = match.indices;
    if (!indices) continue;
    if (indices[1] && keyInsideStringLiteral(input, indices[1][0])) continue;
    const key = String(match[1] || "").replace(/[:=]\s*$/, "").trim();
    let group = 0;
    let quoted = false;
    if (indices[2]) {
      group = 2;
      quoted = true;
    } else if (indices[3]) {
      group = 3;
      quoted = true;
    } else if (indices[4]) {
      group = 4;
    }
    const range = indices[group];
    if (!range) continue;
    const [start, end] = range;
    const value = input.slice(start, end);
    if (!isLikelySecretValue(value, key, { quoted, source, path: filePath })) continue;
    addHit(hits, {
      kind: `assigned-${key.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
      confidence: quoted ? "high" : "medium",
      value,
      start,
      end,
      starts,
      path: filePath,
      source,
    });
  }

  const sensitiveContext = isOpaqueSensitivePath(filePath)
    || /(?:^|[/_.-])(?:secret|secrets|credential|credentials|password|passwd|token|auth|key)(?:$|[/_.-])/i.test(String(filePath || ""))
    || /(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token)\s*[:=]/i.test(input);
  // Public CA/intermediate certificate bundles contain base64 certificate
  // bodies that look high-entropy line by line. They are not secrets.
  const publicCertificateBundle = /-----BEGIN CERTIFICATE-----/.test(input)
    && !/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/.test(input);
  if (sensitiveContext && !publicCertificateBundle) {
    for (const match of input.matchAll(HIGH_ENTROPY_RE)) {
      const value = match[0];
      if (value.length < 32) continue;
      if (!/[A-Z]/.test(value) || !/[a-z]/.test(value) || !/[0-9]/.test(value)) continue;
      if (looksLikeUuid(value) || looksLikeHash(value)) continue;
      if (looksLikeIdentifierPhrase(value)) continue;
      if (entropy(value) < 4.0) continue;
      const start = match.index;
      const end = start + value.length;
      const before = input.slice(Math.max(0, start - 2), start);
      const after = input.slice(end, end + 2);
      const quoted = /["'`]$/.test(before) && /^["'`]/.test(after);
      const assigned = /(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|credential)[A-Za-z0-9_-]*\s*[:=]\s*["'`]?\s*$/i.test(input.slice(Math.max(0, start - 100), start));
      // A quoted high-entropy string in a file that merely contains a
      // sensitive word is usually an obfuscated constant, not a credential.
      // Require either a sensitive assignment or a genuinely sensitive file
      // path; otherwise decompiled SDK classes fill the Vault with noise.
      if (!assigned && !isOpaqueSensitivePath(filePath)) continue;
      addHit(hits, {
        kind: "high-entropy",
        confidence: "medium",
        value,
        start,
        end,
        starts,
        path: filePath,
        source,
      });
    }
  }

  return dedupeHits(hits);
}

export function detectSecretsInValue(value, options = {}) {
  return detectSecrets(String(value || ""), options);
}
