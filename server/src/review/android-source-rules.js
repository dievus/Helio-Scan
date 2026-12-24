import fs from "node:fs";
import path from "node:path";

// Deterministic Android source rules for decompiled app classes. Opengrep's
// generic rules catch some calls, but the Android-specific sinks below are the
// ones a mobile review must not miss when no model is available.
const MAX_FILES = 2500;
const MAX_FINDINGS = 80;
const SKIP_DIRS = new Set([
  "androidx", "android", "kotlin", "kotlinx", "okhttp3", "okio", "org",
  "java", "javax", "com\\google", "com\\android", "com\\facebook",
]);

const PLACEHOLDER = /\[(?:VAULT|REDACTED)[^\]]*\]|<redacted>|placeholder|changeme|example|sample|dummy/i;

const RULES = [
  {
    id: "det.source.logging_sensitive",
    pattern: /(?:\bandroid\.util\.Log\.[dviwe]\s*\(|(?<![\w.$])Log\.[dviwe]\s*\(|\bSystem\.out\.print(?:ln)?\s*\()/,
    taint: true,
    severity: "medium",
    status: "confirmed",
    title: "Sensitive data written to application logs",
    impact: "A logging call writes credential, session, or personal data that is assembled nearby in the same method. Logs are readable through adb on debuggable builds and are frequently collected by crash and telemetry tooling.",
    recommendation: "Remove sensitive values from log statements and use a release-safe logger with redaction.",
    verification: "The log statement no longer contains credentials or session data.",
    confidence: "high",
  },
  {
    id: "det.source.shared_preferences_secret",
    pattern: /(?:getSharedPreferences|putString|putInt|putBoolean)\s*\(/,
    require: /password|passwd|token|secret|credential|api[_-]?key|pin\b|otp|session|admin/i,
    severity: "medium",
    status: "confirmed",
    title: "Sensitive value stored in shared preferences",
    impact: "Authentication or secret state is written to shared preferences. On a rooted or instrumented device the preference file can be read or modified.",
    recommendation: "Use EncryptedSharedPreferences or the Android Keystore for authentication state, and do not store bearer tokens in plaintext preferences.",
    verification: "The preference is encrypted or removed.",
    confidence: "high",
  },
  {
    id: "det.source.sql_string_concat",
    pattern: /\b(?:INSERT\s+INTO|SELECT\s+.+\s+FROM|DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b/i,
    require: /\+\s*(?:[A-Za-z_$]|.*(?:getText|getStringExtra|getQueryParameter|getLastPathSegment))/i,
    severity: "high",
    status: "confirmed",
    title: "SQL statement assembled with string concatenation",
    impact: "A SQL statement is built by concatenating caller-controlled text. An attacker can break out of the value and change the query, including reading or modifying other records.",
    recommendation: "Use parameterized queries and bind every caller-controlled value through selectionArgs or bound parameters.",
    verification: "The statement uses bound parameters and no longer changes with input.",
    confidence: "high",
  },
  {
    id: "det.source.content_provider_sql_injection",
    pattern: /(?:appendWhere|\.delete|\.query)\s*\(/,
    require: /(?:getLastPathSegment|getQueryParameter|getStringExtra|getText|selection\s*\+|"\s*\+\s*(?:uri|selection))/i,
    back: 6,
    severity: "high",
    status: "needs_validation",
    title: "Content provider builds SQL from caller-controlled URI data",
    impact: "A content provider appends or deletes using a SQL fragment built from the caller's URI or selection. If the provider is exported, another app can alter the predicate and reach records it should not.",
    recommendation: "Validate the URI shape, use fixed predicates, and pass caller values through selectionArgs.",
    verification: "The provider uses fixed SQL and bound arguments for every caller value.",
    confidence: "medium",
  },
  {
    id: "det.source.sqlite_plaintext",
    pattern: /(?:openOrCreateDatabase|getWritableDatabase)\s*\(/,
    require: /password|passwd|pin\b|secret|token|credential/i,
    ahead: 10,
    exclude: /(?:SQLCipher|EncryptedSharedPreferences|sqlcipher|encrypted\s+database)/i,
    severity: "medium",
    status: "confirmed",
    title: "Sensitive data stored in a plaintext SQLite database",
    impact: "The app creates or opens a SQLite database that stores credential or PIN fields without database encryption. Anyone with filesystem access to the app sandbox can read those rows.",
    recommendation: "Encrypt sensitive databases with SQLCipher or keep the values in Keystore-backed encrypted storage.",
    verification: "Sensitive rows are encrypted at rest.",
    confidence: "medium",
  },
  {
    id: "det.source.webview_javascript",
    pattern: /setJavaScriptEnabled\s*\(\s*true\s*\)/,
    severity: "medium",
    status: "confirmed",
    title: "WebView JavaScript is enabled",
    impact: "JavaScript is enabled in a WebView. If the WebView loads attacker-controlled content, script execution runs in the application context.",
    recommendation: "Only enable JavaScript for trusted, bundled content and validate every URL before loading it.",
    verification: "JavaScript is disabled or restricted to trusted content.",
    confidence: "high",
  },
  {
    id: "det.source.webview_bridge",
    pattern: /addJavascriptInterface\s*\(/,
    severity: "high",
    status: "confirmed",
    title: "WebView exposes a JavaScript bridge",
    impact: "A JavaScript interface is registered in the WebView. If any loaded page is attacker-controlled, its script can invoke the exposed Java methods.",
    recommendation: "Remove the bridge for untrusted content and return only narrowly scoped, non-sensitive methods on API 17+.",
    verification: "No bridge is registered on WebViews that load external content.",
    confidence: "high",
  },
  {
    id: "det.source.webview_file_access",
    pattern: /setAllow(?:File|Content|UniversalAccessFromFileURLs)\w*\s*\(\s*true\s*\)/,
    severity: "high",
    status: "confirmed",
    title: "WebView file access is enabled",
    impact: "The WebView can read local file or content URLs. Combined with attacker-controlled content this can expose application files.",
    recommendation: "Disable file and universal access from file URLs unless the content is fully trusted.",
    verification: "File and universal access are disabled.",
    confidence: "high",
  },
  {
    id: "det.source.webview_user_url",
    pattern: /\.loadUrl\s*\(/,
    require: /(?:getText|getStringExtra|getData|getIntent|editText|urlText)/i,
    back: 2,
    severity: "high",
    status: "confirmed",
    title: "WebView loads a user-controlled URL",
    impact: "The app passes text from an input field or intent directly to WebView.loadUrl. An attacker can load a file:// or content:// URL and expose app files or pages through the WebView.",
    recommendation: "Allow-list schemes and hosts before loading, and reject file and content URLs from untrusted input.",
    verification: "The WebView only loads validated HTTPS URLs.",
    confidence: "high",
  },
  {
    id: "det.source.webview_unsanitized_html",
    pattern: /\.loadData(?:WithBaseURL)?\s*\(/,
    require: /(?:getText|scan|result|it\.get|getStringExtra|getData)/i,
    back: 2,
    ahead: 4,
    severity: "high",
    status: "confirmed",
    title: "WebView renders unsanitized external content",
    impact: "The app inserts text from a scanner, intent, or input field into HTML loaded by a WebView. An attacker who controls that text can execute script in the app's WebView context.",
    recommendation: "HTML-encode every untrusted value before rendering it, or return it as plain text instead of HTML.",
    verification: "Untrusted values are encoded and script execution is not possible.",
    confidence: "high",
  },
  {
    id: "det.source.command_injection",
    pattern: /Runtime\.getRuntime\(\)\.exec\s*\(/,
    require: /(?:getText|getStringExtra|getIntent|readLine|getQueryParameter|\+\s*[A-Za-z_$])/,
    back: 6,
    severity: "high",
    status: "confirmed",
    title: "OS command executed with user-controlled input",
    impact: "The app runs a shell command built from input text. An attacker can append their own command and execute it with the app's privileges.",
    recommendation: "Do not pass user input to a shell. Use a fixed command with an allow-listed argument array and validate each value.",
    verification: "No caller-controlled value reaches a shell command.",
    confidence: "high",
  },
  {
    id: "det.source.external_storage",
    pattern: /(?:getExternalFilesDir|getExternalStoragePublicDirectory|getExternalStorageDirectory|setDestinationInExternalPublicDir)\s*\(/,
    require: /(?:write|FileWriter|FileOutputStream|createTempFile)/i,
    back: 6,
    ahead: 6,
    severity: "medium",
    status: "confirmed",
    title: "Sensitive data is written to external storage",
    impact: "The app writes credential or personal data to external storage. On shared-storage devices other apps and the user can read or modify those files.",
    recommendation: "Keep sensitive data in app-private storage and use scoped storage with encryption for shared files.",
    verification: "Sensitive files are stored in app-private storage or encrypted.",
    confidence: "high",
  },
  {
    id: "det.source.plaintext_file_secret",
    pattern: /\.write\s*\(/,
    require: /password|passwd|token|secret|credential|otp|pin\b/i,
    back: 6,
    exclude: /(?:getExternalFilesDir|getExternalStorage|setDestinationInExternalPublicDir)/,
    severity: "medium",
    status: "confirmed",
    title: "Sensitive data written to a plaintext file",
    impact: "Credential or PIN data is written to a file without encryption. Anyone with access to the app sandbox or a backup can read it.",
    recommendation: "Encrypt sensitive files with a Keystore-backed key, or keep the values in encrypted preferences.",
    verification: "The file is encrypted or no longer contains sensitive values.",
    confidence: "high",
  },
  {
    id: "det.source.clipboard_sensitive",
    pattern: /setPrimaryClip\s*\(/,
    require: /otp|password|credit|token|secret|pin\b/i,
    back: 2,
    ahead: 5,
    severity: "medium",
    status: "confirmed",
    title: "Sensitive value copied to the system clipboard",
    impact: "The app copies a credential, OTP, or card value to the system clipboard. Other apps and keyboard services can read it.",
    recommendation: "Do not place credentials or tokens on the clipboard; use a scoped share or secure input.",
    verification: "The clipboard operation no longer carries sensitive values.",
    confidence: "high",
  },
  {
    id: "det.source.weak_crypto",
    pattern: /(?:Cipher\.getInstance\s*\(\s*"[^"]*(?:ECB|\bDES\b|\bRC4\b)|MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1))/i,
    severity: "medium",
    status: "confirmed",
    title: "Weak cryptographic algorithm or mode is used",
    impact: "Application source selects a weak cipher mode or digest. MD5, SHA-1, DES, RC4, and ECB are unsuitable for protecting credentials or sensitive data.",
    recommendation: "Use AES-GCM with a Keystore-backed key and SHA-256 or stronger for integrity.",
    verification: "No weak cipher mode or digest remains on a sensitive path.",
    confidence: "high",
  },
  {
    id: "det.source.hardcoded_api_key",
    pattern: /\b(\w*(?:api[_-]?key|apikey|access[_-]?key|client[_-]?secret|auth[_-]?token|secret[_-]?key|private[_-]?key)\w*)\s*=\s*"([^"]{8,})"/i,
    exclude: /(?:aws|AKIA|ASIA|\[(?:VAULT|REDACTED))/i,
    severity: "high",
    status: "confirmed",
    redact: true,
    title: "Hardcoded API key or secret in application source",
    impact: "A credential is embedded in the application. Anyone who obtains the APK can extract the value and use the associated service until the key is rotated.",
    recommendation: "Remove the value from the APK, rotate it, and load credentials from a server-side secret store.",
    verification: "The value is absent from the APK and has been rotated.",
    confidence: "high",
  },
  {
    id: "det.source.promo_code_hardcoded",
    pattern: /\b(\w*(?:promo(?:tion)?(?:code)?|coupon|discount(?:code)?|voucher)\w*)\s*=\s*"([^"]{3,})"/i,
    severity: "medium",
    status: "confirmed",
    title: "Promotional or discount logic is hardcoded in the app",
    impact: "A promotional code or discount value is embedded in the APK. An attacker can extract it and obtain the discount or bypass the intended purchase flow.",
    recommendation: "Validate promotional codes on the server and deliver the discount from a trusted response.",
    verification: "The app no longer accepts a client-side hardcoded promotion value.",
    confidence: "high",
  },
  {
    id: "det.source.cleartext_http",
    pattern: /\bhttp:\/\/[^\s"']+/i,
    exclude: /(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.0\.2\.2|schemas\.android\.com|w3\.org|apache\.org|xml\.org|ns\.adobe\.com|purl\.org|json-schema\.org)/i,
    severity: "medium",
    status: "confirmed",
    title: "Cleartext HTTP endpoint is used",
    impact: "The app sends requests to a cleartext HTTP URL. Anyone on the network path can read or modify the traffic, including credentials and session data.",
    recommendation: "Use HTTPS for every endpoint and enforce cleartext-traffic restrictions in the network security config.",
    verification: "All endpoints use HTTPS and cleartext traffic is disabled.",
    confidence: "high",
  },
  {
    id: "det.source.strict_mode_permit_all",
    pattern: /StrictMode.*permitAll\s*\(/,
    severity: "low",
    status: "confirmed",
    title: "StrictMode permits all disk and network operations",
    impact: "The app disables StrictMode policy checks. This does not create the vulnerability by itself, but it hides main-thread disk and network access that should be fixed before release.",
    recommendation: "Remove permitAll from release builds and keep StrictMode enabled for debug validation.",
    verification: "StrictMode is not configured with permitAll in release code.",
    confidence: "high",
  },
  {
    id: "det.source.tapjacking_disabled",
    pattern: /setFilterTouchesWhenObscured\s*\(\s*false\s*\)/,
    severity: "low",
    status: "confirmed",
    title: "Tapjacking protection is disabled",
    impact: "The activity allows touches while obscured by another window, enabling overlay/tapjacking attacks.",
    recommendation: "Leave setFilterTouchesWhenObscured enabled for sensitive controls.",
    verification: "The control rejects touches while obscured.",
    confidence: "medium",
  },
];

function walk(dir, root, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (out.length >= MAX_FILES) return out;
    if (entry.isDirectory()) {
      const relative = path.relative(root, path.join(dir, entry.name)).split(path.sep).join("/");
      if (SKIP_DIRS.has(entry.name) || SKIP_DIRS.has(relative)) continue;
      walk(path.join(dir, entry.name), root, out);
    } else if (entry.isFile() && /\.(?:java|kt|kts)$/i.test(entry.name)) {
      out.push(path.join(dir, entry.name));
    }
  }
  return out;
}

function redactExcerpt(line) {
  return String(line || "").replace(/(=\s*")([^"]+)(\s*")/g, "$1[REDACTED]$3");
}

const SENSITIVE_WORDS = new Set([
  "password", "passwd", "pwd", "token", "secret", "credential", "credentials",
  "pin", "otp", "session", "cookie", "apikey", "aws",
]);
const SENSITIVE_VALUE = /password|passwd|token|secret|credential|api[_-]?key|pin\b|otp|session|cookie|getText\s*\(|getStringExtra|getLastPathSegment|aws_|sk-|AKIA|AIza|gh[pousr]_|xox[baprs]-/i;

function identifierIsSensitive(name) {
  const value = String(name || "");
  if (!value) return false;
  if (/api[_-]?key|apikey|access[_-]?key|private[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|aws_/i.test(value)) return true;
  const parts = value
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .map((part) => part.toLowerCase())
    .filter(Boolean);
  if (parts.some((part) => SENSITIVE_WORDS.has(part))) return true;
  return parts.includes("key") && parts.some((part) => ["api", "access", "private", "secret", "aws", "client", "auth"].includes(part));
}

// Track simple assignments so a log or file sink is matched against the value
// it actually receives, not any sensitive word within a nearby line.
function collectTainted(lines) {
  const tainted = new Set();
  for (const line of lines) {
    for (const match of line.matchAll(/\b([A-Za-z_$][\w$]*)\b/g)) {
      if (identifierIsSensitive(match[1])) tainted.add(match[1]);
    }
  }
  for (let pass = 0; pass < 4; pass += 1) {
    let changed = false;
    for (const line of lines) {
      for (const match of line.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*([^;]+)/g)) {
        const name = match[1];
        if (tainted.has(name)) continue;
        const rhs = match[2];
        if (identifierIsSensitive(name) || SENSITIVE_VALUE.test(rhs)
          || [...tainted].some((item) => new RegExp(`\\b${item.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(rhs))) {
          tainted.add(name);
          changed = true;
        }
      }
    }
    if (!changed) break;
  }
  return tainted;
}

function sinkArgument(line) {
  const index = String(line || "").indexOf("(");
  return index >= 0 ? String(line).slice(index + 1) : String(line || "");
}

function taintedSink(line, tainted) {
  const argument = sinkArgument(line);
  if (SENSITIVE_VALUE.test(argument)) return true;
  return [...tainted].some((name) => new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(argument));
}

function findingFor(rule, file, root, line, excerpt) {
  return {
    id: null,
    title: rule.title,
    severity: rule.severity,
    status: rule.status,
    confidence: rule.confidence,
    category: "security",
    source: "deterministic",
    source_validated: true,
    rule_id: rule.id,
    impact: rule.impact,
    recommendation: rule.recommendation,
    verification: rule.verification,
    effort: rule.severity === "high" ? "M" : "S",
    owner: "Mobile",
    evidence: [{
      path: path.relative(root, file).split(path.sep).join("/"),
      line_start: line,
      line_end: line,
      excerpt: excerpt.slice(0, 400),
      claim: `${rule.title}. The cited source line shows the sink at line ${line}.`,
      artifact: true,
    }],
  };
}

function codeWithoutStrings(line) {
  return String(line || "").replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '""');
}

function methodRanges(lines) {
  const ranges = [];
  let depth = 0;
  let start = null;
  let startDepth = 0;
  for (let index = 0; index < lines.length; index += 1) {
    const clean = codeWithoutStrings(lines[index]);
    const before = depth;
    if (start === null
      && before <= 1
      && clean.includes("(")
      && clean.includes("{")
      && !/\b(?:class|interface|enum|new)\b/.test(clean)
      && !/^\s*(?:if|for|while|switch|catch|synchronized|try|do|else)\b/.test(clean)) {
      start = index;
      startDepth = before;
    }
    for (const char of clean) {
      if (char === "{") depth += 1;
      else if (char === "}") depth = Math.max(0, depth - 1);
    }
    if (start !== null && depth <= startDepth) {
      ranges.push([start, index]);
      start = null;
    }
  }
  if (start !== null) ranges.push([start, lines.length - 1]);
  return ranges;
}

export function androidSourceFindings({ reviewDir = null, context = {} } = {}) {
  if (!reviewDir || !context?.apk?.package) return [];
  const root = path.join(reviewDir, "_decompiled", "app-sources");
  if (!fs.existsSync(root)) return [];
  const packageDir = path.join(root, ...String(context.apk.package).split("."));
  const base = fs.existsSync(packageDir) ? packageDir : root;
  const files = walk(base, root, []).slice(0, MAX_FILES);
  const findings = [];
  const seen = new Set();
  for (const file of files) {
    let text = "";
    try { text = fs.readFileSync(file, "utf8"); } catch { continue; }
    const lines = text.split(/\r?\n/);
    const fileTainted = collectTainted(lines);
    const scopedTaint = methodRanges(lines).map(([start, end]) => ({
      start,
      end,
      tainted: collectTainted(lines.slice(start, end + 1)),
    }));
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      const scope = scopedTaint.find((item) => index >= item.start && index <= item.end);
      const tainted = scope ? scope.tainted : fileTainted;
      for (const rule of RULES) {
        if (!rule.pattern.test(line)) continue;
        const back = rule.back != null ? Number(rule.back) : (Number(rule.window) || 0);
        const ahead = rule.ahead != null ? Number(rule.ahead) : (Number(rule.window) || 0);
        const start = Math.max(0, index - back);
        const end = Math.min(lines.length, index + ahead + 1);
        const nearby = lines.slice(start, end).join("\n");
        const target = (back || ahead) ? nearby : line;
        if (rule.taint) {
          if (!taintedSink(line, tainted)) continue;
        } else if (rule.require && !rule.require.test(target)) continue;
        if (rule.exclude && rule.exclude.test(`${line}\n${nearby}`)) continue;
        if (rule.id === "det.source.hardcoded_api_key" && PLACEHOLDER.test(line)) continue;
        const key = `${rule.id}|${file}|${index + 1}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const excerpt = rule.redact ? redactExcerpt(line.trim()) : line.trim();
        findings.push(findingFor(rule, file, root, index + 1, excerpt));
        if (findings.length >= MAX_FINDINGS) return findings;
      }
    }
  }
  return findings;
}
