/**
 * Promote concrete vulnerable patterns from decompiled APK sources into
 * first-class findings. Capability inventory (API co-occurrence) stays in
 * baseline; these rows carry source excerpts so QA can treat them as leads.
 */

import fs from "node:fs";
import path from "node:path";
import { decompiledSourceRoot, selectApkSources } from "./apk-sources.js";

const MAX_FILES = 800;
const MAX_FINDINGS = 40;

const MULTI_HIT_RULES = new Set([
  "det.apk.sql_injection",
  "det.apk.hardcoded_password",
  "det.apk.sensitive_logging",
  "det.apk.insecure_prefs",
  "det.apk.command_injection",
  "det.apk.world_readable_file",
]);

const PATTERNS = [
  {
    id: "det.apk.trust_all",
    title: "Trust-all TLS certificate validation is implemented",
    severity: "high",
    category: "security",
    // Allow optional `throws …` between ) and { (common in Jadx Kotlin output).
    re: /(?:check(?:Client|Server)Trusted\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{\s*(?:return\s*;\s*)?\}|return\s+true\s*;[\s\S]{0,120}HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllCerts|class\s+\w*TrustAll\w*|HostnameVerifier[^{]{0,160}\{\s*(?:@Override\s*)?public\s+boolean\s+verify[^{]*\{\s*return\s+true)/i,
    impact: "A TrustManager or HostnameVerifier accepts certificates the platform would reject. TLS traffic can be intercepted by a network attacker.",
    recommendation: "Remove custom trust-all TrustManager and hostname verifier implementations. Use the platform trust store.",
  },
  {
    id: "det.apk.sql_injection",
    title: "SQL statement uses a non-literal query argument",
    severity: "high",
    category: "security",
    // Inline concat / format, or a simple non-literal argument (AndroGoat: execSQL(str)).
    re: /\b(?:execSQL|rawQuery)\s*\(\s*(?:[^)"']*(?:\+|String\.format|StringBuilder)[^)]*|(?!["'])([A-Za-z_][\w$]*))\s*[,)]/i,
    impact: "A SQLite query is built from a non-literal value or string concatenation. If untrusted input reaches that value, SQL injection is possible.",
    recommendation: "Use bind arguments or a parameterized query instead of concatenating or passing an unbound SQL string.",
    titleForMatch(match) {
      return /[+]|String\.format|StringBuilder/i.test(String(match?.[0] || ""))
        ? "SQL statement is built with string concatenation"
        : "SQL statement uses a non-literal query argument";
    },
  },
  {
    id: "det.apk.command_injection",
    title: "Shell command uses a non-literal argument",
    severity: "high",
    category: "security",
    // AndroGoat: Runtime.getRuntime().exec(str) / exec("ping " + input)
    re: /\b(?:Runtime\.getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder)\s*\(\s*([^)]*)\)/i,
    impact: "A shell or process command is built from a non-literal value. If untrusted input reaches that value, command injection is possible.",
    recommendation: "Avoid Runtime.exec and ProcessBuilder with user input. Prefer structured APIs, and never concatenate untrusted strings into a shell command.",
    titleForMatch(match) {
      return /[+]|String\.format|StringBuilder/i.test(String(match?.[1] || match?.[0] || ""))
        ? "Shell command is built with string concatenation"
        : "Shell command uses a non-literal argument";
    },
  },
  {
    id: "det.apk.world_readable_storage",
    title: "World-readable local storage mode is used",
    severity: "high",
    category: "security",
    re: /MODE_WORLD_(?:READABLE|WRITABLE)|Context\.MODE_WORLD_(?:READABLE|WRITABLE)/i,
    impact: "The code opens SharedPreferences or files with a world-readable or world-writable mode. Other apps on the device can read or modify the stored data.",
    recommendation: "Use MODE_PRIVATE (or EncryptedSharedPreferences) and never use MODE_WORLD_READABLE or MODE_WORLD_WRITABLE.",
  },
  {
    id: "det.apk.world_readable_file",
    title: "Local file is made world-readable",
    severity: "high",
    category: "security",
    re: /\.setReadable\s*\(\s*true\s*(?:,\s*(?:false|true)\s*)?\)/i,
    impact: "The code calls File.setReadable(true), which can make a local file readable by other apps. Combined with credential writes, this exposes secrets on the device.",
    recommendation: "Keep files private to the app (default MODE_PRIVATE). Do not call setReadable(true) on files that hold credentials or personal data.",
  },
  {
    id: "det.apk.sensitive_temp_file",
    title: "Credentials written to a temporary file",
    severity: "high",
    category: "security",
    re: /createTempFile[\s\S]{0,500}(?:password|passwd|username)|FileWriter[\s\S]{0,160}write\s*\(\s*["'][^"']*(?:password|passwd|username)/i,
    impact: "Credential-like values are written into a temporary file. On a shared or world-readable path, other apps or backup tooling can recover them.",
    recommendation: "Do not write passwords to temp files. Prefer Keystore-backed storage and delete any intermediate files securely.",
  },
  {
    id: "det.apk.insecure_prefs",
    title: "Sensitive data stored in plaintext SharedPreferences",
    severity: "high",
    category: "security",
    re: /\.put(?:String|StringSet)\s*\(\s*(?:["'](?:password|passwd|pwd|pin|secret|token|api[_-]?key|auth|credential|session)["']|[A-Za-z_][\w$]*\.(?:PASSWORD|PASSWD|PIN|SECRET|TOKEN|API_?KEY|AUTH|CREDENTIAL|USERNAME|USER))\s*,/i,
    impact: "SharedPreferences stores credential-like values in plaintext app-private storage. On a debuggable or backed-up build, or with physical access, those values can be recovered.",
    recommendation: "Store secrets in the Android Keystore or EncryptedSharedPreferences, and avoid persisting passwords or long-lived tokens on device when possible.",
  },
  {
    id: "det.apk.webview_xss",
    title: "WebView loads content with JavaScript enabled",
    severity: "medium",
    category: "security",
    re: /setJavaScriptEnabled\s*\(\s*true\s*\)[\s\S]{0,500}(?:loadUrl|loadData|loadDataWithBaseURL)\s*\(|(?:loadUrl|loadData|loadDataWithBaseURL)\s*\([^;]{0,200}javascript:/i,
    impact: "A WebView enables JavaScript and loads a URL or HTML. If the content is attacker-controlled, this can become XSS or bridge abuse.",
    recommendation: "Load only trusted origins, disable JavaScript when unused, and avoid loading untrusted javascript: URLs.",
  },
  {
    id: "det.apk.webview_file_access",
    title: "WebView allows file-URL cross-origin access",
    severity: "high",
    category: "security",
    re: /setAllow(?:UniversalAccessFromFileURLs|FileAccessFromFileURLs)\s*\(\s*true\s*\)/i,
    impact: "WebView file-URL access flags are enabled. Local file content can read other files or escalate into a broader XSS/file-theft path when combined with JavaScript.",
    recommendation: "Set setAllowUniversalAccessFromFileURLs and setAllowFileAccessFromFileURLs to false unless strictly required, and never load untrusted file:// content with JavaScript enabled.",
  },
  {
    id: "det.apk.js_bridge",
    title: "WebView exposes a native JavaScript bridge",
    severity: "medium",
    category: "security",
    re: /addJavascriptInterface\s*\(/i,
    impact: "addJavascriptInterface exposes native methods to JavaScript. Untrusted WebView content can invoke privileged native functionality.",
    recommendation: "Remove the bridge unless required, restrict navigation to trusted origins, and validate all bridge inputs.",
  },
  {
    id: "det.apk.sensitive_logging",
    title: "Sensitive values appear near Android logging calls",
    severity: "medium",
    category: "privacy",
    re: /Log\.(?:d|e|i|v|w|wtf)\s*\([^;]{0,200}(?:password|passwd|secret|token|api[_-]?key|ssn|credit.?card|authorization)/i,
    impact: "Logging calls appear alongside sensitive keywords. Credentials or personal data written to logcat may be readable by other apps or diagnostics.",
    recommendation: "Remove sensitive values from logs and disable verbose logging in release builds.",
  },
  {
    id: "det.apk.hardcoded_password",
    title: "Hardcoded password or API key assignment in application code",
    severity: "high",
    category: "security",
    re: /(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)\s*=\s*["'][^"']{3,}["']/i,
    impact: "A credential-like string is assigned in application source. Anyone who obtains the APK can extract and reuse it.",
    recommendation: "Remove hardcoded credentials, rotate exposed values, and load secrets from a server-side exchange.",
  },
];

const PASSWORD_FIELD = /password|passwd|pwd|pin|secret|credential/i;
const SAFE_INPUT_TYPE = /textPassword|textVisiblePassword|textWebPassword|numberPassword|textNoSuggestions/i;

function manualRemediation(summary) {
  return { kind: "manual", summary, status: "needs_validation" };
}

function excerptAround(text, index, radius = 120) {
  const start = Math.max(0, index - radius);
  const end = Math.min(text.length, index + radius);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}

function lineNumber(text, index) {
  return text.slice(0, index).split(/\r?\n/).length;
}

function relativePath(root, absolute) {
  return path.relative(root, absolute).split(path.sep).join("/");
}

function sourceEvidencePath(reviewDir, repo, sourceRoot, absolute) {
  for (const base of [reviewDir, repo]) {
    if (!base) continue;
    const relative = path.relative(base, absolute).split(path.sep).join("/");
    if (relative && !relative.startsWith("..") && !path.isAbsolute(relative)) return relative;
  }
  const relative = relativePath(sourceRoot, absolute);
  return sourceRoot.split(path.sep).slice(-2).join("/") === "_decompiled/sources"
    ? `_decompiled/sources/${relative}`
    : `_decompiled/${relative}`;
}

function shortComponentName(name) {
  const parts = String(name || "").split(".").filter(Boolean);
  return parts[parts.length - 1] || String(name || "");
}

function makeFinding(pattern, evidencePath, line, excerpt, match = null) {
  const title = typeof pattern.titleForMatch === "function"
    ? pattern.titleForMatch(match)
    : pattern.title;
  return {
    severity: pattern.severity,
    category: pattern.category,
    title,
    impact: pattern.impact,
    evidence: [{
      path: evidencePath,
      line_start: line,
      line_end: line,
      excerpt,
      claim: `Decompiled source matches ${pattern.id}.`,
      artifact: true,
    }],
    recommendation: pattern.recommendation,
    effort: "M",
    owner: "Mobile",
    verification: "The vulnerable pattern is removed or safely parameterized in a rebuild.",
    confidence: "high",
    status: "needs_validation",
    rule_id: pattern.id,
    promoted: true,
    apk_promoted: true,
    deterministic: true,
    remediation: manualRemediation(pattern.recommendation),
  };
}

function resourceRoots(reviewDir, repo) {
  const roots = [];
  for (const base of [reviewDir, repo].filter(Boolean)) {
    for (const rel of ["_apktool-resources/res", "_apktool/res"]) {
      const absolute = path.join(base, rel);
      if (fs.existsSync(absolute)) roots.push({ base, resRoot: absolute, prefix: rel });
    }
  }
  return roots;
}

function readText(file) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

function networkSecurityFindings(reviewDir, repo, push) {
  const roots = resourceRoots(reviewDir, repo);
  for (const root of roots) {
    const xmlDir = path.join(root.resRoot, "xml");
    if (!fs.existsSync(xmlDir)) continue;
    let files = [];
    try {
      files = fs.readdirSync(xmlDir).filter((name) => /network.*security.*\.xml$/i.test(name) || name === "network_security_config.xml");
    } catch {
      continue;
    }
    for (const name of files) {
      const absolute = path.join(xmlDir, name);
      const text = readText(absolute);
      if (!text) continue;
      const rel = `${root.prefix}/xml/${name}`.replace(/\\/g, "/");
      if (/<(?:base-config|domain-config)\b[^>]*cleartextTrafficPermitted\s*=\s*["']true["']/i.test(text)) {
        const index = text.search(/cleartextTrafficPermitted\s*=\s*["']true["']/i);
        push(makeFinding({
          id: "det.apk.nsc_cleartext",
          title: "Network security config permits cleartext traffic",
          severity: "high",
          category: "security",
          impact: "network_security_config.xml permits cleartext HTTP (base-config or domain-config). Traffic can be intercepted or modified on a hostile network.",
          recommendation: "Set cleartextTrafficPermitted=\"false\" for production domains and prefer HTTPS-only endpoints.",
        }, rel, lineNumber(text, Math.max(0, index)), excerptAround(text, Math.max(0, index))));
      }
      if (/<certificates\b[^>]*\bsrc\s*=\s*["']user["']/i.test(text)) {
        const index = text.search(/<certificates\b[^>]*\bsrc\s*=\s*["']user["']/i);
        push(makeFinding({
          id: "det.apk.nsc_user_ca",
          title: "Network security config trusts user-installed CAs",
          severity: "high",
          category: "security",
          impact: "The network security configuration trusts user-installed certificate authorities. An attacker who installs a CA on the device can intercept TLS traffic.",
          recommendation: "Trust only the system CA store in release builds. Limit user CA trust to debug builds via a debug-overrides block if needed.",
        }, rel, lineNumber(text, Math.max(0, index)), excerptAround(text, Math.max(0, index))));
      }
      return;
    }
  }
}

function keyboardCacheFindings(reviewDir, repo, push) {
  const roots = resourceRoots(reviewDir, repo);
  for (const root of roots) {
    const layoutDir = path.join(root.resRoot, "layout");
    if (!fs.existsSync(layoutDir)) continue;
    let files = [];
    try {
      files = fs.readdirSync(layoutDir).filter((name) => name.endsWith(".xml"));
    } catch {
      continue;
    }
    for (const name of files) {
      const absolute = path.join(layoutDir, name);
      const text = readText(absolute);
      if (!text || !/<EditText\b/i.test(text)) continue;
      for (const match of text.matchAll(/<EditText\b([^>]*)\/?>/gi)) {
        const attrs = match[1] || "";
        const idOrHint = `${attrs.match(/\bid\s*=\s*["']([^"']+)["']/i)?.[1] || ""} ${attrs.match(/\bhint\s*=\s*["']([^"']+)["']/i)?.[1] || ""}`;
        if (!PASSWORD_FIELD.test(idOrHint)) continue;
        const inputType = attrs.match(/\binputType\s*=\s*["']([^"']+)["']/i)?.[1] || "";
        if (SAFE_INPUT_TYPE.test(inputType)) continue;
        const index = match.index || 0;
        const rel = `${root.prefix}/layout/${name}`.replace(/\\/g, "/");
        push(makeFinding({
          id: "det.apk.keyboard_cache",
          title: "Password field may be cached by the keyboard",
          severity: "medium",
          category: "privacy",
          impact: "A password-like EditText lacks textPassword / textNoSuggestions inputType flags. On-device keyboards may cache or learn the entered value.",
          recommendation: "Set android:inputType to textPassword (or equivalent) and disable suggestions/autofill for credential fields.",
        }, rel, lineNumber(text, index), excerptAround(text, index, 160)));
        return;
      }
    }
  }
}

/**
 * Emit findings from decompiled app-owned Java, plus api_hits for
 * world-readable storage when decompile evidence is unavailable.
 */
export function apkPromotedFindings({ context = {}, repo = null, reviewDir = null } = {}) {
  const apk = context.apk;
  if (!apk) return [];

  const findings = [];
  const seen = new Set();
  const push = (finding) => {
    const key = `${finding.rule_id}|${finding.evidence?.[0]?.path || ""}|${finding.evidence?.[0]?.line_start || 0}|${finding.title}`;
    if (seen.has(key) || findings.length >= MAX_FINDINGS) return;
    seen.add(key);
    findings.push(finding);
  };

  const apiHits = apk.dex?.api_hits || {};
  if (apiHits.world_readable_storage) {
    push({
      severity: "high",
      category: "security",
      title: "World-readable local storage mode is used",
      impact: "DEX strings reference MODE_WORLD_READABLE or MODE_WORLD_WRITABLE. Other apps may read or modify SharedPreferences or files opened with those modes.",
      evidence: [{
        path: "apk-facts/dex-strings.txt",
        line_start: 1,
        line_end: 1,
        excerpt: "api:world_readable_storage",
        claim: "DEX strings reference world-readable or world-writable storage modes.",
        artifact: true,
      }],
      recommendation: "Use MODE_PRIVATE (or EncryptedSharedPreferences) and never use MODE_WORLD_READABLE or MODE_WORLD_WRITABLE.",
      effort: "M",
      owner: "Mobile",
      verification: "No world-readable or world-writable storage modes remain in the release build.",
      confidence: "medium",
      status: "needs_validation",
      rule_id: "det.apk.world_readable_storage",
      promoted: true,
      apk_promoted: true,
      deterministic: true,
      remediation: manualRemediation("Replace world-readable storage modes with MODE_PRIVATE."),
    });
  }

  networkSecurityFindings(reviewDir, repo, push);
  keyboardCacheFindings(reviewDir, repo, push);

  const sourceRoot = decompiledSourceRoot(reviewDir, repo);
  if (!sourceRoot) return findings;

  const selection = selectApkSources(sourceRoot, {
    packageName: apk.package || null,
    maxFiles: MAX_FILES,
    maxBytes: 24 * 1024 * 1024,
  });

  const matchedRules = new Set();
  for (const file of selection.files) {
    let text = "";
    try {
      text = fs.readFileSync(file.absolute, "utf8");
    } catch {
      continue;
    }
    if (!text) continue;
    // Skip encrypted SharedPreferences helper usage as a positive control.
    const usesEncryptedPrefs = /EncryptedSharedPreferences|MasterKey\.Builder|AndroidKeyStore/i.test(text);
    const rel = sourceEvidencePath(reviewDir, repo, sourceRoot, file.absolute);
    for (const pattern of PATTERNS) {
      if (matchedRules.has(pattern.id) && !MULTI_HIT_RULES.has(pattern.id)) continue;
      if (pattern.id === "det.apk.insecure_prefs" && usesEncryptedPrefs) continue;
      const match = pattern.re.exec(text);
      if (!match) continue;
      const call = match[0] || "";
      // Ignore execSQL/rawQuery string-literal-only calls (schema DDL constants still use identifiers).
      if (pattern.id === "det.apk.sql_injection") {
        if (/^\s*(?:execSQL|rawQuery)\s*\(\s*["']/.test(call) && !/[+]/.test(call)) continue;
      }
      // Ignore Runtime.exec("literal") / ProcessBuilder("a","b") with only string literals.
      if (pattern.id === "det.apk.command_injection") {
        const args = String(match[1] || "").trim();
        const literalOnly = /^["'][^"']*["'](\s*,\s*["'][^"']*["'])*$/.test(args);
        if (!args || (literalOnly && !/[+]/.test(args))) continue;
      }
      matchedRules.add(pattern.id);
      const index = match.index || 0;
      const line = lineNumber(text, index);
      push(makeFinding(pattern, rel, line, excerptAround(text, index), match));
    }
  }

  return findings;
}

/**
 * Drop inventory-shaped APK findings when a promoted sibling covers the same rule family.
 * Prefer source-backed titles over "APK references …" inventory wording.
 */
export function dedupeApkInventoryAgainstPromotions(findings) {
  const list = Array.isArray(findings) ? findings : [];
  const promotedFamilies = new Set();
  for (const finding of list) {
    if (!finding?.promoted && !finding?.apk_promoted) continue;
    const rule = String(finding.rule_id || "");
    if (rule) promotedFamilies.add(rule);
    const title = String(finding.title || "");
    if (/trust-all|Trust-all/i.test(title)) promotedFamilies.add("det.apk.trust_all");
    if (/JavaScript bridge|addJavascriptInterface/i.test(title)) promotedFamilies.add("det.apk.js_bridge");
    if (/World-readable|MODE_WORLD/i.test(title)) promotedFamilies.add("det.apk.world_readable_storage");
    if (/SQL .*concatenation|SQL statement is built|raw SQLite/i.test(title)) promotedFamilies.add("det.apk.sql_injection");
    if (/WebView loads content|enables JavaScript in WebView|risky WebView/i.test(title)) promotedFamilies.add("det.apk.webview_xss");
    if (/Sensitive data stored in plaintext SharedPreferences|insecure_prefs/i.test(title)) promotedFamilies.add("det.apk.insecure_prefs");
    if (/Shell command|command_injection/i.test(title)) promotedFamilies.add("det.apk.command_injection");
    if (/file-URL cross-origin|webview_file_access/i.test(title)) promotedFamilies.add("det.apk.webview_file_access");
    if (/world-readable|setReadable/i.test(title) && /file/i.test(title)) promotedFamilies.add("det.apk.world_readable_file");
  }

  let next = list;
  if (promotedFamilies.size) {
    next = list.filter((finding) => {
      if (finding?.promoted || finding?.apk_promoted) return true;
      const rule = String(finding.rule_id || "");
      const title = String(finding.title || "");
      if (promotedFamilies.has("det.apk.trust_all") && (rule === "det.apk.trust_all" || /trust-all/i.test(title))) return false;
      if (promotedFamilies.has("det.apk.js_bridge") && (rule === "det.apk.js_bridge" || /JavaScript bridge|APK enables JavaScript in WebView|risky WebView/i.test(title))) return false;
      if (promotedFamilies.has("det.apk.webview_xss") && (rule === "det.apk.webview" || /APK enables JavaScript in WebView|risky WebView/i.test(title))) return false;
      if (promotedFamilies.has("det.apk.world_readable_storage") && rule === "det.apk.world_readable_storage") return false;
      if (promotedFamilies.has("det.apk.sql_injection") && (rule === "det.apk.raw_sql" || /^APK references raw SQLite/i.test(title))) return false;
      if (promotedFamilies.has("det.apk.insecure_prefs") && /SharedPreferences/i.test(title)) return false;
      if (promotedFamilies.has("det.apk.command_injection") && (rule === "det.apk.command" || /invokes system commands/i.test(title))) return false;
      if (promotedFamilies.has("det.apk.world_readable_file") && (rule === "det.apk.temp_files" || /temporary file/i.test(title))) return false;
      return true;
    });
  }

  return dedupeExportedComponentFindings(next);
}

/**
 * Prefer deep-link / richer exported-activity findings over generic duplicates
 * for the same component short name.
 */
export function dedupeExportedComponentFindings(findings) {
  const list = Array.isArray(findings) ? findings : [];
  const exported = [];
  const others = [];
  for (const finding of list) {
    const title = String(finding?.title || "");
    if (/^Exported (?:deep-link )?activity\b/i.test(title) || /^Exported activity\b/i.test(title)) {
      exported.push(finding);
    } else {
      others.push(finding);
    }
  }
  if (exported.length <= 1) return list;

  const byComponent = new Map();
  for (const finding of exported) {
    const title = String(finding.title || "");
    const match = title.match(/^Exported (?:deep-link )?activity\s+(\S+)/i);
    const key = shortComponentName(match?.[1] || finding.component?.name || title).replace(/^\./, "");
    const score = /deep-link/i.test(title) ? 3
      : finding.proof_of_concept ? 2
        : /reachable without permission/i.test(title) ? 2
          : 1;
    const current = byComponent.get(key);
    if (!current || score > current.score) byComponent.set(key, { finding, score });
  }
  return [...others, ...[...byComponent.values()].map((item) => item.finding)];
}
