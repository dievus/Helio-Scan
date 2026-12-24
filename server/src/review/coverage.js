import fs from "node:fs";
import path from "node:path";
import { DEFAULT_EXCLUDES, walkFiles } from "../../../review-kit/scripts/lib.mjs";

const SENSITIVE_FILE_RE = /(^|\/)\.env(\.|$)|\.(pem|key|p12|p7b|jks|keystore|sqlite|db|log)$/i;

const GENERATED_BASENAMES = new Set([
  "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
  "bun.lock", "bun.lockb",
]);

function relativePath(repo, file) {
  return path.relative(repo, file).split(path.sep).join("/");
}

// High-risk application surfaces should appear before generic/obfuscated
// helpers in the APK priority coverage checklist.
const APK_HIGH_RISK_NAME = /(?:Activity|Service|Receiver|Provider|Application|Fragment|WebView|Bridge|Javascript|Crypto|Cipher|KeyStore|KeyGuard|Security|Auth|Login|Session|Token|Secret|Password|Credential|Network|Http|Url|Uri|Socket|Server|Client|Tls|Ssl|Pin|Cert|Trust|SharedPref|Preference|Settings?|Config|Database|Sql|Query|File|Storage|Backup|Upload|Download|Share|Transfer|Intent|DeepLink|Notification|Shell|Command|Process|Runtime|Reflection|DexClass|Loader|License|Premium|AdView|AdManager|Ads|Tracker|Sdk)/i;
const APK_HIGH_RISK_PATH = /(?:^|\/)(?:security|crypto|network|http|api|auth|login|session|token|secret|storage|database|db|webview|bridge|intent|deeplink|backup|upload|download|socket|server|transfer|share|provider|receiver|services?|billing|license|ads?|sdk|native|jni|shell|root|tls|ssl)(?:\/|$)/i;
const APK_RISK_CONTENT = /(?:addJavascriptInterface|setJavaScriptEnabled|loadUrl\(|shouldOverrideUrlLoading|onReceivedSslError|TrustManager|X509TrustManager|SSLContext|HostnameVerifier|CertificatePinner|OkHttpClient|HttpURLConnection|URLConnection|ServerSocket|NanoHTTPD|Socket\(|Cipher\.getInstance|KeyStore|getSharedPreferences|openFileOutput|FileOutputStream|SQLiteDatabase|rawQuery\(|execSQL\(|Runtime\.getRuntime|ProcessBuilder|startActivity\(|getIntent\(|getStringExtra\(|sendBroadcast\(|registerReceiver\(|bindService\(|ContentResolver|ClipboardManager|TelephonyManager|getDeviceId\(|getImei\(|MessageDigest\.getInstance|SecretKeySpec|Mac\.getInstance|createTempFile\(|Accessible|MODE_WORLD)/;
// Files at or above this score are considered worth AI review for an APK.
// The threshold is signal-based, not a file-count quota: a 10-file APK may
// have 10 valuable files and a 700-file APK may have 300 or only 10.
export const APK_VALUE_THRESHOLD = 70;

export function apkRiskContent(text) {
  return APK_RISK_CONTENT.test(String(text || ""));
}

export function createApkValueScorer(context = {}) {
  const prefix = String(context.apk?.package || "").replace(/\./g, "/");
  const packagePrefix = prefix ? `${prefix}/` : "";
  const exportedComponents = new Set();
  for (const items of Object.values(context.apk?.components || {})) {
    for (const item of Array.isArray(items) ? items : []) {
      if (!item?.exported) continue;
      const short = String(item.name || "").split(".").filter(Boolean).pop();
      if (short) exportedComponents.add(short.split("$")[0]);
    }
  }
  return (row = {}) => {
    const value = String(row.path || "");
    const base = path.basename(value);
    const stem = base.replace(/\.(?:java|kt|kts)$/i, "");
    if (value.startsWith("apk-facts/")) {
      if (/(?:^|\/)(?:AndroidManifest\.xml|apk-facts\.json)$/i.test(value)) {
        return { score: 100, reasons: ["APK manifest/facts"] };
      }
      if (/(?:^|\/)res\/values\/strings\.xml$/i.test(value)) {
        return { score: 95, reasons: ["APK resources/strings"] };
      }
      return { score: 90, reasons: ["APK facts"] };
    }
    if (exportedComponents.has(stem.split("$")[0])) {
      return { score: 95, reasons: ["exported component"] };
    }
    const riskContent = row.riskContent != null
      ? Boolean(row.riskContent)
      : (typeof row.text === "string" ? APK_RISK_CONTENT.test(row.text) : false);
    const reasons = [];
    if (riskContent) reasons.push("security-sensitive API/string usage");
    if (APK_HIGH_RISK_NAME.test(stem)) reasons.push("security-related class name");
    if (APK_HIGH_RISK_PATH.test(value)) reasons.push("security-related path");
    const appPackage = packagePrefix && (
      value.startsWith(`_decompiled/sources/${packagePrefix}`)
      || value.startsWith(`_decompiled/app-sources/${packagePrefix}`)
    );
    if (appPackage) {
      if (reasons.length >= 2) return { score: 90, reasons: ["app package", ...reasons] };
      if (reasons.length === 1) return { score: 85, reasons: ["app package", ...reasons] };
      return { score: 40, reasons: ["app package source"] };
    }
    if (riskContent) return { score: 85, reasons };
    if (reasons.length) return { score: 60, reasons };
    if (/(^|\/)defpackage\//.test(value)) return { score: 20, reasons: ["obfuscated/helper class"] };
    return { score: 10, reasons: ["supporting/library source"] };
  };
}

// The files that count toward AI coverage: source/config files in the same
// extensions as the deterministic LOC metric, minus sensitive artifacts.
const PACKAGE_SOURCE_EXTENSIONS = new Set([
  ".java", ".kt", ".kts", ".smali", ".swift", ".m", ".mm", ".dart",
  ".js", ".jsx", ".ts", ".tsx", ".php", ".rb", ".py", ".go", ".cs",
  ".c", ".cc", ".cpp", ".h", ".xml", ".json", ".gradle", ".properties",
  ".yaml", ".yml",
]);

export function reviewableFiles(repo, context = {}, options = {}) {
  let extensions = new Set(
    Object.keys(context?.stats?.by_extension || {}).map((extension) => extension.toLowerCase()),
  );
  const packageReview = Boolean(context?.apk || context?.ios);
  // APK/iOS reviews have no deterministic LOC extension map. Walk the
  // decompiled/source workspace instead of returning an empty coverage set:
  // an empty set disabled every coverage target for Thorough and Deep.
  if (!extensions.size && packageReview) extensions = new Set(PACKAGE_SOURCE_EXTENSIONS);
  if (!extensions.size) return [];
  const sensitive = new Set((context?.sensitive_artifacts || []).map((item) => (
    String(item?.path || "").split(path.sep).join("/")
  )));
  const excludes = new Set(DEFAULT_EXCLUDES);
  if (context?.apk) excludes.delete("_decompiled");
  const files = walkFiles(repo, { maxFiles: Number.MAX_SAFE_INTEGER, excludes });
  let rows = [];
  for (const file of files) {
    const relative = relativePath(repo, file);
    if (packageReview && /(?:^|\/)(?:\.review-evidence|_apktool-resources|unmangled)(?:\/|$)/i.test(relative)) continue;
    if (/\.env\.(?:example|sample|template|dist)$/i.test(relative)) {
      // Example environment files are documentation, not secrets.
    } else if (SENSITIVE_FILE_RE.test(relative) || sensitive.has(relative)) continue;
    if (GENERATED_BASENAMES.has(path.basename(relative).toLowerCase())) continue;
    // R.java / BuildConfig are generated resource/build stubs. Requiring the
    // model to read them for 100% APK coverage produces a meaningless 0%/low
    // score while it actually inspects apk-facts evidence.
    if (context?.apk && /(?:^|\/)(?:R|R2|BuildConfig)\.(?:java|kt)$/.test(relative)) continue;
    if (!extensions.has(path.extname(relative).toLowerCase())) continue;
    try {
      if (fs.statSync(file).size > 25 * 1024 * 1024) continue;
      const text = fs.readFileSync(file, "utf8");
      if (text.includes("\0")) continue;
      rows.push({
        path: relative,
        lines: text === "" ? 0 : text.split(/\r\n|\r|\n/).length,
        riskContent: context?.apk ? APK_RISK_CONTENT.test(text) : false,
      });
    } catch {
      // Ignore unreadable files.
    }
  }
  const totalReviewable = rows.length;
  if (context?.apk) {
    const valueFor = createApkValueScorer(context);
    for (const row of rows) {
      const value = valueFor(row);
      row.valueScore = value.score;
      row.valueTier = value.score >= APK_VALUE_THRESHOLD ? "high" : value.score >= 40 ? "medium" : "low";
      row.valueReasons = value.reasons;
      row.valuable = row.valueScore >= APK_VALUE_THRESHOLD;
      delete row.riskContent;
    }
    if (options.valuableOnly) {
      rows = rows.filter((row) => row.valuable);
    }
    rows.sort((a, b) => (b.valueScore - a.valueScore) || a.path.localeCompare(b.path));
  } else {
    rows.sort((a, b) => a.path.localeCompare(b.path));
  }
  if (options.stats && typeof options.stats === "object") {
    const valuableCount = context?.apk
      ? (options.valuableOnly
        ? rows.length
        : rows.filter((row) => row.valueScore >= APK_VALUE_THRESHOLD).length)
      : rows.length;
    Object.assign(options.stats, {
      reviewable_total: totalReviewable,
      valuable_count: valuableCount,
      valuable_only: Boolean(context?.apk && options.valuableOnly),
      valuable_threshold: context?.apk ? APK_VALUE_THRESHOLD : null,
      prioritized: Boolean(context?.apk && options.valuableOnly && valuableCount < totalReviewable),
    });
  }
  return rows;
}

export function summarizeValueAudit(coverage, findings = []) {
  const candidates = Array.isArray(coverage?.value_candidates) ? coverage.value_candidates : [];
  if (!candidates.length) return null;
  const byPath = new Map(candidates.map((item) => [String(item.path || ""), item]));
  const excludedHits = new Map();
  const goodPaths = new Set();
  let totalFindings = 0;
  let findingsOnValuable = 0;
  let findingsOnExcluded = 0;
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || finding.false_positive || finding.baseline) continue;
    totalFindings += 1;
    const paths = new Set();
    for (const item of Array.isArray(finding.evidence) ? finding.evidence : []) {
      const key = String(item?.path || "").replace(/\\/g, "/").replace(/^\.\//, "");
      if (byPath.has(key)) paths.add(key);
    }
    let touchedValuable = false;
    let touchedExcluded = false;
    for (const key of paths) {
      const candidate = byPath.get(key);
      candidate.finding_hits = (Number(candidate.finding_hits) || 0) + 1;
      if (candidate.valuable) {
        touchedValuable = true;
        goodPaths.add(key);
      } else {
        touchedExcluded = true;
        const entry = excludedHits.get(key) || {
          path: key,
          valueScore: candidate.valueScore,
          valueTier: candidate.valueTier,
          valueReasons: candidate.valueReasons || [],
          finding_ids: [],
          finding_titles: [],
        };
        if (finding.id && !entry.finding_ids.includes(finding.id)) entry.finding_ids.push(finding.id);
        if (finding.title && !entry.finding_titles.includes(String(finding.title).slice(0, 180))) {
          entry.finding_titles.push(String(finding.title).slice(0, 180));
        }
        excludedHits.set(key, entry);
      }
    }
    if (touchedValuable) findingsOnValuable += 1;
    if (touchedExcluded) findingsOnExcluded += 1;
  }
  return {
    threshold: coverage.valuable_threshold ?? null,
    total_files: candidates.length,
    valuable_files: candidates.filter((item) => item.valuable).length,
    excluded_files: candidates.filter((item) => !item.valuable).length,
    total_findings: totalFindings,
    findings_on_valuable_files: findingsOnValuable,
    findings_on_excluded_files: findingsOnExcluded,
    valuable_files_with_findings: goodPaths.size,
    excluded_finding_paths: [...excludedHits.values()]
      .sort((a, b) => b.finding_ids.length - a.finding_ids.length || (b.valueScore - a.valueScore) || a.path.localeCompare(b.path))
      .slice(0, 50),
  };
}

export function normalizeReadPath(repo, value) {
  const raw = String(value || "").trim();
  if (!raw) return null;
  const absolute = path.isAbsolute(raw) ? raw : path.resolve(repo, raw);
  return relativePath(repo, absolute);
}

export function computeCoverage(files = [], readPaths = []) {
  const read = new Set((readPaths || []).map((item) => String(item || "").replace(/^\.\//, "")));
  const rows = files.map((file) => ({ ...file, read: read.has(file.path) }));
  const filesCovered = rows.filter((file) => file.read).length;
  const linesCovered = rows.filter((file) => file.read).reduce((sum, file) => sum + (Number(file.lines) || 0), 0);
  const filesTotal = rows.length;
  const linesTotal = rows.reduce((sum, file) => sum + (Number(file.lines) || 0), 0);
  return {
    files_total: filesTotal,
    files_covered: filesCovered,
    lines_total: linesTotal,
    lines_covered: linesCovered,
    percent: filesTotal ? Math.round((filesCovered / filesTotal) * 1000) / 10 : 0,
    lines_percent: linesTotal ? Math.round((linesCovered / linesTotal) * 1000) / 10 : 0,
    files: rows,
  };
}
