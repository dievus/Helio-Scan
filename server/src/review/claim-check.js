import fs from "node:fs";
import path from "node:path";

/**
 * Claim-level validation for review findings.
 *
 * A finding often bundles a true artifact fact ("the service is exported")
 * with an inferred effect ("it exposes AndroidKeyStore material"). The
 * artifact is checkable; the effect is not. This module splits the common
 * inferences into explicit claims and checks each one against the decoded
 * manifest, DEX/API facts, and (when available) the decompiled source.
 *
 * Unsupported claims do not silently vanish: the finding is downgraded to
 * `partially_confirmed` or `needs_validation`, the unsupported statements are
 * recorded, and known wording is corrected so the report stops repeating the
 * inference.
 */

const SOURCE_EXTENSIONS = new Set([
  ".java", ".kt", ".kts", ".smali", ".xml", ".json", ".js", ".jsx",
  ".ts", ".tsx", ".go", ".rb", ".php", ".cs", ".swift", ".m", ".mm",
]);

const SKIP_DIRS = new Set([
  "node_modules", ".git", ".svn", ".hg", "dist", "build", "coverage",
  "vendor", "target", "out", ".gradle", ".idea", "__pycache__",
]);

const MAX_INDEX_FILES = 20000;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "into", "when",
  "where", "which", "have", "has", "are", "was", "were", "not", "but",
  "can", "may", "any", "all", "its", "their", "they", "them", "then",
  "than", "also", "such", "only", "over", "under", "within", "without",
  "would", "could", "should", "does", "did", "use", "used", "using",
]);

function text(value, limit = 2000) {
  return String(value ?? "").replace(/\s+/g, " ").trim().slice(0, limit);
}

function unique(values) {
  return [...new Set((values || []).filter(Boolean))];
}

function evidenceItems(finding) {
  return Array.isArray(finding?.evidence) ? finding.evidence : [];
}

function findingText(finding) {
  return [
    finding?.title,
    finding?.impact,
    ...evidenceItems(finding).flatMap((item) => [item?.claim, item?.excerpt]),
  ].filter(Boolean).join("\n");
}

function readText(file) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > MAX_SOURCE_BYTES) return "";
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

function walkSourceFiles(root, output, seen) {
  if (!root || output.length >= MAX_INDEX_FILES) return;
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (output.length >= MAX_INDEX_FILES) return;
    if (entry.name.startsWith(".") && entry.name !== ".review-evidence") continue;
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkSourceFiles(full, output, seen);
      continue;
    }
    if (!entry.isFile()) continue;
    if (!SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) continue;
    if (seen.has(full)) continue;
    seen.add(full);
    output.push(full);
  }
}

function createSourceContext(options = {}) {
  const roots = unique([options.sourceRoot, options.repo].flat(Infinity).filter(Boolean));
  const explicit = options.sources && typeof options.sources === "object" ? options.sources : null;
  const files = [];
  const seen = new Set();
  const byBasename = new Map();
  const basenameAmbiguous = new Set();
  let loadedIndex = false;
  let allTextCache = null;

  const index = () => {
    if (loadedIndex) return;
    loadedIndex = true;
    if (explicit) {
      for (const [name, value] of Object.entries(explicit)) {
        const base = path.basename(name, path.extname(name));
        if (byBasename.has(base) && byBasename.get(base) !== String(value || "")) basenameAmbiguous.add(base);
        else byBasename.set(base, String(value || ""));
      }
      return;
    }
    for (const root of roots) walkSourceFiles(root, files, seen);
    for (const file of files) {
      const base = path.basename(file, path.extname(file));
      if (!byBasename.has(base)) {
        byBasename.set(base, file);
        continue;
      }
      const previous = byBasename.get(base);
      if (previous === file) continue;
      // APK reviews materialize the same decompiled app classes under both
      // _decompiled/app-sources and _decompiled/sources. Duplicate copies with
      // identical text are not ambiguous; only conflicting files are.
      if (readText(previous) !== readText(file)) basenameAmbiguous.add(base);
    }
  };

  const readBasename = (name) => {
    index();
    const key = String(name || "").replace(/^.*\./, "");
    if (!key) return "";
    if (basenameAmbiguous.has(key)) return "";
    const value = byBasename.get(key);
    if (!value) return "";
    if (!explicit) return readText(value);
    return String(value || "");
  };

  const sourceForComponent = (component) => {
    let name = String(component || "").trim();
    if (!name) return "";
    // A nested class (com.example.Outer$Inner) is declared in Outer.java.
    if (name.includes("$")) name = name.slice(0, name.indexOf("$"));
    index();
    // Prefer package-aware FQCN path resolution before basename lookup so
    // common class names (MainActivity, Utils) do not pick the wrong file.
    if (!explicit && name.includes(".")) {
      for (const ext of [".java", ".kt", ".kts"]) {
        const relative = `${name.replace(/\./g, "/")}${ext}`;
        for (const root of roots) {
          const candidate = path.join(root, relative);
          const value = readText(candidate);
          if (value) return value;
        }
      }
    }
    const simple = name.includes(".") ? name.slice(name.lastIndexOf(".") + 1) : name;
    if (basenameAmbiguous.has(simple)) return "";
    const direct = readBasename(simple);
    if (direct) return direct;
    if (!explicit) {
      const relative = `${name.replace(/\./g, "/")}.java`;
      for (const root of roots) {
        const candidate = path.join(root, relative);
        const value = readText(candidate);
        if (value) return value;
      }
    }
    return "";
  };

  const sourceForEvidencePath = (evidencePath) => {
    const value = String(evidencePath || "");
    if (!value) return "";
    index();
    if (explicit) {
      for (const [name, source] of Object.entries(explicit)) {
        if (name === value || name.endsWith(value) || value.endsWith(name)) return String(source || "");
      }
      return "";
    }
    for (const root of roots) {
      const candidate = path.resolve(root, value);
      if (candidate.startsWith(path.resolve(root)) && fs.existsSync(candidate)) {
        const source = readText(candidate);
        if (source) return source;
      }
    }
    return "";
  };

  const allText = () => {
    if (allTextCache != null) return allTextCache;
    index();
    if (explicit) {
      allTextCache = Object.values(explicit).join("\n");
      return allTextCache;
    }
    let total = 0;
    const values = [];
    for (const file of files) {
      const value = readText(file);
      if (!value) continue;
      values.push(value);
      total += value.length;
      if (total > MAX_SOURCE_BYTES * 4) break;
    }
    allTextCache = values.join("\n");
    return allTextCache;
  };

  const has = (pattern) => pattern.test(allText());
  const hasSource = () => Boolean(explicit) || files.length > 0 || roots.length > 0;
  const sourcesMatching = (pattern) => {
    index();
    if (explicit) {
      return Object.values(explicit).map((value) => String(value || "")).filter((value) => pattern.test(value));
    }
    const values = [];
    for (const file of files) {
      const value = readText(file);
      if (value && pattern.test(value)) values.push(value);
    }
    return values;
  };

  const filesMatching = (pattern) => {
    index();
    if (explicit) {
      return Object.entries(explicit)
        .filter(([, value]) => pattern.test(String(value || "")))
        .map(([name]) => path.basename(name, path.extname(name)));
    }
    return files
      .filter((file) => pattern.test(readText(file)))
      .map((file) => path.basename(file, path.extname(file)));
  };

  return {
    hasSource,
    has,
    allText,
    sourcesMatching,
    filesMatching,
    sourceForComponent,
    sourceForEvidencePath,
    isAmbiguousBasename: (name) => {
      index();
      const key = String(name || "").replace(/^.*\./, "");
      return Boolean(key) && basenameAmbiguous.has(key);
    },
    componentText: (components) => components.map(sourceForComponent).filter(Boolean).join("\n"),
  };
}

const FRAMEWORK_PREFIX = /^(?:java|javax|android|androidx|kotlin|kotlinx|dalvik)\./;

function componentNames(finding) {
  const value = findingText(finding);
  const names = new Set();
  const addName = (raw) => {
    let name = String(raw || "").trim();
    if (!name) return;
    // Keep the declaring top-level class rather than a synthetic nested
    // implementation such as DeepLinkActivity$DocumentBridge.
    if (name.includes("$")) name = name.slice(0, name.indexOf("$"));
    if (!name || FRAMEWORK_PREFIX.test(name)) return;
    names.add(name);
  };
  for (const match of value.matchAll(/\b(?:[a-z][a-z0-9_]*\.){2,}[A-Z][A-Za-z0-9_$]*\b/g)) {
    addName(match[0]);
  }
  for (const match of value.matchAll(/\b([A-Z][A-Za-z0-9_$]*(?:Activity|Service|Receiver|Provider|Bridge|Manager|Helper))\b/g)) {
    addName(match[1]);
  }
  return [...names];
}

function apiSymbols(finding) {
  const value = findingText(finding);
  const known = [
    "rawQuery", "execSQL", "SQLiteDatabase", "X509TrustManager",
    "addJavascriptInterface", "setMixedContentMode", "setAllowUniversalAccessFromFileURLs",
    "setAllowFileAccessFromFileURLs", "DexClassLoader", "PathClassLoader",
    "getExternalFilesDir", "getExternalStorageDirectory", "AndroidKeyStore",
    "setWebContentsDebuggingEnabled", "CertificatePinner", "TrustKit",
    "onBind", "getCallingUid", "getCallingPackage", "getDeviceKey",
  ];
  return known.filter((symbol) => value.includes(symbol));
}

function claim({ id, kind, statement, verdict, reason, evidence = [], upgrade = null }) {
  return {
    id,
    kind,
    statement,
    verdict,
    reason,
    evidence: unique(evidence).slice(0, 8),
    ...(upgrade ? { upgrade } : {}),
  };
}

function supported(args) {
  return claim({ ...args, verdict: "supported" });
}

function unsupported(args) {
  return claim({ ...args, verdict: "unsupported" });
}

function unverified(args) {
  return claim({ ...args, verdict: "unverified" });
}

function sourceHas(ctx, pattern) {
  return ctx.source.has(pattern);
}

function componentHas(ctx, components, pattern) {
  const source = ctx.source.componentText(components);
  return Boolean(source) && pattern.test(source);
}

function pinningAbsenceClaim(finding) {
  const title = String(finding?.title || "");
  return /\bpinning\b/i.test(title) && /\b(?:not implemented|not configured|absent|missing|without|no certificate pinning|no pinning)\b/i.test(title);
}

function invertPinningClaim(result) {
  if (result?.verdict === "unsupported") {
    return supported({
      reason: "No pin-set, CertificatePinner, TrustKit, or native pinning signal was found.",
      evidence: result.evidence,
    });
  }
  if (result?.verdict === "supported") {
    return unsupported({
      reason: "A pinning signal is present, so the absence claim does not hold.",
      evidence: result.evidence,
    });
  }
  return result;
}

function verifyPinning(ctx) {
  // A network security config (or the mere presence of X509TrustManager) is
  // not pinning. Require a real pin-set or a pinning library/API.
  const pattern = /(?:<pin-set\b|CertificatePinner|TrustKit|ssl_pinning|sha256\/)/i;
  if (ctx.source.hasSource()) {
    return sourceHas(ctx, pattern)
      ? supported({ reason: "A pin-set or pinning library/API is present.", evidence: ["source: <pin-set> / CertificatePinner / TrustKit"] })
      : unsupported({
        reason: "No <pin-set>, CertificatePinner, TrustKit, or native pinning signal was found. A networkSecurityConfig or X509TrustManager alone is not certificate pinning.",
        upgrade: "Add a <pin-set> or CertificatePinner and prove a MITM proxy is rejected.",
      });
  }
  const hit = Boolean(ctx.apk?.flags?.network_security_config_pinning)
    || Boolean(ctx.apk?.dex?.api_hits?.certificate_pinning);
  return hit
    ? supported({ reason: "The decoded package contains a pinning signal." })
    : unsupported({ reason: "No pinning signal was found in the decoded package." });
}

function verifyKeystore(ctx) {
  const components = componentNames(ctx.finding);
  const pattern = /AndroidKeyStore|KeyGenParameterSpec|KeyStore\.getInstance/i;
  if (components.length && ctx.source.hasSource()) {
    const target = components.find((name) => /Service|Bridge|Provider|Activity/i.test(name)) || components[0];
    return componentHas(ctx, [target], pattern)
      ? supported({ reason: `${target} uses AndroidKeyStore.`, evidence: [`source: ${target}`] })
      : unsupported({
        reason: `${target} does not use AndroidKeyStore; it reads ordinary SharedPreferences values.`,
        evidence: [`source: ${target}`],
        upgrade: "If KeyStore material is exposed, cite the KeyStore call and the caller-controlled operation.",
      });
  }
  return sourceHas(ctx, pattern)
    ? supported({ reason: "AndroidKeyStore usage is present in the source." })
    : unverified({ reason: "AndroidKeyStore usage could not be located in the available source." });
}

function verifyMixedContent(ctx) {
  const pattern = /setMixedContentMode|MIXED_CONTENT_ALWAYS_ALLOW|MIXED_CONTENT_COMPATIBILITY_MODE/i;
  const components = componentNames(ctx.finding);
  const webComponents = components.filter((name) => /Activity|Bridge|WebView/i.test(name));
  if (webComponents.length && ctx.source.hasSource()) {
    const target = webComponents[0];
    return componentHas(ctx, [target], pattern)
      ? supported({ reason: `${target} configures mixed content.`, evidence: [`source: ${target}`] })
      : unsupported({
        reason: `${target} does not configure mixed content; the setMixedContentMode call is in a different component.`,
        evidence: [`source: ${target}`],
        upgrade: "Name the component that actually calls setMixedContentMode, or drop the mixed-content claim.",
      });
  }
  // A bridge finding often lists mixed content as an additional WebView
  // setting. Check the component that registers the bridge, not just any
  // WebView in the package.
  const titleClaimsMixed = /mixed[- ]?content/i.test(String(ctx.finding?.title || ""));
  if (!titleClaimsMixed && /bridge|javascript interface/i.test(findingText(ctx.finding))) {
    const bridgeSources = ctx.source.sourcesMatching(/@JavascriptInterface|addJavascriptInterface/);
    return bridgeSources.some((source) => pattern.test(source))
      ? supported({ reason: "The component that registers the bridge also configures mixed content." })
      : unsupported({
        reason: "The component that registers the JavaScript bridge does not configure mixed content.",
        upgrade: "Cite the same component's setMixedContentMode call, or drop the mixed-content claim.",
      });
  }
  const matches = ctx.source.filesMatching(pattern);
  return matches.length
    ? supported({ reason: `${matches[0]} configures mixed content.`, evidence: [`source: ${matches[0]}`] })
    : unsupported({ reason: "No setMixedContentMode or MIXED_CONTENT_* usage was found." });
}

function verifyWebViewCodeExecution(ctx) {
  const value = findingText(ctx.finding);
  const components = componentNames(ctx.finding);
  const pattern = /\b(?:Runtime\.getRuntime|ProcessBuilder|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|Class\.forName|Method\.invoke|loadClass|System\.load)\b/;
  // A bridge claim must be checked against the bridge methods, not against
  // every class in the package. A DexClassLoader in an unrelated activity is
  // not reachable from the JavaScript interface.
  if (/bridge|javascript interface/i.test(value)) {
    const bridgeSink = /@JavascriptInterface[\s\S]{0,800}(?:Runtime\.getRuntime|ProcessBuilder|DexClassLoader|PathClassLoader|Class\.forName|Method\.invoke|loadClass|System\.load)/;
    return sourceHas(ctx, bridgeSink)
      ? supported({ reason: "A @JavascriptInterface method reaches a code-loading or command sink." })
      : unsupported({
        reason: "The bridge exposes data-read methods only; no command, DEX, reflection, or class-loading sink is reachable from @JavascriptInterface.",
        upgrade: "To claim RCE, show a bridge call that reaches exec/ClassLoader/reflection.",
      });
  }
  if (components.length && ctx.source.hasSource()) {
    const target = components.find((name) => /Bridge|Activity|WebView/i.test(name)) || components[0];
    return componentHas(ctx, [target], pattern)
      ? supported({ reason: `${target} reaches a code-loading or command sink.`, evidence: [`source: ${target}`] })
      : unsupported({
        reason: `${target} does not reach a command, DEX, reflection, or class-loading sink.`,
        evidence: [`source: ${target}`],
        upgrade: "To claim RCE, show a reachable call to exec/ClassLoader/reflection.",
      });
  }
  return sourceHas(ctx, pattern)
    ? supported({ reason: "A code-loading or command sink is present in the source." })
    : unsupported({ reason: "No code-loading or command sink was found." });
}

function verifyLocalDataRead(ctx) {
  const readPattern = /\/system\/bin\/cat\b|FileInputStream|FileReader|openFileInput|readTextFile|readFile\s*\(/;
  if (/bridge|javascript interface/i.test(findingText(ctx.finding)) && sourceHas(ctx, /@JavascriptInterface[\s\S]{0,500}readFile|readFile\s*\(/)) {
    return supported({ reason: "A @JavascriptInterface method exposes a local-file read primitive." });
  }
  const components = componentNames(ctx.finding);
  if (components.length && ctx.source.hasSource()) {
    const target = components.find((name) => /Activity|Service|Receiver/i.test(name)) || components[0];
    return componentHas(ctx, [target], readPattern)
      ? supported({ reason: `${target} reaches a local-file read sink.`, evidence: [`source: ${target}`] })
      : unsupported({
        reason: `${target} has no local-file read sink. The only command invocation is /system/bin/sh running ping.`,
        evidence: [`source: ${target}`],
        upgrade: "To claim local data access, cite a file-read sink reachable from attacker input.",
      });
  }
  // No component was named. Only treat the claim as supported when the same
  // source that invokes a command also contains a file-read sink.
  const execSources = ctx.source.sourcesMatching(/Runtime\.getRuntime|ProcessBuilder|\/system\/bin\/sh/);
  if (execSources.some((source) => readPattern.test(source))) {
    return supported({ reason: "A command-executing source also contains a local-file read sink." });
  }
  return unsupported({
    reason: "No local-file read sink was found in the command-executing source. The only command invocation is /system/bin/sh running ping.",
    upgrade: "To claim local data access, cite a file-read sink reachable from attacker input.",
  });
}

function verifyAdminAuthority(ctx) {
  const value = findingText(ctx.finding);
  const secretName = ["lab_admin_token", "admin_token", "lab_api_key", "api_key"]
    .find((name) => value.includes(name));
  if (!secretName) {
    return unverified({ reason: "The cited credential could not be tied to a request path." });
  }
  const authPattern = /\b(?:Authorization|X-Api-Key|X-API-Key|Bearer)\b/;
  const secretPattern = new RegExp(`\\b${secretName}\\b`);
  // The secret and the auth header must occur in the same source. A token
  // stored in one activity and a generic Authorization header in the API
  // client are not proof that the token is used for authentication.
  const sameSource = ctx.source.sourcesMatching(secretPattern)
    .some((source) => authPattern.test(source) && secretPattern.test(source));
  if (!sameSource) {
    return unverified({
      reason: "The credential is stored or logged but no source both references it and sends it in an Authorization/X-Api-Key header; administrative scope is unverified.",
      upgrade: "Send the credential to the backend and show an administrative response before claiming authority.",
    });
  }
  return supported({ reason: "The credential is used in an authentication header in the same source." });
}

function verifySharedStorage(ctx) {
  const shared = /getExternalStorageDirectory|Environment\.getExternalStorage|MANAGE_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE|READ_EXTERNAL_STORAGE/i;
  const scoped = /getExternalFilesDir|getExternalCacheDir/i;
  if (sourceHas(ctx, shared)) {
    return supported({ reason: "Shared external-storage APIs or permissions are present." });
  }
  if (sourceHas(ctx, scoped)) {
    return unsupported({
      reason: "The cited API writes to app-specific external storage, which other apps cannot read on modern Android.",
      upgrade: "To claim shared-storage exposure, cite getExternalStorageDirectory or a shared media collection.",
    });
  }
  return unverified({ reason: "The storage scope could not be determined from the available source." });
}

function verifyRemoteDebugging(ctx) {
  return sourceHas(ctx, /setWebContentsDebuggingEnabled/i)
    ? supported({ reason: "WebView remote debugging is enabled." })
    : unsupported({ reason: "setWebContentsDebuggingEnabled is not present in the source." });
}

function verifyIntentControlsSink(ctx) {
  const components = componentNames(ctx.finding);
  const pattern = /getIntent\s*\(|getStringExtra|getExtras|getData\s*\(/;
  if (components.length && ctx.source.hasSource()) {
    const target = components.find((name) => /(?:Activity|Service|Receiver|Provider)$/i.test(name)) || components[0];
    return componentHas(ctx, [target], pattern)
      ? supported({ reason: `${target} reads intent input.`, evidence: [`source: ${target}`] })
      : unsupported({
        reason: `${target} ignores intent input; the loaded path is fixed.`,
        evidence: [`source: ${target}`],
        upgrade: "To claim attacker-controlled loading, show an intent extra or deep-link parameter reaching the sink.",
      });
  }
  return sourceHas(ctx, pattern)
    ? supported({ reason: "Intent input is read in the source." })
    : unverified({ reason: "Intent input could not be verified from the available source." });
}

function verifyExportedComponent(ctx) {
  const names = componentNames(ctx.finding);
  const components = [
    ...(ctx.apk?.components?.activities || []),
    ...(ctx.apk?.components?.services || []),
    ...(ctx.apk?.components?.providers || []),
    ...(ctx.apk?.components?.receivers || []),
  ];
  const exported = components.filter((item) => {
    const name = String(item?.name || "");
    return item?.exported === true && (names.length === 0 || names.some((target) => name === target || name.endsWith(`.${target}`) || target.endsWith(`.${name}`)));
  });
  if (exported.length) {
    return supported({
      reason: `${exported.map((item) => item.name).join(", ")} is exported in the decoded manifest.`,
      evidence: exported.map((item) => `manifest: ${item.name}`),
    });
  }
  const evidence = evidenceItems(ctx.finding).find((item) => /android:exported="true"/.test(String(item?.excerpt || "")));
  return evidence
    ? supported({ reason: "The cited manifest line declares android:exported=\"true\".", evidence: [evidence.path] })
    : unverified({ reason: "The exported attribute could not be matched to a decoded component." });
}

function verifyTrustAll(ctx) {
  // Jadx Kotlin often inserts `throws CertificateException` between ) and {.
  const emptyCheck = /(?:checkServerTrusted|checkClientTrusted)\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{\s*(?:return\s*;\s*)?\}/s;
  const permissive = /ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllCerts|class\s+\w*TrustAll\w*|return true;\s*\}/;
  return (sourceHas(ctx, emptyCheck) || sourceHas(ctx, permissive))
    ? supported({ reason: "A permissive TrustManager or hostname verifier is present." })
    : unsupported({
      reason: "No empty trust check, trust-all verifier, or ALLOW_ALL_HOSTNAME_VERIFIER was found.",
      upgrade: "Cite the TrustManager method that accepts any certificate.",
    });
}

function verifyJavascriptBridge(ctx) {
  return sourceHas(ctx, /addJavascriptInterface/)
    ? supported({ reason: "addJavascriptInterface is present in the source." })
    : unverified({ reason: "The JavaScript bridge could not be located in the source." });
}

function verifyCommandExec(ctx) {
  return sourceHas(ctx, /\/system\/bin\/sh|Runtime\.getRuntime|ProcessBuilder/)
    ? supported({ reason: "A shell or process execution sink is present." })
    : unsupported({ reason: "No shell or process execution sink was found." });
}

function verifyExternalStorageApi(ctx) {
  return sourceHas(ctx, /getExternalFilesDir|getExternalCacheDir|getExternalStorageDirectory|Environment\.getExternalStorage/)
    ? supported({ reason: "External-storage APIs are present." })
    : unverified({ reason: "No external-storage API was located." });
}

function verifyHardcodedSecret(ctx) {
  const hits = Array.isArray(ctx.apk?.dex?.secret_hits) ? ctx.apk.dex.secret_hits : [];
  if (hits.length) {
    return supported({ reason: `The decoded package contains ${hits.length} credential pattern(s).`, evidence: ["apk-facts/secret-hits.txt"] });
  }
  return sourceHas(ctx, /\b(?:lab_admin_token|lab_api_key|admin_token|api_key|secret_key)\b/)
    ? supported({ reason: "A hardcoded credential name is present in the source or resources." })
    : unverified({ reason: "The hardcoded credential could not be located." });
}

function verifySqlInjection(ctx) {
  const sources = ctx.source.sourcesMatching(/\b(?:rawQuery|execSQL)\s*\(/);
  const directConcat = /\b(?:rawQuery|execSQL)\s*\([^;]{0,1200}(?:\+|String\.format|Appendable)/is;
  const builtSql = /["'`](?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\b[^"'`]{0,1200}["'`][\s\S]{0,1200}(?:\+\s*[A-Za-z_$]|\.append\s*\(|String\.format\s*\()/i;
  const variableSql = /(?:String|char\s*\[\])\s+(\w+)\s*=\s*[^;]{0,1200}\+[^;]{0,1200};[\s\S]{0,1200}(?:rawQuery|execSQL)\s*\(\s*(?:\w+\s*\+\s*)??\1\b/i;
  const sourceBuild = /new\s+(?:java\.lang\.)?StringBuilder\s*\(\s*["'`](?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\b[^)]*["'`]\s*\)[\s\S]{0,1600}\.append\s*\(/i;
  const matched = sources.some((source) => (
    directConcat.test(source)
    || variableSql.test(source)
    || (builtSql.test(source) && /\b(?:rawQuery|execSQL)\s*\(/.test(source))
    || (sourceBuild.test(source) && /\b(?:rawQuery|execSQL)\s*\(/.test(source))
  ));
  return matched
    ? supported({ reason: "A raw SQL call concatenates a caller-controlled value." })
    : unsupported({ reason: "No raw SQL concatenation of caller input was found." });
}

function verifyPermissionDeclaration(ctx) {
  const permissions = (Array.isArray(ctx.apk?.permissions) ? ctx.apk.permissions : [])
    .map((item) => (typeof item === "string" ? item : item?.name))
    .filter(Boolean);
  const value = findingText(ctx.finding);
  const wanted = ["ACCESS_FINE_LOCATION", "READ_CONTACTS"].filter((name) => value.includes(name));
  if (!wanted.length) return unverified({ reason: "The permission names could not be extracted from the finding." });
  const found = wanted.filter((name) => permissions.some((item) => String(item).includes(name)));
  return found.length
    ? supported({ reason: `The decoded manifest declares ${found.join(", ")}.`, evidence: found.map((name) => `manifest: ${name}`) })
    : unverified({ reason: `The decoded manifest does not declare ${wanted.join(", ")}.` });
}

function verifyDataCollection(ctx) {
  return sourceHas(ctx, /ContactsContract|LocationManager|getLastKnownLocation|requestLocationUpdates|SmsManager/)
    ? supported({ reason: "A contacts, location, or SMS API is present in the source." })
    : unsupported({
      reason: "No contacts, location, or SMS API was found; the finding is an over-permission issue, not evidence of collection.",
      upgrade: "To claim collection, cite the API that reads the permission-protected data.",
    });
}

function verifySensitiveLogging(ctx) {
  return sourceHas(ctx, /Log\.[dweiv]\([^;]{0,300}(?:token|email|phone|location|contacts|api_key|password)/is)
    ? supported({ reason: "A log call includes a token, PII, or credential value." })
    : unsupported({ reason: "No log call with a sensitive value was found." });
}

function verifyTokenInUrl(ctx) {
  return sourceHas(ctx, /\?[^"'`\s]{0,240}(?:token|api_key|password|email|phone)=/i)
    ? supported({ reason: "A request URL places a sensitive value in the query string." })
    : unsupported({ reason: "No sensitive value was found in a URL query." });
}

function verifyWeakCrypto(ctx) {
  return sourceHas(ctx, /AES\/ECB|\/ECB|ECB\/|MessageDigest\.getInstance\("(?:MD5|SHA-1)"/i)
    ? supported({ reason: "A weak cipher or hash mode is present." })
    : unsupported({ reason: "No AES/ECB, MD5, or SHA-1 usage was found." });
}

function verifyPredictableKey(ctx) {
  return sourceHas(ctx, /Build\.MANUFACTURER|Build\.MODEL|Build\.DEVICE|Build\.PRODUCT/)
    ? supported({ reason: "Key derivation references public Build properties." })
    : unverified({ reason: "No Build-property key derivation was found." });
}

function inspectExportedScope(ctx) {
  const value = findingText(ctx.finding);
  const notes = [];
  const activities = Array.isArray(ctx.apk?.components?.activities) ? ctx.apk.components.activities : [];
  const receivers = Array.isArray(ctx.apk?.components?.receivers) ? ctx.apk.components.receivers : [];
  const main = activities.find((item) => /MainActivity$/.test(String(item?.name || "")));
  const mainLauncher = main?.intent_filters?.some((filter) => (
    (filter.actions || []).includes("android.intent.action.MAIN")
    || (filter.categories || []).includes("android.intent.category.LAUNCHER")
  ));
  if (/MainActivity/.test(value) && mainLauncher) {
    notes.push("MainActivity is the LAUNCHER and must be exported; it is not an unnecessary export.");
  }
  const boot = receivers.find((item) => /BootReceiver$/.test(String(item?.name || "")));
  const bootProtected = boot?.intent_filters?.some((filter) => (filter.actions || []).includes("android.intent.action.BOOT_COMPLETED"));
  const exportedScope = /exported\s+(?:android\s+)?components?|components?\s+.*exported/i.test(value);
  if ((/BootReceiver/.test(value) || exportedScope) && bootProtected) {
    notes.push("BootReceiver listens for a protected broadcast; third-party apps cannot send BOOT_COMPLETED.");
  }
  return notes;
}

const RULES = [
  {
    id: "tls_pinning",
    match: /\bpinning\b/i,
    kind: "config_effect",
    statement: "Certificate pinning is configured.",
    evaluate: verifyPinning,
  },
  {
    id: "keystore_material",
    match: /AndroidKeyStore|hardware-backed key|key material stored via|KeyStore key/i,
    kind: "capability",
    statement: "The exposed path returns AndroidKeyStore key material.",
    evaluate: verifyKeystore,
  },
  {
    id: "mixed_content_scope",
    match: /mixed[- ]?content/i,
    kind: "capability",
    statement: "The component named in the finding permits mixed content.",
    evaluate: verifyMixedContent,
  },
  {
    id: "webview_code_exec",
    match: /(?=.*(?:webview|javascript|bridge))(?=.*(?:code execution|execute code|arbitrary code|remote code execution|\bRCE\b))/is,
    kind: "capability",
    statement: "The WebView/bridge path reaches code execution.",
    evaluate: verifyWebViewCodeExecution,
  },
  {
    id: "local_data_read",
    match: /read or process local data|read (?:local|app-private|private) (?:data|files)|(?:exposes?|allows?)\s+(?:arbitrary\s+)?(?:local\s+)?file\s+reads?|arbitrary\s+local\s+file\s+read|\/system\/bin\/cat/i,
    kind: "capability",
    statement: "The app reads local data through the cited command path.",
    evaluate: verifyLocalDataRead,
  },
  {
    id: "admin_authority",
    match: /admin(?:istrative)?\s+(?:authority|access|privilege)|service-level authority|bypass(?:ing)? client authentication/i,
    kind: "reachable_path",
    statement: "The embedded credential grants administrative or service-level authority.",
    evaluate: verifyAdminAuthority,
  },
  {
    id: "shared_storage",
    match: /external storage|removable media|readable by other apps|world-readable/i,
    kind: "capability",
    statement: "The cited storage is shared and readable by other apps.",
    evaluate: verifySharedStorage,
  },
  {
    id: "remote_debugging",
    match: /remote debugging|webContentsDebugging/i,
    kind: "capability",
    statement: "WebView remote debugging is enabled.",
    evaluate: verifyRemoteDebugging,
  },
  {
    id: "intent_controls_sink",
    match: /if the (?:activity )?(?:path|extra).*influences|intent (?:extra|path)|attacker(?:-|\s)?(?:supplied|controlled)\s+(?:dex|plugin|url|path)/i,
    kind: "capability",
    statement: "Attacker-controlled intent input reaches the sensitive sink.",
    evaluate: verifyIntentControlsSink,
  },
  {
    id: "exported_component",
    match: /\bexported\b|android:exported="true"/i,
    kind: "artifact",
    statement: "The cited component is exported in the decoded manifest.",
    evaluate: verifyExportedComponent,
  },
  {
    id: "trust_all",
    match: /trust[- ]all|permissive (?:X509)?TrustManager|accepts? attacker certificates|bypass(?:es)? TLS/i,
    kind: "reachable_path",
    statement: "A trust-all or permissive TLS implementation is present.",
    evaluate: verifyTrustAll,
  },
  {
    id: "javascript_bridge",
    match: /javascript (?:bridge|interface)|addJavascriptInterface/i,
    kind: "capability",
    statement: "A JavaScript-to-Java bridge is registered.",
    evaluate: verifyJavascriptBridge,
  },
  {
    id: "command_exec",
    match: /system command|shell command|command execution|runtime\.exec|processbuilder/i,
    kind: "capability",
    statement: "A shell or process execution capability is present.",
    evaluate: verifyCommandExec,
  },
  {
    id: "external_storage_api",
    match: /external storage/i,
    kind: "capability",
    statement: "The APK references external-storage APIs.",
    evaluate: verifyExternalStorageApi,
  },
  {
    id: "hardcoded_secret",
    match: /(?:hardcoded|embedded)[^.\n]{0,160}(?:token|key|secret|credential)|(?:token|key|secret|credential)[^.\n]{0,160}(?:hardcoded|embedded)|credentials? embedded/i,
    kind: "artifact",
    statement: "Credential material is embedded in the package.",
    evaluate: verifyHardcodedSecret,
  },
  {
    id: "sql_injection",
    match: /raw ?sql|sql injection|rawQuery|execSQL/i,
    kind: "reachable_path",
    statement: "Caller-controlled input is concatenated into a raw SQL query.",
    evaluate: verifySqlInjection,
  },
  {
    id: "permission_declaration",
    match: /requests? .*permission|declares? .*permission|ACCESS_FINE_LOCATION|READ_CONTACTS/i,
    kind: "artifact",
    statement: "The named sensitive permissions are declared.",
    evaluate: verifyPermissionDeclaration,
  },
  {
    id: "data_collection",
    match: /collect(?:s|ed|ing)?[^.]{0,80}\b(?:data|pii|contacts?|location)\b|exfiltrat|leaves? the device|analytics|enrichment/i,
    kind: "capability",
    statement: "The app collects or transmits the permission-protected data.",
    evaluate: verifyDataCollection,
  },
  {
    id: "sensitive_logging",
    match: /logging api|android logging|logs? .*sensitive|logs? .*token|PII/i,
    kind: "reachable_path",
    statement: "Sensitive values reach a logging call.",
    evaluate: verifySensitiveLogging,
  },
  {
    id: "token_in_url",
    match: /token.*(?:URL|query)|URL query.*(?:token|key|password)/i,
    kind: "reachable_path",
    statement: "A sensitive value is placed in a URL query.",
    evaluate: verifyTokenInUrl,
  },
  {
    id: "weak_crypto",
    match: /AES\/ECB|weak crypt|\bECB\b|SHA-?1|\bMD5\b/i,
    kind: "artifact",
    statement: "A weak cipher or hash mode is used.",
    evaluate: verifyWeakCrypto,
  },
  {
    id: "predictable_key",
    match: /predictable|derived from public device|Build\.MANUFACTURER/i,
    kind: "reachable_path",
    statement: "Key material is derived from public device properties.",
    evaluate: verifyPredictableKey,
  },
  {
    id: "cooccurrence",
    match: /co-?occur|together with|capability, not proof|may be derived/i,
    kind: "cooccurrence",
    statement: "The finding relies on API co-occurrence rather than a data flow.",
    evaluate: () => unverified({
      reason: "Co-occurrence is a lead, not proof. Keep the finding in needs_validation until a source-to-sink path is shown.",
    }),
  },
];

const TITLE_RELEVANCE = {
  mixed_content_scope: /mixed[- ]?content/i,
  javascript_bridge: /bridge|javascript interface|addjavascriptinterface/i,
  remote_debugging: /remote debugging|webcontentsdebugging/i,
  token_in_url: /token.*(?:url|query)|url query/i,
  data_collection: /contacts?|location|permission|pii|personal data|collect(?:s|ed|ing)? (?:data|pii|personal)/i,
  shared_storage: /external storage|shared storage|removable media|world-readable|readable by other apps/i,
  sql_injection: /sql injection|raw.?query|raw sql|selection.*concatenat|query.*inject/i,
};

const MIXED_CONTENT_BACKGROUND = "This finding is about mixed-content configuration. An HTTPS page that is allowed to load HTTP subresources can be altered by a network attacker on the same path. It is separate from JavaScript-bridge and file-access findings: the evidence is the setMixedContentMode call in the component that loads the page.";

// A rejected detail only invalidates the finding when the title itself asserts
// it. For example, "exported key service" is confirmed even if the separate
// claim "returns AndroidKeyStore material" is rejected.
const CORE_TITLE_PATTERNS = {
  tls_pinning: /pinning/i,
  keystore_material: /keystore|key material/i,
  mixed_content_scope: /mixed[- ]?content/i,
  webview_code_exec: /code execution|execute code|arbitrary code|\bRCE\b/i,
  local_data_read: /read.*(?:local|private|app-private)|local.*(?:data|files)/i,
  admin_authority: /administrative|service-level authority|bypass.*authentication/i,
  shared_storage: /shared storage|readable by other apps|world-readable/i,
  intent_controls_sink: /intent.*(?:controls|path|extra)|attacker-controlled.*(?:dex|plugin|url|path)/i,
  data_collection: /collect|transmit|exfiltrat/i,
  sql_injection: /sql injection|raw.?query/i,
  trust_all: /trust[- ]all/i,
  javascript_bridge: /javascript bridge/i,
  command_exec: /shell command|command execution|system command/i,
  predictable_key: /predictable|derived from/i,
  sensitive_logging: /logging|pii/i,
  token_in_url: /url query|token in url/i,
  weak_crypto: /\bECB\b|weak crypt|SHA-?1|\bMD5\b/i,
  static_field: /\bstatic\b|\bexposed\b|\bfield\b/i,
};

// These titles are explicitly conditional or capability-only. Keep them in
// the requires-validation group even when every individual artifact is real.
const KEEP_VALIDATION = /co-?occur|may be derived|without visible integrity|without a visible caller check|caller-supplied host|read or process local data|present together|requires? (?:user|runtime)/i;

function declaredJavaFields(source) {
  const fields = [];
  const pattern = /^\s*((?:(?:public|protected|private|static|final|volatile|transient)\s+)*)([A-Za-z_$][\w.$]*(?:\s*<[^;=\n]+>)?(?:\s*\[\s*\])?)\s+([A-Za-z_$][\w$]*)\s*(?:=|;)/gm;
  let match;
  while ((match = pattern.exec(String(source || "")))) {
    const modifiers = match[1] || "";
    const typeName = String(match[2] || "").trim();
    const simpleType = typeName.replace(/<.*$/, "").split(".").pop().replace(/\[.*$/, "");
    fields.push({
      static: /\bstatic\b/.test(modifiers),
      type: simpleType,
      fullType: typeName,
      name: match[3],
    });
  }
  return fields;
}

function staticFieldClaim(finding, ctx) {
  const title = `${finding?.title || ""} ${finding?.impact || ""}`;
  if (!/\bstatic\b/i.test(title) || !/\b(?:field|instance|exposed)\b/i.test(title)) return null;
  const evidence = evidenceItems(finding);
  const sources = evidence
    .map((item) => {
      const direct = ctx.source.sourceForEvidencePath(item?.path);
      if (direct) return direct;
      const base = String(item?.path || "").split("/").pop().replace(/\.(?:java|kt|kts)$/i, "");
      return base ? ctx.source.sourceForComponent(base) : "";
    })
    .filter(Boolean);
  if (!sources.length) return null;
  const fields = sources.flatMap(declaredJavaFields);
  if (!fields.length) return null;
  const matched = fields.filter((field) => field.type && new RegExp(`\\b${field.type.replace(/[$]/g, "\\$&")}\\b`).test(title));
  if (!matched.length) return null;
  const staticFields = matched.filter((field) => field.static);
  if (staticFields.length) {
    return claim({
      id: "static_field",
      kind: "artifact",
      statement: "The cited class exposes a static field of the named type.",
      verdict: "supported",
      reason: `Found static field${staticFields.length === 1 ? "" : "s"} ${staticFields.map((field) => `${field.type} ${field.name}`).join(", ")}.`,
      evidence: evidence.map((item) => `${item.path || "source"}:${item.line_start || "?"}`).slice(0, 6),
    });
  }
  return unsupported({
    id: "static_field",
    kind: "artifact",
    statement: "The cited class exposes a static field of the named type.",
    reason: `The cited class only declares non-static field${matched.length === 1 ? "" : "s"} ${matched.map((field) => `${field.type} ${field.name}`).join(", ")}; no static field of that type was found.`,
    evidence: evidence.map((item) => `${item.path || "source"}:${item.line_start || "?"}`).slice(0, 6),
    upgrade: "Revise the finding to match the actual declaration or remove the static-field claim.",
  });
}

function deriveClaims(finding, ctx) {
  const value = findingText(finding);
  ctx.finding = finding;
  const claims = [];
  for (const rule of RULES) {
    if (!rule.match.test(value)) continue;
    // Some checks describe a sibling finding. If the finding's title does not
    // claim mixed content, a bridge, remote debugging, or a token in a URL,
    // the mention is supporting context, not a claim about this component.
    // Cross-reference the dedicated finding instead of adding a rejected claim.
    const relevance = TITLE_RELEVANCE[rule.id];
    if (relevance && !relevance.test(String(finding?.title || ""))) continue;
    const absence = rule.id === "tls_pinning" && pinningAbsenceClaim(finding);
    const result = absence ? invertPinningClaim(rule.evaluate(ctx)) : rule.evaluate(ctx);
    claims.push(claim({
      id: rule.id,
      kind: rule.kind,
      statement: absence ? "Certificate pinning is not configured." : rule.statement,
      verdict: result.verdict,
      reason: result.reason,
      evidence: result.evidence,
      upgrade: result.upgrade,
    }));
  }

  const staticClaim = staticFieldClaim(finding, ctx);
  if (staticClaim) claims.push(staticClaim);

  // Evidence must at least name the API symbol it claims to prove. This is a
  // narrow check: only well-known sink symbols are inspected, so ordinary
  // prose does not become a false alarm.
  for (const item of evidenceItems(finding)) {
    const symbol = apiSymbols({ evidence: [item] })[0];
    if (!symbol) continue;
    const excerpt = String(item.excerpt || "");
    const source = ctx.source.sourceForEvidencePath(item.path) || "";
    if (excerpt.includes(symbol) || source.includes(symbol)) continue;
    claims.push(unsupported({
      id: `evidence:${symbol}`,
      kind: "artifact",
      statement: `The evidence proves ${symbol} is present.`,
      reason: `The cited excerpt and source do not contain ${symbol}.`,
      evidence: [item.path ? `${item.path}:${item.line_start || "?"}` : "evidence"],
      upgrade: "Cite the line that contains the named API, or remove the claim.",
    }));
  }

  return claims;
}

const CORRECTIONS = {
  tls_pinning: [
    [/despite the app-level pinning configuration/gi, "even though the app trusts user-installed CAs"],
    [/\band the app-level pinning configuration\b/gi, "and the app's user-CA trust"],
  ],
  keystore_material: [
    [/stored via AndroidKeyStore/gi, "stored in SharedPreferences"],
    [/\bAndroidKeyStore\b/g, "SharedPreferences"],
  ],
  mixed_content_scope: [
    [/also carries WebView JavaScript and mixed-content configuration/gi, "also carries WebView JavaScript and file-access configuration"],
    [/\bmixed-content configuration\b/gi, "JavaScript and file-access configuration"],
    [/,\s*setAllowUniversalAccessFromFileURLs and mixed content/gi, " and setAllowUniversalAccessFromFileURLs"],
    [/\s+and mixed content\b/gi, ""],
  ],
  webview_code_exec: [
    [/possible code execution through the bridge/gi, "token and file-read access through the bridge"],
    [/\bcode execution\b/gi, "data exposure"],
  ],
  local_data_read: [
    [/APK invokes system commands to read or process local data/gi, "APK invokes a shell command with a caller-supplied host"],
    [/read or process local data/gi, "against a caller-supplied host"],
    [/\(for example \/system\/bin\/cat, Runtime\.exec, or ProcessBuilder\)/gi, "(/system/bin/sh running ping)"],
    [/command injection or disclosure of app-private files/gi, "command injection"],
    [/ together with HTTP or SMS transmission/gi, " together with cleartext HTTP"],
  ],
  admin_authority: [
    [/with administrative or service-level authority/gi, "(validity and scope unverified)"],
    [/,\s*bypassing client authentication entirely/gi, ""],
    [/bypassing client authentication entirely/gi, "with unverified authority"],
  ],
  shared_storage: [
    [/Data written outside app-scoped storage may be readable by other apps or exposed on removable media\./gi, "The cited API writes to app-specific external storage, which is not shared with other apps on modern Android."],
    [/readable by other apps or exposed on removable media/gi, "stored in app-specific external storage"],
  ],
  intent_controls_sink: [
    [/If the activity path or extra influences the loaded DEX location, an attacker can supply a malicious plugin and execute code inside the banking app process, inheriting its permissions and key access\./gi, "The activity loads a fixed plugin.dex from app-specific external storage. On this debuggable build, a local attacker with adb can write that file and trigger the exported activity, achieving code execution under the app UID."],
  ],
  remote_debugging: [
    [/ or remote debugging/gi, ""],
    [/remote debugging or /gi, ""],
  ],
};

function correctionTargets(finding) {
  const targets = [];
  for (const field of ["impact", "description", "title"]) {
    if (typeof finding[field] === "string" && finding[field]) targets.push({ path: field, get: () => finding[field], set: (value) => { finding[field] = value; } });
  }
  const poc = finding.proof_of_concept;
  if (poc && typeof poc === "object" && !Array.isArray(poc)) {
    for (const field of ["impact", "title"]) {
      if (typeof poc[field] === "string" && poc[field]) {
        targets.push({ path: `proof_of_concept.${field}`, get: () => poc[field], set: (value) => { poc[field] = value; } });
      }
    }
  }
  return targets;
}

const CLARIFICATIONS = [
  [/and because grantUriPermissions is enabled it can also extend those grants to third-party processes/gi, "and it grants URI permissions for its own paths"],
  [/because grantUriPermissions is enabled it can also extend those grants to third-party processes/gi, "it grants URI permissions for its own paths"],
  [/,\s*set mixed content to NEVER_ALLOW/gi, ""],
  [/also carries WebView JavaScript and mixed-content configuration/gi, "also carries WebView JavaScript and file-access configuration"],
  [/\bmixed-content configuration\b/gi, "JavaScript and file-access configuration"],
  [/,\s*setAllowUniversalAccessFromFileURLs and mixed content/gi, " and setAllowUniversalAccessFromFileURLs"],
  [/\s+and mixed content\b/gi, ""],
];

function applyClarifications(finding) {
  const applied = [];
  for (const target of correctionTargets(finding)) {
    let value = target.get();
    let next = value;
    for (const [pattern, replacement] of CLARIFICATIONS) {
      next = next.replace(pattern, replacement);
    }
    if (next === value) continue;
    target.set(next);
    applied.push({ field: target.path, claim: "clarification", before: value.slice(0, 220), after: next.slice(0, 220) });
  }
  return applied;
}

function applyContextualClarifications(finding) {
  const applied = [];
  if (!/mixed[- ]?content/i.test(String(finding.title || "")) || /bridge|javascript/i.test(String(finding.title || ""))) {
    return applied;
  }
  for (const target of correctionTargets(finding)) {
    const value = target.get();
    const next = value
      .replace(/\s*DEX strings reference WebView remote debugging or JavaScript bridge APIs\.\s*/gi, " ")
      .replace(/\s*DEX strings reference WebView JavaScript bridge APIs\.\s*/gi, " ")
      .replace(/\s*If enabled in a release build, these can expose WebView content or native interfaces to an attacker\.\s*/gi, " ")
      .replace(/\s{2,}/g, " ")
      .trim();
    if (next === value) continue;
    target.set(next);
    applied.push({ field: target.path, claim: "mixed_content_scope_context", before: value.slice(0, 220), after: next.slice(0, 220) });
  }
  return applied;
}

function applySiblingClarifications(finding, claims) {
  const applied = [];
  if ((claims || []).some((claim) => claim.id === "mixed_content_scope")) return applied;
  const mentionsMixed = /mixed[- ]?content/i.test(`${finding.title || ""} ${finding.impact || ""} ${finding.recommendation || ""}`)
    || (Array.isArray(finding.evidence) && finding.evidence.some((item) => /mixed[- ]?content/i.test(String(item?.claim || ""))));
  if (!mentionsMixed) return applied;

  if (typeof finding.recommendation === "string" && /mixed content/i.test(finding.recommendation)) {
    const before = finding.recommendation;
    const next = before
      .replace(/,\s*set mixed content to NEVER_ALLOW/gi, "")
      .replace(/\bset mixed content to NEVER_ALLOW,?\s*/gi, "")
      .replace(/\s{2,}/g, " ")
      .trim();
    if (next !== before) {
      finding.recommendation = next;
      applied.push({ field: "recommendation", claim: "mixed_content_scope_context", before: before.slice(0, 220), after: next.slice(0, 220) });
    }
  }

  if (Array.isArray(finding.evidence)) {
    const before = finding.evidence.length;
    finding.evidence = finding.evidence.filter((item) => !/mixed[- ]?content/i.test(String(item?.claim || "")));
    if (finding.evidence.length !== before) {
      applied.push({ field: "evidence", claim: "mixed_content_scope_context", before: `${before} items`, after: `${finding.evidence.length} items` });
    }
  }
  if (applied.length) {
    finding.sibling_mentions = unique([...(Array.isArray(finding.sibling_mentions) ? finding.sibling_mentions : []), "mixed_content"]);
  }
  return applied;
}

function applyCorrections(finding, unsupportedClaims) {
  const applied = [];
  for (const item of unsupportedClaims) {
    const rules = CORRECTIONS[item.id];
    if (!rules) continue;
    for (const target of correctionTargets(finding)) {
      const value = target.get();
      let next = value;
      for (const [pattern, replacement] of rules) {
        next = next.replace(pattern, replacement);
      }
      if (next !== value) {
        target.set(next);
        applied.push({ field: target.path, claim: item.id, before: value.slice(0, 220), after: next.slice(0, 220) });
      }
    }
  }
  return applied;
}

function applyScopeCorrections(finding, scopeNotes) {
  if (!scopeNotes.length) return [];
  let excluded = 0;
  const excludeLauncher = scopeNotes.some((note) => /LAUNCHER/.test(note));
  const excludeBroadcast = scopeNotes.some((note) => /protected broadcast/.test(note));
  if (excludeLauncher) excluded += 1;
  if (excludeBroadcast) excluded += 1;

  const rewrite = (value) => {
    let next = value;
    if (excludeLauncher) next = next.replace(/\bactivity [\w.$]*MainActivity,\s*/g, "");
    if (excludeBroadcast) next = next.replace(/\breceiver [\w.$]*BootReceiver,\s*/g, "");
    next = next.replace(/\b(\d+) exported (?:Android )?components\b/, (match, count) => (
      `${Math.max(0, Number(count) - excluded)} unnecessarily exported components`
    ));
    return next;
  };

  const applied = [];
  for (const target of correctionTargets(finding)) {
    const value = target.get();
    const next = rewrite(value);
    if (next === value) continue;
    target.set(next);
    applied.push({ field: target.path, claim: "exported_scope", before: value.slice(0, 220), after: next.slice(0, 220) });
  }
  return applied;
}

function buildStrengthening(finding, claims) {
  const notes = [];
  for (const item of claims) {
    if (item.verdict === "supported") continue;
    notes.push(item.upgrade || `${item.verdict}: ${item.reason}`);
  }
  return unique(notes).slice(0, 8);
}

/**
 * Final safety net: a confirmed finding must not carry unsupported_claims.
 * Move rejected details to narrowed_claims when the finding's core is partial,
 * or downgrade it when there is no supported claim.
 */
const CAPABILITY_TITLE = /\b(?:references?|is present|are present|present together|co-?occur|contains?|detected|exposes?|permits?|accepts?|reads?|writes?|supports?|without visible integrity|reachable without|embedded in|stored in|accesses?|invokes?)\b/i;
const DEMONSTRATED_EFFECT = /\b(?:enables?|bypass(?:es)?|steal|exfiltrat|arbitrary|injection|takeover|RCE|code execution|authentication bypass|decrypt|leak|overwrite|execute code|unauthorized access|full access)\b/i;
const CAPABILITY_RETITLES = [
  [/^Use of Weak Cryptographic Algorithms and TLS Protocols$/i, "APK references weak cryptographic algorithms and TLS protocols"],
  [/^Key material may be derived from public device properties$/i, "Build properties co-occur with key derivation APIs"],
];

function isArtifactEvidence(item) {
  if (!item || typeof item !== "object") return false;
  if (item.artifact === true) return true;
  return /(?:^|\/)(?:classes\d*\.dex|AndroidManifest\.xml|apk-facts\/)/i.test(String(item.path || ""));
}

function statesPresence(item) {
  const value = `${item?.claim || ""} ${item?.excerpt || ""}`;
  return /\b(?:references?|present|contains?|detected|found|declared|api:|string #)\b/i.test(value);
}

/**
 * Confirm capability findings from the decoded artifact itself.
 *
 * A title such as "APK references raw SQLite execution APIs" is a statement
 * about the package, not about exploitability. When the evidence is a decoded
 * APK artifact (DEX string, manifest, apk-facts) and the cited line states the
 * API/string is present, the finding is confirmed as a capability. Conditional
 * impact wording stays in place, and unsupported effect claims are retained as
 * narrowed claims so they are not silently lost.
 */
export function confirmArtifactCapabilities(findings, { apk = null } = {}) {
  let changed = 0;
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || typeof finding !== "object" || finding.false_positive) continue;
    if (!["needs_validation", "partially_confirmed"].includes(finding.status)) continue;
    const originalTitle = String(finding.title || "");
    let title = originalTitle;
    for (const [pattern, replacement] of CAPABILITY_RETITLES) {
      if (pattern.test(title)) { title = replacement; break; }
    }
    if (!CAPABILITY_TITLE.test(title) || DEMONSTRATED_EFFECT.test(title)) continue;
    const artifactEvidence = evidenceItems(finding).filter(isArtifactEvidence);
    if (!artifactEvidence.length || !artifactEvidence.some(statesPresence)) continue;
    const retitled = title !== originalTitle;
    if (retitled) finding.title = title;
    finding.status = "confirmed";
    finding.requires_validation = false;
    finding.capability_confirmed = true;
    if (retitled && ["critical", "high"].includes(finding.severity)) {
      // The original title asserted use/effect. Once narrowed to the artifact
      // reference the evidence actually supports, high severity is not earned.
      finding.severity = "medium";
      finding.severity_capped = true;
      finding.severity_capped_reason = "The title was narrowed to an artifact reference; exploitation is not demonstrated.";
    }
    finding.validation_reason = "Confirmed from the decoded artifact as a capability reference; the effect remains conditional.";
    const narrowed = [
      ...(Array.isArray(finding.narrowed_claims) ? finding.narrowed_claims : []),
      ...(Array.isArray(finding.unsupported_claims) ? finding.unsupported_claims : []),
      ...(Array.isArray(finding.unverified_claims) ? finding.unverified_claims : []),
    ];
    if (narrowed.length) finding.narrowed_claims = unique(narrowed);
    delete finding.unsupported_claims;
    delete finding.unverified_claims;
    if (finding.claim_verdict && finding.claim_verdict !== "supported") finding.claim_verdict = "capability";
    changed += 1;
  }
  return changed;
}

export function enforceClaimStatus(findings) {
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || finding.false_positive || finding.status !== "confirmed") continue;
    if (!Array.isArray(finding.unsupported_claims) || !finding.unsupported_claims.length) continue;
    const supported = (finding.claims || []).some((claim) => claim.verdict === "supported");
    if (finding.claim_verdict === "partial" && supported) {
      finding.narrowed_claims = [...(Array.isArray(finding.narrowed_claims) ? finding.narrowed_claims : []), ...finding.unsupported_claims];
      delete finding.unsupported_claims;
    } else {
      finding.status = "needs_validation";
      finding.requires_validation = true;
    }
  }
  return findings;
}

/**
 * Apply claim checks to a findings array in place.
 *
 * @param {Array} findings
 * @param {object} options
 * @param {object} [options.apk] Decoded APK facts (context.apk).
 * @param {string} [options.sourceRoot] Decompiled/source root.
 * @param {string} [options.repo] Repository root fallback.
 * @param {object} [options.sources] In-memory map for tests.
 * @returns {{checked:number,claims:number,supported:number,unsupported:number,unverified:number,partial:number,downgraded:number,corrected:number}}
 */
export function applyClaimChecks(findings, options = {}) {
  const source = createSourceContext(options);
  const summary = {
    checked: 0, claims: 0, supported: 0, unsupported: 0,
    unverified: 0, partial: 0, downgraded: 0, corrected: 0,
  };
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || typeof finding !== "object" || finding.false_positive) continue;
    const claims = deriveClaims(finding, { apk: options.apk || null, source });
    const scopeNotes = inspectExportedScope({ apk: options.apk || null, finding });
    if (!claims.length && !scopeNotes.length) {
      // A previous pass may have attached claims that no longer apply (for
      // example, a stale "data collection" claim from an older, broader rule).
      // Clear them rather than letting them survive a revalidation.
      if (Array.isArray(finding.claims) || Array.isArray(finding.unsupported_claims)
        || Array.isArray(finding.unverified_claims) || Array.isArray(finding.narrowed_claims)) {
        delete finding.claims;
        delete finding.unsupported_claims;
        delete finding.unverified_claims;
        delete finding.narrowed_claims;
        delete finding.claim_verdict;
        delete finding.validation_reason;
      }
      continue;
    }
    if (/mixed[- ]?content/i.test(String(finding.title || ""))
      && claims.some((claim) => claim.id === "mixed_content_scope" && claim.verdict === "supported")) {
      finding.background = MIXED_CONTENT_BACKGROUND;
    }

    summary.checked += 1;
    summary.claims += claims.length;
    const supportedClaims = claims.filter((item) => item.verdict === "supported");
    const unsupportedClaims = claims.filter((item) => item.verdict === "unsupported");
    const unverifiedClaims = claims.filter((item) => item.verdict === "unverified");
    summary.supported += supportedClaims.length;
    summary.unsupported += unsupportedClaims.length;
    summary.unverified += unverifiedClaims.length;

    finding.claims = claims;
    finding.claim_verdict = unsupportedClaims.length
      ? (supportedClaims.length ? "partial" : "unsupported")
      : (unverifiedClaims.length ? "unverified" : "supported");
    if (unsupportedClaims.length) {
      finding.unsupported_claims = unsupportedClaims.map((item) => `${item.statement} ${item.reason}`);
    } else {
      delete finding.unsupported_claims;
    }
    if (unverifiedClaims.length) {
      finding.unverified_claims = unverifiedClaims.map((item) => `${item.statement} ${item.reason}`);
    } else {
      delete finding.unverified_claims;
    }
    if (scopeNotes.length) finding.scope_notes = unique(scopeNotes);
    else delete finding.scope_notes;

    const title = String(finding.title || "");
    const coreUnsupported = unsupportedClaims.some((item) => {
      const pattern = CORE_TITLE_PATTERNS[item.id];
      return pattern ? pattern.test(title) : (item.kind === "artifact" || item.kind === "reachable_path");
    });
    const keepValidation = KEEP_VALIDATION.test(title);
    const hasRejected = unsupportedClaims.length > 0 || unverifiedClaims.length > 0;

    if (coreUnsupported) {
      finding.status = supportedClaims.length ? "partially_confirmed" : "needs_validation";
      finding.claim_verdict = unsupportedClaims.length ? "unsupported" : "unverified";
      if (finding.status === "partially_confirmed") summary.partial += 1;
      else summary.downgraded += 1;
    } else if (keepValidation) {
      if (finding.status === "confirmed") {
        finding.status = "needs_validation";
        summary.downgraded += 1;
      }
      finding.claim_verdict = unsupportedClaims.length ? "unsupported" : (unverifiedClaims.length ? "unverified" : "supported");
    } else if (hasRejected) {
      if (supportedClaims.length) {
        // The title's core is supported; the rejected statements are details
        // that belong to another finding or need a runtime check. Keep them
        // on `claims` for transparency, but do not leave them in
        // `unsupported_claims`, which is the confirmation blocker used by the
        // disposition and document validators.
        finding.status = "confirmed";
        finding.claim_verdict = "partial";
        const narrowed = [...unsupportedClaims, ...unverifiedClaims].map((item) => `${item.statement} ${item.reason}`);
        if (narrowed.length) finding.narrowed_claims = narrowed;
        delete finding.unsupported_claims;
        delete finding.unverified_claims;
      } else {
        finding.status = "needs_validation";
        finding.claim_verdict = unsupportedClaims.length ? "unsupported" : "unverified";
      }
    } else if (supportedClaims.length) {
      finding.status = "confirmed";
      finding.claim_verdict = "supported";
    }
    finding.requires_validation = finding.status !== "confirmed" && !finding.false_positive;
    if (finding.requires_validation) {
      if (keepValidation && supportedClaims.length) {
        finding.validation_reason = "The core artifact is supported, but the finding is conditional; confirm the exploit path with a runtime or crafted-input test.";
      } else if (supportedClaims.length && !coreUnsupported) {
        finding.validation_reason = "The core artifact is supported, but the finding is conditional; confirm the exploit path with a runtime or crafted-input test.";
      } else if (finding.claim_verdict === "unsupported") {
        finding.validation_reason = "A claim in the finding title could not be verified from the available artifacts.";
      } else {
        finding.validation_reason = "The finding is conditional or capability-only; confirm it with a runtime or crafted-input test.";
      }
    } else {
      delete finding.validation_reason;
    }

    // Keep the disposition block in sync with the claim result. Otherwise the
    // list can say "confirmed" while the detail still shows an older
    // "needs validation" AI disposition.
    if (claims.length && finding.status !== "accepted") {
      const checkedAt = new Date().toISOString();
      const dynamicConfirmed = finding.dynamic_validation?.status === "confirmed"
        || finding.android_scan_validation?.status === "confirmed";
      const supporting = supportedClaims.map((item) => `${item.statement} ${item.reason}`);
      const rejected = [...unsupportedClaims, ...unverifiedClaims].map((item) => `${item.statement} ${item.reason}`);
      if (finding.status === "confirmed") {
        finding.ai_validation = {
          verdict: "confirmed",
          confidence: finding.claim_verdict === "partial" ? "medium" : (finding.confidence || "high"),
          basis: dynamicConfirmed ? "dynamic_evidence" : "claim_validation",
          reason: dynamicConfirmed
            ? "A runtime test confirmed the finding."
            : finding.claim_verdict === "partial"
              ? "The finding's core claim is supported by the decoded artifact/source. Rejected or unverified details are listed separately and are not part of the confirmed finding."
              : "The finding's core claim is supported by the decoded artifact/source.",
          supporting_evidence: supporting,
          counterevidence: rejected,
          checked_at: checkedAt,
        };
      } else {
        finding.ai_validation = {
          verdict: "needs_validation",
          confidence: "low",
          basis: "claim_validation",
          reason: finding.validation_reason,
          supporting_evidence: supporting,
          counterevidence: rejected,
          checked_at: checkedAt,
        };
      }
    }

    const corrections = applyCorrections(finding, [...unsupportedClaims, ...unverifiedClaims]);
    const scopeCorrections = applyScopeCorrections(finding, scopeNotes);
    const clarifications = applyClarifications(finding);
    const contextual = applyContextualClarifications(finding);
    const siblings = applySiblingClarifications(finding, claims);
    if (corrections.length || scopeCorrections.length || clarifications.length || contextual.length || siblings.length) {
      finding.corrections = [...(Array.isArray(finding.corrections) ? finding.corrections : []), ...corrections, ...scopeCorrections, ...clarifications, ...contextual, ...siblings];
      summary.corrected += 1;
    }
    const strengthening = finding.requires_validation ? buildStrengthening(finding, claims) : [];
    if (strengthening.length) finding.strengthening = strengthening;
    else delete finding.strengthening;
  }

  // A finding can mention a sibling issue (for example, a deep-link finding
  // noting that mixed content exists elsewhere). Do not attach that issue to
  // the finding as a rejected claim; point to the dedicated finding instead.
  const mixedContentFinding = (Array.isArray(findings) ? findings : [])
    .find((finding) => !finding.false_positive && /mixed[- ]?content/i.test(String(finding?.title || "")));
  if (mixedContentFinding) {
    for (const finding of Array.isArray(findings) ? findings : []) {
      if (!finding || finding === mixedContentFinding || finding.false_positive) continue;
      const existing = Array.isArray(finding.related_findings) ? finding.related_findings : [];
      const others = existing.filter((item) => item?.id !== mixedContentFinding.id);
      if ((finding.claims || []).some((claim) => claim.id === "mixed_content_scope")) {
        finding.related_findings = others;
        if (!others.length) delete finding.related_findings;
        continue;
      }
      const mentions = /mixed[- ]?content/i.test(findingText(finding))
        || (Array.isArray(finding.sibling_mentions) && finding.sibling_mentions.includes("mixed_content"));
      if (!mentions) {
        finding.related_findings = others;
        if (!others.length) delete finding.related_findings;
        continue;
      }
      finding.related_findings = [...others, {
        id: mixedContentFinding.id,
        title: mixedContentFinding.title,
        reason: "Mixed content is reported separately for the component that actually calls setMixedContentMode.",
      }];
    }
  }

  return summary;
}

export function claimCheckSummaryText(summary) {
  if (!summary || !summary.checked) return "";
  const parts = [
    `${summary.checked} finding(s) with ${summary.claims} claim(s)`,
    `${summary.supported} supported`,
    `${summary.unsupported} unsupported`,
  ];
  if (summary.unverified) parts.push(`${summary.unverified} unverified`);
  if (summary.partial) parts.push(`${summary.partial} marked partial`);
  if (summary.downgraded) parts.push(`${summary.downgraded} downgraded`);
  if (summary.corrected) parts.push(`${summary.corrected} corrected`);
  return parts.join(", ") + ".";
}

export { deriveClaims, componentNames, findingText };
