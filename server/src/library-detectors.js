import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { paths, workspaceDir } from "./config.js";
import { databaseEnabled, querySync, safeJsonStringify } from "./db/index.js";

// The detector pipeline turns a validated library class into a declarative,
// deterministic check. A detector is never executable code: it is one of a
// small set of closed predicates (manifest component, manifest flag, source
// regex). Validated classes are evaluated and activated automatically in the
// background after completed scans; only active detectors emit findings.

const MAX_FILES = 3000;
const MAX_BYTES = 60_000_000;
const MAX_MATCHES = 20;

function clean(value, max = 300) {
  return String(value ?? "").trim().slice(0, max);
}

function componentName(text) {
  return /([A-Z][A-Za-z0-9_$]*(?:Activity|Service|Provider|Receiver))/.exec(String(text || ""))?.[1] || null;
}

function componentTag(text) {
  return /\b(activity|service|provider|receiver)\b/i.exec(String(text || ""))?.[1]?.toLowerCase() || null;
}

const JAVA_KOTLIN = ["**/*.java", "**/*.kt"];
const WEB_SOURCE = ["**/*.js", "**/*.jsx", "**/*.ts", "**/*.tsx", "**/*.py", "**/*.go", "**/*.rb", "**/*.php", "**/*.java", "**/*.kt"];

// Only templates that can be expressed safely as data. Anything else stays
// manual. Prefer narrow positive matches over "absence" checks.
export function templateForClass(cls) {
  const family = String(cls?.family || "");
  const title = String(cls?.title || "");
  if (family === "android.exported_component") {
    // Only promote a specific component. A generic "all exported components"
    // detector duplicates the per-component deterministic checks and produces
    // one broad finding the report should not carry.
    const component = componentName(title);
    if (!component) return null;
    return {
      kind: "manifest_component",
      tag: componentTag(title),
      component,
      exported: true,
      requireNoPermission: true,
    };
  }
  if (family === "android.deep_link") {
    const component = componentName(title);
    if (!component) return null;
    return { kind: "manifest_component", tag: "activity", component, exported: true, requireNoPermission: true, requireDeepLink: true };
  }
  if (family === "android.debuggable") return { kind: "manifest_flag", attribute: "debuggable", value: "true" };
  if (family === "android.backup") return { kind: "manifest_flag", attribute: "allowBackup", value: "true" };
  if (family === "network.cleartext") return { kind: "manifest_flag", attribute: "usesCleartextTraffic", value: "true" };
  if (family === "android.webview") {
    return {
      kind: "regex",
      pattern: "addJavascriptInterface|setAllowUniversalAccessFromFileURLs|setAllowFileAccess\\(\\s*true\\)|setAllowContentAccess\\(\\s*true\\)",
      flags: "i",
      globs: JAVA_KOTLIN,
    };
  }
  if (family === "android.dynamic_code") return { kind: "regex", pattern: "DexClassLoader|PathClassLoader|InMemoryDexClassLoader", flags: "", globs: JAVA_KOTLIN };
  if (family === "android.shell") return { kind: "regex", pattern: "Runtime\\.getRuntime\\(\\)\\.exec|ProcessBuilder", flags: "", globs: JAVA_KOTLIN };
  if (family === "storage.sql") return { kind: "regex", pattern: "rawQuery|execSQL", flags: "", globs: JAVA_KOTLIN };
  if (family === "android.temp_files") return { kind: "regex", pattern: "getCacheDir|createTempFile|MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE", flags: "", globs: JAVA_KOTLIN };
  if (family === "android.external_storage") return { kind: "regex", pattern: "getExternalStorage|Environment\\.getExternalStorageDirectory", flags: "", globs: JAVA_KOTLIN };
  if (family === "privacy.logging") return { kind: "regex", pattern: "Log\\.[dviwe]\\(", flags: "", globs: JAVA_KOTLIN };
  if (family === "tls.trust_all") {
    return {
      kind: "regex",
      pattern: "X509TrustManager|HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllCerts|checkServerTrusted\\([^)]*\\)\\s*\\{\\s*\\}",
      flags: "i",
      globs: [...JAVA_KOTLIN, "**/*.js", "**/*.ts"],
    };
  }
  if (family === "android.entitlement") return { kind: "regex", pattern: "isProUnlocked|LicenseManager", flags: "", globs: JAVA_KOTLIN };
  if (family === "network.loopback") return { kind: "regex", pattern: "\\b10\\.0\\.2\\.2\\b|127\\.0\\.0\\.1|localhost", flags: "", globs: [...JAVA_KOTLIN, "**/*.xml"] };
  if (family === "config.debug") {
    return {
      kind: "regex",
      pattern: "app\\.debug\\s*=\\s*true|DEBUG\\s*=\\s*True|NODE_ENV\\s*=\\s*['\"]development['\"]|phpinfo\\s*\\(",
      flags: "i",
      globs: WEB_SOURCE,
    };
  }
  if (family === "web.cors") {
    return {
      kind: "regex",
      pattern: "Access-Control-Allow-Origin['\"\\s:,=]+\\*|cors\\(\\s*\\{\\s*origin:\\s*true|origin:\\s*['\"]\\*",
      flags: "i",
      globs: WEB_SOURCE,
    };
  }
  if (family === "secrets.hardcoded") {
    // Only when the title points at a concrete credential shape — broad
    // "API key" classes stay manual to avoid noisy proposals.
    if (/private key|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY/i.test(title)) {
      return { kind: "regex", pattern: "BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY", flags: "", globs: ["**/*"] };
    }
    if (/aws|AKIA/i.test(title)) {
      return { kind: "regex", pattern: "AKIA[0-9A-Z]{16}", flags: "", globs: WEB_SOURCE };
    }
    return null;
  }
  if (family === "crypto.weak") {
    if (/AES\s*\/?\s*ECB/i.test(title)) return { kind: "regex", pattern: "AES/ECB", flags: "", globs: JAVA_KOTLIN };
    if (/md5/i.test(title)) return { kind: "regex", pattern: "MessageDigest\\.getInstance\\(\\s*\"MD5\"|hashlib\\.md5|crypto\\.createHash\\(\\s*['\"]md5['\"]", flags: "i", globs: [...JAVA_KOTLIN, ...WEB_SOURCE] };
    if (/sha-?1/i.test(title)) return { kind: "regex", pattern: "MessageDigest\\.getInstance\\(\\s*\"SHA-?1\"|hashlib\\.sha1|createHash\\(\\s*['\"]sha1['\"]", flags: "i", globs: [...JAVA_KOTLIN, ...WEB_SOURCE] };
    if (/\bdes\b|3des|triple.?des|rc4/i.test(title)) return { kind: "regex", pattern: "DESede|\"DES\"|'DES'|RC4|TripleDES", flags: "i", globs: [...JAVA_KOTLIN, ...WEB_SOURCE] };
    if (/random/i.test(title)) return { kind: "regex", pattern: "Math\\.random|java\\.util\\.Random", flags: "", globs: JAVA_KOTLIN };
    return null;
  }
  return null;
}

function globToRegExp(glob) {
  const escaped = String(glob).replace(/[.+^${}()|[\]\\]/g, "\\$&");
  const body = escaped
    .replace(/\*\*\//g, "\u0000")
    .replace(/\*\*/g, ".*")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, ".")
    .replace(/\u0000/g, "(?:.*/)?");
  return new RegExp(`^${body}$`, "i");
}

function sourceFiles(root) {
  const files = [];
  if (!root || !fs.existsSync(root)) return files;
  const stack = [root];
  let bytes = 0;
  while (stack.length && files.length < MAX_FILES && bytes < MAX_BYTES) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!["node_modules", ".git", "build", "dist", "__MACOSX", ".gradle"].includes(entry.name)) stack.push(full);
        continue;
      }
      if (!/\.(java|kt|kts|xml|smali|js|jsx|ts|tsx|py|go|rb|php|cs|swift|m|mm|c|cc|cpp|h|hpp|json|ya?ml)$/i.test(entry.name)) continue;
      try {
        const stat = fs.statSync(full);
        if (stat.size > 300_000) continue;
        bytes += stat.size;
        files.push(full);
      } catch {
        // skip unreadable
      }
    }
  }
  return files;
}

function lineAt(text, index) {
  return text.slice(0, index).split("\n").length;
}

function manifestLine(manifestXml, needle) {
  if (!manifestXml || !needle) return null;
  const lines = String(manifestXml).split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return { line: i + 1, excerpt: lines[i].trim().slice(0, 300) };
  }
  return null;
}

const COMPONENT_KEYS = { activity: "activities", service: "services", receiver: "receivers", provider: "providers" };

function componentList(apk, tag) {
  const components = apk?.components || {};
  const groups = tag
    ? [[tag, components[COMPONENT_KEYS[tag]] || components[`${tag}s`] || []]]
    : [["activity", components.activities || []], ["service", components.services || []], ["receiver", components.receivers || []], ["provider", components.providers || []]];
  return groups.flatMap(([name, list]) => (Array.isArray(list) ? list.map((item) => ({ tag: name, item })) : []));
}

export function evaluateDetector(spec, { apk = null, manifestXml = null, sourceRoot = null, repo = null } = {}) {
  const matches = [];
  if (!spec || typeof spec !== "object") return matches;
  if (spec.kind === "manifest_component") {
    for (const { tag, item } of componentList(apk, spec.tag)) {
      if (spec.component) {
        const wanted = String(spec.component).toLowerCase();
        const name = String(item?.name || "").toLowerCase();
        if (name !== wanted && !name.endsWith(`.${wanted}`)) continue;
      }
      if (spec.exported === true && item?.exported !== true) continue;
      if (spec.requireNoPermission && item?.permission) continue;
      if (spec.requireDeepLink && !(Array.isArray(item?.intent_filters) && item.intent_filters.some((filter) => filter?.deep_link))) continue;
      const located = manifestLine(manifestXml, item?.name);
      matches.push({
        path: "AndroidManifest.xml",
        line: located?.line || null,
        excerpt: located?.excerpt || `<${tag} android:name="${item?.name || ""}" android:exported="true" />`,
        label: item?.name || tag,
      });
      if (matches.length >= MAX_MATCHES) break;
    }
    return matches;
  }
  if (spec.kind === "manifest_flag") {
    const attribute = clean(spec.attribute, 60);
    const value = clean(spec.value, 60);
    if (!attribute || !manifestXml) return matches;
    const re = new RegExp(`android:${attribute.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*=\\s*"${value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`, "i");
    const found = re.exec(String(manifestXml));
    if (found) {
      matches.push({
        path: "AndroidManifest.xml",
        line: lineAt(String(manifestXml), found.index),
        excerpt: String(manifestXml).split(/\r?\n/)[lineAt(String(manifestXml), found.index) - 1]?.trim().slice(0, 300) || `android:${attribute}="${value}"`,
        label: `${attribute}=${value}`,
      });
    }
    return matches;
  }
  if (spec.kind === "regex") {
    let pattern;
    try {
      pattern = new RegExp(String(spec.pattern || ""), `${String(spec.flags || "").includes("i") ? "i" : ""}g`);
    } catch {
      return matches;
    }
    if (!String(spec.pattern || "").trim()) return matches;
    const globs = Array.isArray(spec.globs) && spec.globs.length ? spec.globs.map(globToRegExp) : null;
    for (const file of sourceFiles(sourceRoot || repo)) {
      const relative = path.relative(sourceRoot || repo, file).split(path.sep).join("/");
      if (globs && !globs.some((glob) => glob.test(relative))) continue;
      let text;
      try {
        text = fs.readFileSync(file, "utf8");
      } catch {
        continue;
      }
      pattern.lastIndex = 0;
      const found = pattern.exec(text);
      if (!found) continue;
      const line = lineAt(text, found.index);
      matches.push({
        path: relative,
        line,
        excerpt: text.split(/\r?\n/)[line - 1]?.trim().slice(0, 300) || found[0].slice(0, 300),
        label: found[0].slice(0, 120),
      });
      if (matches.length >= MAX_MATCHES) break;
    }
    return matches;
  }
  return matches;
}

export function detectorAutoActivation({ matches = 0, known = 0 } = {}) {
  return Number(matches) > 0 && Number(known) > 0;
}

function canonicalValue(value) {
  if (Array.isArray(value)) return value.map(canonicalValue);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonicalValue(value[key])]));
  }
  return value;
}

function specSignature(value) {
  return JSON.stringify(canonicalValue(value || {}));
}

function evaluateDetectorAcrossReviews(detector) {
  const spec = detector.spec || {};
  const root = paths.reviews;
  const reviewIds = querySync(
    "SELECT DISTINCT review_id FROM finding_library_occurrences WHERE library_id = $1 ORDER BY review_id",
    [detector.library_id],
  ).rows.map((row) => String(row.review_id || "")).filter(Boolean);
  let known = 0;
  let novel = 0;
  for (const reviewId of reviewIds) {
    const reviewDir = path.join(root, reviewId);
    let context = null;
    try {
      context = JSON.parse(fs.readFileSync(path.join(reviewDir, "context.json"), "utf8"));
    } catch {
      context = null;
    }
    if (!context) continue;
    const manifestXml = context?.apk?.manifest_xml
      || (() => {
        try {
          return fs.readFileSync(path.join(reviewDir, "_apktool", "AndroidManifest.xml"), "utf8");
        } catch {
          return null;
        }
      })();
    const apkReview = Boolean(context?.apk);
    const decompiled = path.join(reviewDir, "_decompiled", "sources");
    const appSources = path.join(reviewDir, "_decompiled", "app-sources");
    const workspace = workspaceDir(reviewId);
    const workspaceRepo = path.join(workspace, "repo");
    const sourceRoot = apkReview
      ? (fs.existsSync(decompiled) ? decompiled : (fs.existsSync(appSources) ? appSources : null))
      : (fs.existsSync(workspaceRepo) ? workspaceRepo : (fs.existsSync(workspace) ? workspace : null));
    const matches = evaluateDetector(spec, {
      apk: context.apk || null,
      manifestXml,
      sourceRoot,
      repo: null,
    });
    if (matches.length) known += 1;
    else novel += 1;
  }
  const agreement = known + novel ? Math.round((known / (known + novel)) * 1000) / 10 : 0;
  return { reviews: reviewIds.length, matches: known, known, novel, agreement };
}

/**
 * Keep the automatic check table in step with validated Library classes.
 * Safe templates are evaluated against existing reviews and activated when
 * they reproduce known classes; classes that lose validation are retired.
 */
export function autoSyncLibraryDetector(libraryId) {
  if (!databaseEnabled() || !libraryId) return null;
  try {
    const cls = querySync("SELECT * FROM finding_library WHERE id = $1", [libraryId]).rows[0];
    const active = querySync(
      "SELECT * FROM finding_library_detectors WHERE library_id = $1 AND status <> 'retired' ORDER BY created_at DESC LIMIT 1",
      [libraryId],
    ).rows[0];
    const previous = active || querySync(
      "SELECT * FROM finding_library_detectors WHERE library_id = $1 ORDER BY created_at DESC LIMIT 1",
      [libraryId],
    ).rows[0];
    const spec = cls?.status === "validated" ? templateForClass(cls) : null;
    if (!cls || !spec) {
      if (active) {
        return querySync(
          "UPDATE finding_library_detectors SET status = 'retired', updated_at = now() WHERE id = $1 RETURNING *",
          [active.id],
        ).rows[0];
      }
      return null;
    }
    const specText = safeJsonStringify(spec);
    const sameShape = active
      && specSignature(active.spec) === specSignature(spec)
      && active.title === cls.title
      && active.severity === (cls.severity || "medium");
    if (sameShape && active.status === "active") return active;
    if (sameShape && active.status === "shadow"
      && !detectorAutoActivation({ matches: active.matches, known: active.known })
      && Number(active.reviews) >= Number(cls.reviews_count || 0)) {
      return active;
    }
    const stats = evaluateDetectorAcrossReviews({ library_id: libraryId, spec });
    const status = detectorAutoActivation(stats) ? "active" : "shadow";
    if (previous) {
      return querySync(
        `UPDATE finding_library_detectors
            SET org_id = $2, kind = $3, spec = $4::jsonb, title = $5, severity = $6,
                status = $7, matches = $8, reviews = $9, known = $10, novel = $11, agreement = $12,
                last_shadow_at = now(),
                approved_at = CASE WHEN $7 = 'active' THEN now() ELSE NULL END,
                approved_by = CASE WHEN $7 = 'active' THEN 'automatic' ELSE NULL END,
                updated_at = now()
          WHERE id = $1
          RETURNING *`,
        [
          previous.id,
          cls.org_id || "",
          spec.kind,
          specText,
          cls.title,
          cls.severity || "medium",
          status,
          stats.matches,
          stats.reviews,
          stats.known,
          stats.novel,
          stats.agreement,
        ],
      ).rows[0];
    }
    return querySync(
      `INSERT INTO finding_library_detectors
         (id, org_id, library_id, kind, spec, title, severity, status, matches, reviews, known, novel, agreement,
          last_shadow_at, approved_at, approved_by)
       VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13,now(),
               CASE WHEN $8 = 'active' THEN now() ELSE NULL END,
               CASE WHEN $8 = 'active' THEN 'automatic' ELSE NULL END)
       RETURNING *`,
      [
        crypto.randomUUID(),
        cls.org_id || "",
        libraryId,
        spec.kind,
        specText,
        cls.title,
        cls.severity || "medium",
        status,
        stats.matches,
        stats.reviews,
        stats.known,
        stats.novel,
        stats.agreement,
      ],
    ).rows[0];
  } catch {
    return null;
  }
}

export function autoSyncValidatedDetectors() {
  if (!databaseEnabled()) return { synced: 0, active: 0, retired: 0 };
  let synced = 0;
  let active = 0;
  for (const row of querySync("SELECT id FROM finding_library WHERE status = 'validated'").rows) {
    const detector = autoSyncLibraryDetector(row.id);
    if (!detector) continue;
    synced += 1;
    if (detector.status === "active") active += 1;
  }
  const stale = querySync(
    `SELECT d.id FROM finding_library_detectors d
       LEFT JOIN finding_library l ON l.id = d.library_id
      WHERE d.status <> 'retired' AND (l.id IS NULL OR l.status <> 'validated')`,
  ).rows;
  for (const row of stale) {
    querySync("UPDATE finding_library_detectors SET status = 'retired', updated_at = now() WHERE id = $1", [row.id]);
  }
  return { synced, active, retired: stale.length };
}

export function activeDetectorCoverage() {
  if (!databaseEnabled()) return [];
  return querySync(
    `SELECT l.title, l.owasp_category, d.severity
       FROM finding_library_detectors d JOIN finding_library l ON l.id = d.library_id
      WHERE d.status = 'active'
      ORDER BY d.updated_at DESC
      LIMIT 100`,
  ).rows;
}

export function activeDetectorFindings({ context = {}, repo = null, reviewDir = null, orgId = null } = {}) {
  if (!databaseEnabled()) return [];
  const params = [];
  let clause = "d.status = 'active'";
  if (orgId) {
    params.push(orgId);
    clause += ` AND d.org_id = $${params.length}`;
  }
  const detectors = querySync(
    `SELECT d.*, l.title AS class_title, l.severity AS class_severity,
            l.description AS class_description, l.impact AS class_impact,
            l.recommendation AS class_recommendation, l.owasp_category, l.owasp_title
       FROM finding_library_detectors d JOIN finding_library l ON l.id = d.library_id
      WHERE ${clause}`,
    params,
  ).rows;
  if (!detectors.length) return [];
  const manifestXml = context?.apk?.manifest_xml || null;
  const decompiled = reviewDir ? path.join(reviewDir, "_decompiled", "sources") : null;
  const appSources = reviewDir ? path.join(reviewDir, "_decompiled", "app-sources") : null;
  const sourceRoot = decompiled && fs.existsSync(decompiled)
    ? decompiled
    : (appSources && fs.existsSync(appSources) ? appSources : null);
  const apkReview = Boolean(context.apk);
  const decompiledPrefix = apkReview && sourceRoot && reviewDir
    ? path.relative(reviewDir, sourceRoot).split(path.sep).join("/")
    : "";
  const findings = [];
  for (const detector of detectors) {
    const matches = evaluateDetector(detector.spec || {}, {
      apk: context.apk || null,
      manifestXml,
      sourceRoot,
      repo,
    });
    if (!matches.length) continue;
    // One finding per class, with every matched location in evidence. Emitting
    // one finding per component produced dozens of identical titles.
    const manifestDetector = String(detector.kind).startsWith("manifest");
    findings.push({
      // Leave the id to the normal severity numbering. A LIB- prefix does not
      // belong in the findings list.
      title: detector.class_title || detector.title,
      severity: detector.class_severity || detector.severity || "medium",
      category: "security",
      source: "library",
      rule_id: `det.library.${String(detector.id).slice(0, 8)}`,
      library_id: detector.library_id,
      status: detector.kind === "regex" ? "needs_validation" : "confirmed",
      confidence: detector.kind === "regex" ? "medium" : "high",
      effort: detector.kind === "regex" ? "M" : "S",
      owner: apkReview ? "Mobile" : "Application",
      verification: manifestDetector
        ? "Confirm the component, flag, or attribute is present in the release manifest."
        : "Confirm the pattern is present in the shipped artifact and is reachable.",
      description: detector.class_description || null,
      impact: detector.class_impact || null,
      recommendation: detector.class_recommendation || null,
      owasp: detector.owasp_category ? [{ id: detector.owasp_category, title: detector.owasp_title }] : [],
      library_match_count: matches.length,
      evidence: matches.slice(0, 12).map((match) => ({
        // Manifest facts live under apk-facts/ in the validation workspace.
        // Decompiled source for an APK is not part of the extracted upload, so
        // mark it as an artifact reference instead of a source file.
        path: manifestDetector
          ? "apk-facts/AndroidManifest.xml"
          : (decompiledPrefix && !decompiledPrefix.startsWith("..")
            ? `${decompiledPrefix}/${match.path}`
            : match.path),
        line_start: match.line,
        line_end: match.line,
        excerpt: match.excerpt,
        ...(!manifestDetector && apkReview ? { artifact: true } : {}),
        claim: `Library detector ${String(detector.id).slice(0, 8)} matched ${match.label || "the artifact"}.`,
      })),
    });
  }
  return findings;
}
