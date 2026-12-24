import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { config, paths } from "./config.js";
import { databaseEnabled, querySync, readStateSync, safeJsonStringify, writeStateSync } from "./db/index.js";
import { owaspForFinding, owaspWebForFinding } from "./review/sarif.js";
import { deterministicRuleCatalog } from "./review/scan-rules.js";

// feedback.js imports syncOccurrenceValidation from this module; resolve the
// fingerprint helper lazily to avoid a circular ESM init cycle.
const requireFeedback = createRequire(import.meta.url);
const requireDetectors = createRequire(import.meta.url);
function fingerprintForOccurrence(finding) {
  if (finding?.fingerprint) return String(finding.fingerprint);
  return requireFeedback("./feedback.js").fingerprintFinding(finding);
}

function syncLibraryDetector(libraryId) {
  try {
    requireDetectors("./library-detectors.js").autoSyncLibraryDetector(libraryId);
  } catch {
    // Automatic checks are derived data; never block library learning.
  }
}

function syncValidatedDetectors() {
  try {
    return requireDetectors("./library-detectors.js").autoSyncValidatedDetectors();
  } catch {
    return null;
  }
}

// The findings library keeps one durable record per issue class across every
// review, plus one occurrence row per finding. It is deliberately read-only
// with respect to completed reviews: it learns from them and is used to show
// how much of a report came from deterministic checks, from the library, or
// only from the AI.

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const BACKFILL_KEY = "library_backfilled_at";
const CATALOG_RULES = deterministicRuleCatalog();
const CATALOG_BY_ID = new Map(CATALOG_RULES.map((rule) => [rule.id, rule]));
const MOBILE_GROUPS = new Set(["android", "ios"]);

function catalogClassKey(ruleId) {
  return crypto.createHash("sha256").update(`catalog|${ruleId}`).digest("hex").slice(0, 24);
}

function catalogPlatform(rule) {
  return MOBILE_GROUPS.has(String(rule?.group || "")) ? "mobile" : "web";
}

function catalogOwasp(rule) {
  const finding = { rule_id: rule.id, title: rule.title, category: rule.group_label };
  const list = catalogPlatform(rule) === "mobile"
    ? owaspForFinding(finding, null)
    : owaspWebForFinding(finding, rule.group);
  const primary = list[0] || (catalogPlatform(rule) === "mobile"
    ? { id: "M8", title: "Security Misconfigurations" }
    : { id: "A05", title: "Security Misconfiguration" });
  return { primary, list };
}

export function seedLibraryCatalog() {
  if (!databaseEnabled()) return 0;
  let count = 0;
  for (const rule of CATALOG_RULES) {
    const { primary } = catalogOwasp(rule);
    const severity = rule.severity === "varies" ? "medium" : rule.severity;
    querySync(
      `INSERT INTO finding_library
         (id, org_id, class_key, family, title, severity, category, cwe, anchor, entity,
          description, impact, recommendation, owasp_category, owasp_title, status)
       VALUES ($1,'',$2,$3,$4,$5,$6,null,$7,$8::jsonb,$9,null,null,$10,$11,'catalog')
       ON CONFLICT (org_id, class_key) DO UPDATE SET
         title = EXCLUDED.title,
         severity = EXCLUDED.severity,
         category = EXCLUDED.category,
         anchor = EXCLUDED.anchor,
         entity = EXCLUDED.entity,
         description = EXCLUDED.description,
         owasp_category = COALESCE(finding_library.owasp_category, EXCLUDED.owasp_category),
         owasp_title = COALESCE(finding_library.owasp_title, EXCLUDED.owasp_title),
         updated_at = now()`,
      [
        crypto.randomUUID(),
        catalogClassKey(rule.id),
        rule.group,
        rule.title,
        severity,
        rule.applies_to,
        rule.id,
        safeJsonStringify({ catalog: true, rule_id: rule.id, applies_to: rule.applies_to, group: rule.group }),
        rule.description,
        primary.id,
        primary.title || null,
      ],
    );
    count += 1;
  }
  return count;
}

// Ordered: the first match wins. Keep these broad enough to link an AI title
// to the deterministic rule that describes the same class.

// Ordered: the first match wins. Keep these broad enough to link an AI title
// to the deterministic rule that describes the same class.
const FAMILIES = [
  ["android.temp_files", /temporary file|temp file|getcachedir|createtempfile/i],
  ["network.loopback", /loopback|10\.0\.2\.2|127\.0\.0\.1|localhost|hardcoded ip|emulator/i],
  ["android.min_sdk", /outdated android|minimum sdk|min sdk|android versions/i],
  ["android.debuggable", /debuggable|debug build/i],
  ["android.backup", /backup (?:is )?(?:enabled|allowed)|allowbackup|full application backup/i],
  ["secrets.embedded_flag", /embedded flag|secret marker/i],
  ["secrets.hardcoded", /admin token|api[ -]?key|credential|hardcoded (?:secret|key|token|aes)|private key|crypto key|embedded (?:secret|credential)|aes key/i],
  ["crypto.weak", /aes|ecb|weak crypto|weak cipher|md5|sha-?1|rc4|\bdes\b|non-?cryptographic random/i],
  ["tls.trust_all", /trust-?all|trust manager|certificate validation|certificate handling|hostname verifier|all certificates/i],
  ["tls.pinning_absent", /certificate pinning|pinning is not|no pinning/i],
  ["network.cleartext", /cleartext|plain ?http|http traffic|usescleartexttraffic/i],
  ["android.exported_component", /exported.*(?:activity|service|provider|receiver|component|binder|broadcast)|reachable without permission|bindable by other apps|externally triggered/i],
  ["android.deep_link", /deep.?link|browsable|intent filter|external uris|url scheme/i],
  ["android.webview", /webview|javascript bridge|javascriptinterface|file access|universal access/i],
  ["android.dynamic_code", /dynamic (?:code|loading)|dexclassloader|classloader|reflection|plugin loader/i],
  ["android.external_storage", /external storage|sdcard|getexternalstorage/i],
  ["android.entitlement", /premium|entitlement|license check|ispro|client-?side license/i],
  ["android.permissions", /permissions? (?:lack|missing|purpose)|sensitive android permissions|dangerous permission/i],
  ["android.shell", /shell command|command execution|runtime\.exec|processbuilder|system command/i],
  ["storage.sql", /sqlite|execsql|rawquery|raw sql/i],
  ["privacy.logging", /logging|logcat|pii|personal data/i],
  ["config.debug", /debug mode|development mode|development-oriented|staging endpoint|development endpoint|verbose error|phpinfo/i],
  ["web.cors", /cors|access-control-allow-origin/i],
  ["web.csrf", /csrf/i],
  ["web.injection", /injection|xss|ssrf|xxe|deserialization|path traversal|ldap/i],
  ["supply.dependency", /dependency|third-party library|outdated package|osv|cve-|ecosystem vulnerability/i],
  ["supply.assets", /proprietary|pricing algorithm|private model|high-value assets|bundled assets/i],
];

const TOKENS = [
  [/\bAES\s*\/\s*ECB\b/i, "aes/ecb"],
  [/\bECB\b/i, "aes/ecb"],
  [/X509TrustManager|trust-?all/i, "x509trustmanager"],
  [/DexClassLoader|PathClassLoader|ClassLoader/i, "dexclassloader"],
  [/WebView|addJavascriptInterface/i, "webview"],
  [/SQLiteDatabase|execSQL|rawQuery/i, "sqlite"],
  [/isProUnlocked|LicenseManager|premium/i, "entitlement"],
  [/Runtime\.getRuntime|ProcessBuilder|Runtime\.exec/i, "shell_exec"],
  [/getExternalStorage|MediaStore|external storage/i, "external_storage"],
  [/allowBackup|android:backup/i, "allowbackup"],
  [/usesCleartextTraffic|cleartextTrafficPermitted|http:\/\//i, "cleartext"],
  [/android:debuggable|debuggable/i, "debuggable"],
  [/getCacheDir|createTempFile/i, "temp_files"],
  [/10\.0\.2\.2|127\.0\.0\.1|localhost/i, "loopback"],
  [/minSdk|outdated Android/i, "min_sdk"],
];

const COMPONENT_RE = /\b((?:[a-z][\w$]*\.)+[A-Z][\w$]*(?:Activity|Service|Provider|Receiver|AppWidgetProvider|Manager|Helper|Loader|Client|Store|Controller|Bridge|Callback))\b/;
const SHORT_COMPONENT_RE = /\b([A-Z][A-Za-z0-9_$]*(?:Activity|Service|Provider|Receiver|AppWidgetProvider))\b/;

function textOf(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  return [
    finding?.title,
    finding?.category,
    finding?.impact,
    finding?.description,
    finding?.rule_id,
    ...evidence.slice(0, 3).map((item) => `${item?.path || ""} ${item?.excerpt || ""}`),
  ].filter(Boolean).join(" ");
}

// Non-component families collapse to one canonical anchor so that an AI title
// and a deterministic rule describing the same issue land in one class.
const CANONICAL_ANCHORS = {
  "secrets.hardcoded": "hardcoded_credentials",
  "secrets.embedded_flag": "embedded_flag",
  "crypto.weak": "weak_crypto",
  "tls.trust_all": "trust_all",
  "tls.pinning_absent": "pinning",
  "network.cleartext": "cleartext",
  "network.loopback": "loopback",
  "android.debuggable": "debuggable",
  "android.backup": "backup",
  "android.deep_link": "deep_link",
  "android.webview": "webview",
  "android.dynamic_code": "dynamic_code",
  "android.external_storage": "external_storage",
  "android.entitlement": "entitlement",
  "android.permissions": "permissions",
  "android.shell": "shell_exec",
  "android.temp_files": "temp_files",
  "android.min_sdk": "min_sdk",
  "storage.sql": "sqlite",
  "privacy.logging": "logging",
  "config.debug": "debug",
  "web.cors": "cors",
  "web.csrf": "csrf",
  "web.injection": "injection",
  "supply.assets": "assets",
  "supply.dependency": "dependency",
};

// Generic, class-level knowledge. This is what makes the library useful
// independently of any single report: what the issue is, why it matters, and
// how to fix it. The text is deliberately instance-neutral.
const FAMILY_KNOWLEDGE = {
  "secrets.hardcoded": {
    description: "Credentials, API keys, tokens, or key material are embedded in the application package or its resources.",
    impact: "Anyone with a copy of the package can extract the values and replay them against the backend, or decrypt data protected with the embedded key.",
    recommendation: "Remove secrets from the package and issue short-lived credentials from a backend. Rotate any exposed value, and keep long-term key material in the Android Keystore or server-side.",
  },
  "secrets.embedded_flag": {
    description: "A flag, marker, or secret-shaped value is embedded in packaged assets or bytecode.",
    impact: "The value is recoverable with standard unzip and string tooling and may expose test infrastructure, hidden functionality, or a credential.",
    recommendation: "Remove embedded flags and markers from release builds, keep them in test-only assets, and confirm any real credential is rotated.",
  },
  "crypto.weak": {
    description: "The application uses a weak cryptographic algorithm, mode, or random source.",
    impact: "Weak cryptography can be broken offline, leaks patterns in encrypted data, and undermines confidentiality and integrity assumptions.",
    recommendation: "Use AES-GCM with a randomly generated key stored in the Keystore, a modern hash for integrity, and a cryptographically secure random source.",
  },
  "tls.trust_all": {
    description: "TLS certificate or hostname validation accepts any certificate, including an attacker-controlled one.",
    impact: "A network attacker can intercept, read, and modify traffic that the application believes is protected.",
    recommendation: "Use the platform trust manager with hostname verification. Never install a trust-all manager or an empty certificate validator in production.",
  },
  "tls.pinning_absent": {
    description: "The application does not pin its expected certificate or public key.",
    impact: "A compromised or malicious certificate authority, or a device-level trust store, can intercept traffic without detection.",
    recommendation: "Pin the leaf or intermediate public key with a rotation plan, and fail closed on mismatch.",
  },
  "network.cleartext": {
    description: "The application permits or uses unencrypted HTTP connections.",
    impact: "Traffic can be read or modified in transit, including credentials and tokens sent to staging or lab endpoints.",
    recommendation: "Require HTTPS everywhere, enable cleartextTrafficPermitted=false, and use a network security config that only allows TLS for production hosts.",
  },
  "network.loopback": {
    description: "The package contains loopback, emulator, or other development network addresses.",
    impact: "Builds may reach local lab services by default, and the presence of development endpoints indicates release configuration leakage.",
    recommendation: "Remove development endpoints from release builds and keep environment-specific hosts in build variants that are not shipped.",
  },
  "android.debuggable": {
    description: "The application is marked debuggable, including in a release-signed build.",
    impact: "A local attacker or malware with device access can attach a debugger, read memory, and modify execution.",
    recommendation: "Set android:debuggable=false for release builds and verify the merged manifest in the release artifact.",
  },
  "android.backup": {
    description: "Application data is included in device or cloud backups.",
    impact: "Sensitive local state, tokens, and databases can be extracted from a backup image or restored to another device.",
    recommendation: "Set android:allowBackup=false for sensitive applications, or define precise backup rules that exclude credentials and private data.",
  },
  "android.exported_component": {
    description: "An activity, service, receiver, or provider is exported and reachable by other applications.",
    impact: "Any installed app can invoke the component, which may expose data, privileged actions, or a confused-deputy path.",
    recommendation: "Set android:exported=false unless external access is required, and require a signature-level permission with an explicit caller check when it is.",
  },
  "android.deep_link": {
    description: "A browsable activity accepts external URIs or deep links.",
    impact: "A malicious app or web page can drive the activity with attacker-controlled input, including intent redirection and parameter injection.",
    recommendation: "Validate scheme, host, path, and parameters, avoid forwarding intents, and require authentication before acting on link data.",
  },
  "android.webview": {
    description: "A WebView exposes a JavaScript bridge, file access, or permissive content loading.",
    impact: "Untrusted content can invoke native functionality, read local files, or escape the WebView sandbox.",
    recommendation: "Disable JavaScript interfaces unless required, restrict file access, load only trusted origins, and validate every bridge call.",
  },
  "android.dynamic_code": {
    description: "The application loads code dynamically or through a class loader without visible integrity verification.",
    impact: "An attacker who can influence the loaded code or its source can execute arbitrary logic inside the app.",
    recommendation: "Load only signed, integrity-checked code from trusted sources, and verify a signature before loading.",
  },
  "android.external_storage": {
    description: "The application reads or writes data on shared external storage.",
    impact: "Other applications and the user can read, modify, or replace the data, and sensitive content may be world-readable.",
    recommendation: "Keep sensitive data in app-private storage and use scoped storage or the Storage Access Framework for user files.",
  },
  "android.entitlement": {
    description: "A premium, license, or entitlement decision is made on the client.",
    impact: "The check can be patched or bypassed, granting paid functionality or protected content for free.",
    recommendation: "Enforce entitlements on the server and treat the client check as presentation only.",
  },
  "android.permissions": {
    description: "The application requests sensitive permissions without a clear purpose limitation.",
    impact: "Over-broad permissions increase the impact of a compromise and complicate privacy and store compliance.",
    recommendation: "Request only the permissions the feature needs, request them at the point of use, and document the purpose.",
  },
  "android.temp_files": {
    description: "The application uses temporary or cache files for data handling.",
    impact: "Sensitive content can persist in world-readable or backup-included locations, or be replaced by another app.",
    recommendation: "Use app-private cache directories, delete files after use, and never place credentials or personal data in world-readable paths.",
  },
  "android.min_sdk": {
    description: "The application supports Android versions that no longer receive platform security fixes.",
    impact: "Devices on those versions lack modern sandboxing, TLS, and permission protections, and the app may rely on deprecated APIs.",
    recommendation: "Raise minSdkVersion to a supported platform level and test the upgrade path for affected devices.",
  },
  "android.shell": {
    description: "The application executes shell commands or process invocations.",
    impact: "If any part of the command is attacker-controlled, it can lead to arbitrary command execution inside the app sandbox.",
    recommendation: "Avoid shell execution, use platform APIs instead, and never interpolate untrusted input into a command line.",
  },
  "storage.sql": {
    description: "The application executes raw SQL or uses database APIs with dynamic input.",
    impact: "Unvalidated input can alter queries, expose or corrupt data, or bypass application logic.",
    recommendation: "Use parameterized queries and least-privilege database access, and validate input at the boundary.",
  },
  "privacy.logging": {
    description: "The application logs data that may include identifiers, personal data, or secrets.",
    impact: "Logs can be read through logcat, bug reports, or crash tooling and may disclose personal data or credentials.",
    recommendation: "Remove sensitive fields from logs in release builds and use a structured logger with redaction.",
  },
  "config.debug": {
    description: "A debug, development, or staging configuration is present in the shipped artifact.",
    impact: "Development settings can enable verbose errors, relaxed transport rules, and test endpoints that should not be reachable in production.",
    recommendation: "Build release variants with production configuration and verify that debug flags and staging endpoints are absent.",
  },
  "web.cors": {
    description: "A permissive cross-origin policy allows other sites to read responses.",
    impact: "A malicious site can read authenticated data or trigger actions on behalf of a signed-in user.",
    recommendation: "Allow only explicit trusted origins, avoid wildcard origins with credentials, and validate the Origin header server-side.",
  },
  "web.csrf": {
    description: "State-changing requests lack cross-site request forgery protection.",
    impact: "A malicious site can submit authenticated requests on behalf of a signed-in user.",
    recommendation: "Use SameSite cookies plus a per-session CSRF token, and require re-authentication for sensitive actions.",
  },
  "web.injection": {
    description: "Untrusted input reaches an interpreter or unsafe sink without adequate validation.",
    impact: "Depending on the sink, this can lead to data disclosure, remote code execution, or full server compromise.",
    recommendation: "Validate and encode at the boundary, use parameterized APIs, and apply least privilege to the executing component.",
  },
  "supply.dependency": {
    description: "A dependency or bundled library is outdated or carries a known vulnerability.",
    impact: "Known vulnerabilities in third-party code are directly reachable unless the affected path is removed or mitigated.",
    recommendation: "Upgrade to a fixed version, remove unused dependencies, and add automated dependency scanning to the build.",
  },
  "supply.assets": {
    description: "Proprietary or sensitive assets are bundled inside the application package.",
    impact: "Algorithms, models, or pricing data can be extracted and reused or inverted by anyone with the package.",
    recommendation: "Keep proprietary logic server-side where possible, and treat bundled assets as public when assessing risk.",
  },
};

function knowledgeFor(family, finding) {
  const known = FAMILY_KNOWLEDGE[family];
  if (known) return known;
  const title = String(finding?.title || "Issue").trim();
  return {
    description: title,
    impact: String(finding?.impact || "").trim() || null,
    recommendation: String(finding?.recommendation || "").trim() || null,
  };
}

export function classifyFinding(finding) {
  const title = String(finding?.title || "");
  const text = textOf(finding);
  // The title is the reliable description of the class. Impact prose mentions
  // unrelated words ("backup", "key", "debuggable") and must not choose the
  // family.
  const family = (FAMILIES.find(([, re]) => re.test(title)) || ["generic.issue"])[0];
  let anchor = "";
  let source = "";
  const titleComponent = title.match(COMPONENT_RE) || title.match(SHORT_COMPONENT_RE);
  if (titleComponent) { anchor = titleComponent[1].split(".").pop(); source = "component"; }
  if (!anchor) {
    const titleToken = TOKENS.find(([re]) => re.test(title));
    if (titleToken) { anchor = titleToken[1]; source = "token"; }
  }
  if (!anchor && finding?.rule_id) { anchor = String(finding.rule_id); source = "rule"; }
  if (!anchor) {
    const component = text.match(COMPONENT_RE) || text.match(SHORT_COMPONENT_RE);
    if (component) { anchor = component[1].split(".").pop(); source = "component"; }
  }
  if (!anchor) {
    const first = Array.isArray(finding?.evidence) ? finding.evidence[0] : null;
    if (first?.path) { anchor = String(first.path).replace(/^apk-facts\//, "").split("/").pop() || ""; source = "path"; }
  }
  if (!anchor) {
    anchor = title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").split("-").slice(0, 6).join("-");
    source = "title";
  }
  // Keep a specific algorithm anchor (AES/ECB vs a generic weak-crypto class)
  // and a named component. Everything else collapses to the family anchor so
  // AI and deterministic titles for the same issue share one class.
  const keepToken = source === "token" && family === "crypto.weak";
  const keepComponent = source === "component" && family === "android.exported_component";
  if (CANONICAL_ANCHORS[family] && !keepToken && !keepComponent) {
    anchor = CANONICAL_ANCHORS[family];
  }
  const classKey = crypto.createHash("sha256").update(`${family}|${anchor.toLowerCase()}`).digest("hex").slice(0, 24);
  return { family, anchor: anchor.toLowerCase(), classKey };
}

function provenanceOf(finding) {
  const source = String(finding?.source || "").toLowerCase();
  if (source === "library") return "library";
  if (source === "both") return "both";
  if (source === "deterministic") return "deterministic";
  return "ai";
}

function validationOf(finding, outcome) {
  const disposition = String(outcome?.disposition || "");
  if (disposition === "false_positive" || finding?.false_positive) return "false_positive";
  if (disposition === "true_positive" || finding?.dynamic_status === "reproduced" || finding?.runtime_reproduced) return "validated";
  if (finding?.requires_validation) return "needs_validation";
  if (finding?.status === "confirmed" && finding?.claim_verdict === "supported" && ["high", "medium"].includes(String(finding?.confidence || ""))) {
    return "validated";
  }
  if (finding?.status === "confirmed" || finding?.status === "partially_confirmed") return "confirmed";
  return "needs_validation";
}

function evidenceOf(finding) {
  const first = Array.isArray(finding?.evidence) ? finding.evidence[0] : null;
  if (!first) return { path: null, line_start: null, evidence: {} };
  return {
    path: first.path || null,
    line_start: Number.isInteger(first.line_start) ? first.line_start : null,
    evidence: {
      path: first.path || null,
      line_start: first.line_start ?? null,
      line_end: first.line_end ?? null,
      // The document has already passed the secret firewall.
      excerpt: typeof first.excerpt === "string" ? first.excerpt.slice(0, 400) : null,
    },
  };
}

function severityRank(value) {
  return SEVERITY_RANK[String(value || "").toLowerCase()] || 0;
}

function aggregateClass(libraryId) {
  querySync(
    `UPDATE finding_library l SET
       occurrences_count = s.total,
       reviews_count = s.reviews,
       validated_count = s.validated,
       ai_only = s.ai_only,
       first_seen = least(l.first_seen, s.first_seen),
       last_seen = greatest(l.last_seen, s.last_seen),
       status = CASE WHEN s.validated > 0 THEN 'validated' ELSE 'observed' END,
       updated_at = now()
     FROM (
       SELECT library_id,
              count(*)::int AS total,
              count(DISTINCT review_id)::int AS reviews,
              count(*) FILTER (WHERE validation IN ('validated', 'confirmed'))::int AS validated,
              bool_and(provenance = 'ai') AS ai_only,
              min(created_at) AS first_seen,
              max(created_at) AS last_seen
         FROM finding_library_occurrences
        WHERE library_id = $1
        GROUP BY library_id
     ) s
     WHERE l.id = s.library_id`,
    [libraryId],
  );
}

export function summarizeProvenance(findings) {
  const summary = {
    total: 0,
    deterministic: 0,
    ai: 0,
    both: 0,
    library: 0,
    confirmed_total: 0,
    confirmed_deterministic: 0,
    confirmed_ai_only: 0,
    deterministic_share: 0,
  };
  for (const finding of Array.isArray(findings) ? findings : []) {
    const provenance = provenanceOf(finding);
    const validation = validationOf(finding, null);
    const confirmed = validation === "validated" || validation === "confirmed";
    summary.total += 1;
    summary[provenance] += 1;
    if (confirmed) {
      summary.confirmed_total += 1;
      if (provenance === "ai") summary.confirmed_ai_only += 1;
      else summary.confirmed_deterministic += 1;
    }
  }
  summary.deterministic_share = summary.confirmed_total
    ? Math.round((summary.confirmed_deterministic / summary.confirmed_total) * 1000) / 10
    : 0;
  return summary;
}

function isMobileReview(review = {}) {
  const stack = String(review.stack || "").toLowerCase();
  const filename = String(review.filename || review.upload_path || "").toLowerCase();
  return /android|ios|apk|ipa/.test(stack) || /\.(?:apk|aab|apks|xapk|apkm|ipa)$/.test(filename);
}

function occurrenceSnapshots(review = {}) {
  const projectName = String(review.project || review.project_name || "").trim().slice(0, 200) || null;
  const appName = String(review.app_name || "").trim().slice(0, 200) || null;
  const packageLabel = String(
    review.package_name
    || review.apk?.package
    || review.stack
    || review.filename
    || review.upload_path
    || "",
  ).trim().slice(0, 200) || null;
  return {
    project_name: projectName,
    app_name: appName || projectName,
    package_label: packageLabel,
  };
}

/** Evidence stub written when the originating review/project is deleted. */
export const ARCHIVED_EVIDENCE = Object.freeze({ redacted: true });

export function scrubOccurrenceEvidence(evidence) {
  if (evidence && typeof evidence === "object" && evidence.redacted === true) {
    return { ...ARCHIVED_EVIDENCE };
  }
  return { ...ARCHIVED_EVIDENCE };
}

export function ingestReviewFindings({ review, document, syncDetectors = true }) {
  if (!databaseEnabled()) return null;
  const reviewId = review?.id;
  if (!reviewId) return null;
  const orgId = String(review.org_id || "");
  const projectId = review.project_id || null;
  const snapshots = occurrenceSnapshots(review);
  const findings = Array.isArray(document?.findings) ? document.findings : [];

  const outcomes = new Map();
  try {
    for (const row of querySync("SELECT finding_id, disposition FROM finding_outcomes WHERE review_id = $1", [reviewId]).rows) {
      outcomes.set(row.finding_id, row);
    }
  } catch {
    // An outcome lookup must never block learning from the report.
  }

  // Reruns can renumber or drop findings. Remove the review's previous
  // occurrences first so a class cannot keep a finding that no longer exists.
  // Occurrences are stamped with the review's own time so the weekly trend
  // reflects when a review happened, not when the library happened to ingest it.
  const occurredAt = review?.completed_at || review?.created_at || new Date().toISOString();
  const touched = new Set();
  for (const row of querySync("SELECT DISTINCT library_id FROM finding_library_occurrences WHERE review_id = $1", [reviewId]).rows) {
    touched.add(row.library_id);
  }
  querySync("DELETE FROM finding_library_occurrences WHERE review_id = $1", [reviewId]);

  for (const finding of findings) {
    // Deterministic findings belong to the catalog rule they matched, not to a
    // broad AI-title family. That keeps the catalog row's Seen/Reviews counts
    // real and avoids a duplicate observed class beside every catalog class.
    const catalogRule = CATALOG_BY_ID.get(String(finding.rule_id || ""));
    const classification = catalogRule
      ? { family: catalogRule.group, anchor: catalogRule.id, classKey: catalogClassKey(catalogRule.id) }
      : classifyFinding(finding);
    const { family, anchor, classKey } = classification;
    const libraryOrgId = catalogRule ? "" : orgId;
    const knowledge = knowledgeFor(family, finding);
    // Recompute from the current OWASP Mobile Top 10 mapping, using the
    // library family as a second signal, so a backfill applies rule changes
    // without re-running the review.
    // Generic "both" rules (secrets, SAST) are shared by source and mobile
    // reviews. Use the review type, not just the rule group, so an Android
    // secret finding lands in OWASP Mobile rather than Web A02.
    const owasp = catalogRule && !isMobileReview(review)
      ? catalogOwasp(catalogRule).list
      : owaspForFinding(finding, family);
    const primaryOwasp = owasp[0] || { id: "M8", title: "Security Misconfigurations" };
    const libraryId = querySync(
      `INSERT INTO finding_library
         (id, org_id, class_key, family, title, severity, category, cwe, anchor, entity,
          description, impact, recommendation, owasp_category, owasp_title, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13,$14,$15,'observed')
       ON CONFLICT (org_id, class_key) DO UPDATE SET
         last_seen = now(),
         title = EXCLUDED.title,
         description = COALESCE(EXCLUDED.description, finding_library.description),
         impact = COALESCE(EXCLUDED.impact, finding_library.impact),
         recommendation = COALESCE(EXCLUDED.recommendation, finding_library.recommendation),
         owasp_category = EXCLUDED.owasp_category,
         owasp_title = EXCLUDED.owasp_title,
         severity = CASE
           WHEN CASE EXCLUDED.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END >
                CASE finding_library.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END
           THEN EXCLUDED.severity ELSE finding_library.severity END,
         updated_at = now()
       RETURNING id`,
      [
        crypto.randomUUID(),
        libraryOrgId,
        classKey,
        family,
        String(finding.title || "Untitled finding").slice(0, 300),
        String(finding.severity || "low"),
        finding.category || null,
        finding.cwe || null,
        anchor,
        safeJsonStringify({ anchor, rule_id: finding.rule_id || null }),
        knowledge.description,
        knowledge.impact,
        knowledge.recommendation,
        primaryOwasp.id,
        primaryOwasp.title || null,
      ],
    ).rows[0]?.id;
    if (!libraryId) continue;
    touched.add(libraryId);

    const { path: evidencePath, line_start, evidence } = evidenceOf(finding);
    const validation = validationOf(finding, outcomes.get(finding.id));
    const provenance = provenanceOf(finding);
    const fingerprint = fingerprintForOccurrence(finding);
    querySync(
      `INSERT INTO finding_library_occurrences
         (id, library_id, org_id, project_id, review_id, finding_id, fingerprint, provenance, rule_id,
          validation, severity, title, path, line_start, evidence, owasp, created_at,
          project_name, app_name, package_label, source_gone_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16::jsonb,$17,$18,$19,$20,NULL)
       ON CONFLICT (review_id, finding_id) DO UPDATE SET
         library_id = EXCLUDED.library_id,
         fingerprint = EXCLUDED.fingerprint,
         provenance = EXCLUDED.provenance,
         rule_id = EXCLUDED.rule_id,
         validation = EXCLUDED.validation,
         severity = EXCLUDED.severity,
         title = EXCLUDED.title,
         path = EXCLUDED.path,
         line_start = EXCLUDED.line_start,
         evidence = EXCLUDED.evidence,
         owasp = EXCLUDED.owasp,
         project_name = EXCLUDED.project_name,
         app_name = EXCLUDED.app_name,
         package_label = EXCLUDED.package_label,
         source_gone_at = NULL,
         created_at = now()`,
      [
        crypto.randomUUID(),
        libraryId,
        orgId,
        projectId,
        reviewId,
        String(finding.id || ""),
        fingerprint,
        provenance,
        finding.rule_id || null,
        validation,
        String(finding.severity || "low"),
        String(finding.title || "").slice(0, 300),
        evidencePath,
        line_start,
        safeJsonStringify(evidence),
        safeJsonStringify(owasp),
        occurredAt,
        snapshots.project_name,
        snapshots.app_name,
        snapshots.package_label,
      ],
    );
  }

  for (const libraryId of touched) {
    const remaining = querySync("SELECT count(*)::int AS count FROM finding_library_occurrences WHERE library_id = $1", [libraryId]).rows[0]?.count || 0;
    if (remaining) aggregateClass(libraryId);
    else querySync("DELETE FROM finding_library WHERE id = $1", [libraryId]);
    if (syncDetectors) syncLibraryDetector(libraryId);
  }

  return summarizeProvenance(findings);
}

/**
 * Hard-delete occurrences for a review. Prefer archiveReviewFindings for
 * product delete flows so class learning survives. Kept for admin wipe /
 * forced backfill prep.
 */
export function removeReviewFindings(reviewId) {
  if (!databaseEnabled() || !reviewId) return 0;
  const touched = new Set(
    querySync("SELECT DISTINCT library_id FROM finding_library_occurrences WHERE review_id = $1", [reviewId])
      .rows.map((row) => row.library_id),
  );
  const deleted = Number(querySync("DELETE FROM finding_library_occurrences WHERE review_id = $1", [reviewId]).rowCount || 0);
  for (const libraryId of touched) {
    const remaining = querySync("SELECT count(*)::int AS count FROM finding_library_occurrences WHERE library_id = $1", [libraryId]).rows[0]?.count || 0;
    if (remaining) aggregateClass(libraryId);
    else querySync("DELETE FROM finding_library WHERE id = $1", [libraryId]);
    syncLibraryDetector(libraryId);
  }
  return deleted;
}

/**
 * Keep occurrence rows when a review/project is deleted: scrub evidence text,
 * stamp source_gone_at, leave class aggregates and snapshots intact.
 */
export function archiveReviewFindings(reviewId, { review = null } = {}) {
  if (!databaseEnabled() || !reviewId) return 0;
  const snapshots = review ? occurrenceSnapshots(review) : null;
  const params = [reviewId, safeJsonStringify(ARCHIVED_EVIDENCE)];
  let setExtra = "";
  if (snapshots) {
    params.push(snapshots.project_name, snapshots.app_name, snapshots.package_label);
    setExtra = `,
         project_name = COALESCE(project_name, $3),
         app_name = COALESCE(app_name, $4),
         package_label = COALESCE(package_label, $5)`;
  }
  const result = querySync(
    `UPDATE finding_library_occurrences SET
         source_gone_at = COALESCE(source_gone_at, now()),
         evidence = $2::jsonb
         ${setExtra}
       WHERE review_id = $1`,
    params,
  );
  return Number(result.rowCount || 0);
}

export function syncOccurrenceValidation({ reviewId, findingId, disposition }) {
  if (!databaseEnabled() || !reviewId || !findingId) return null;
  const validation = disposition === "false_positive"
    ? "false_positive"
    : disposition === "true_positive"
      ? "validated"
      : disposition === "accepted_risk"
        ? "accepted"
        : "needs_validation";
  const row = querySync(
    `UPDATE finding_library_occurrences SET validation = $3
      WHERE review_id = $1 AND finding_id = $2
      RETURNING library_id`,
    [reviewId, findingId, validation],
  ).rows[0];
  if (row?.library_id) {
    aggregateClass(row.library_id);
    syncLibraryDetector(row.library_id);
  }
  return row?.library_id || null;
}

export function backfillLibrary({ force = false } = {}) {
  if (!databaseEnabled()) return { skipped: "database-disabled" };
  if (!force && readStateSync(BACKFILL_KEY)) {
    const catalog = seedLibraryCatalog();
    const detectors = syncValidatedDetectors();
    return { skipped: "already-backfilled", at: readStateSync(BACKFILL_KEY), catalog, detectors };
  }
  // A forced rebuild starts from the classifier's current output. The library
  // is derived data, so replacing it is safe; completed reviews are untouched.
  if (force) {
    querySync("DELETE FROM finding_library_detectors");
    querySync("DELETE FROM finding_library_occurrences");
    querySync("DELETE FROM finding_library");
  }
  const root = paths.reviews;
  // Report artifacts may outlive their review row. When the installation has
  // exactly one organization, attribute those historical findings to it so the
  // same class does not split into an org-less duplicate.
  const orgRows = querySync("SELECT DISTINCT org_id FROM reviews WHERE org_id IS NOT NULL AND org_id <> ''").rows;
  const singleOrg = orgRows.length === 1 ? orgRows[0].org_id : "";
  let scanned = 0;
  let ingested = 0;
  let failed = 0;
  let entries = [];
  try {
    entries = fs.readdirSync(root, { withFileTypes: true }).filter((entry) => entry.isDirectory());
  } catch {
    entries = [];
  }
  for (const entry of entries) {
    const reviewId = entry.name;
    const findingsPath = path.join(root, reviewId, "findings.json");
    if (!fs.existsSync(findingsPath)) continue;
    try {
      const document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
      if (!Array.isArray(document?.findings) || !document.findings.length) continue;
      const row = querySync("SELECT org_id, project_id, created_at, data->>'filename' AS filename, data->>'stack' AS stack, data->>'completed_at' AS completed_at FROM reviews WHERE id = $1", [reviewId]).rows[0];
      // Deleted reviews can leave report directories behind. Do not keep
      // re-importing those orphaned findings into the live library.
      if (!row) continue;
      const provenance = ingestReviewFindings({
        review: {
          id: reviewId,
          org_id: row?.org_id || singleOrg,
          project_id: row?.project_id || null,
          stack: row?.stack || null,
          filename: row?.filename || null,
          created_at: row?.created_at || null,
          completed_at: row?.completed_at || null,
        },
        document,
        syncDetectors: false,
      });
      if (provenance) {
        querySync(
          "UPDATE reviews SET data = data || jsonb_build_object('provenance', $2::jsonb) WHERE id = $1",
          [reviewId, safeJsonStringify(provenance)],
        );
      }
      scanned += 1;
      ingested += document.findings.length;
    } catch {
      failed += 1;
    }
  }
  const catalog = seedLibraryCatalog();
  const detectors = syncValidatedDetectors();
  if (!failed || scanned) writeStateSync(BACKFILL_KEY, new Date().toISOString());
  return { scanned, findings: ingested, failed, catalog, detectors, at: new Date().toISOString() };
}

export function librarySummary({ orgId = null } = {}) {
  if (!databaseEnabled()) return { enabled: false, classes: 0, occurrences: 0, weekly: [], families: [] };
  const params = [];
  const orgClause = orgId ? "WHERE (org_id = $1 OR org_id = '')" : "";
  if (orgId) params.push(orgId);

  const totals = querySync(
    `SELECT count(*)::int AS classes,
            count(*) FILTER (WHERE status = 'validated')::int AS validated_classes,
            count(*) FILTER (WHERE ai_only)::int AS ai_only_classes,
            coalesce(sum(occurrences_count), 0)::int AS occurrences,
            coalesce(sum(validated_count), 0)::int AS validated_occurrences
       FROM finding_library ${orgClause}`,
    params,
  ).rows[0] || {};

  const provenance = querySync(
    `SELECT provenance, count(*)::int AS count
       FROM finding_library_occurrences ${orgClause}
      GROUP BY provenance`,
    params,
  ).rows;

  const dispositionCounts = querySync(
    `SELECT count(*) FILTER (WHERE validation = 'false_positive')::int AS false_positives,
            count(DISTINCT library_id) FILTER (WHERE validation = 'false_positive')::int AS false_positive_classes,
            count(*)::int AS total
       FROM finding_library_occurrences ${orgClause}`,
    params,
  ).rows[0] || {};

  const activeDetectors = querySync(
    `SELECT count(*)::int AS count FROM finding_library_detectors WHERE status = 'active'${orgId ? " AND org_id = $1" : ""}`,
    params,
  ).rows[0]?.count || 0;

  const families = querySync(
    `SELECT coalesce(owasp_category, 'M8') AS id,
            coalesce(owasp_title, 'Security Misconfigurations') AS title,
            count(*)::int AS classes,
            sum(occurrences_count)::int AS occurrences
       FROM finding_library ${orgClause}
      GROUP BY 1, 2
      ORDER BY substring(coalesce(owasp_category, 'M8') from 2)::int`,
    params,
  ).rows;

  const weekly = querySync(
    `SELECT to_char(date_trunc('week', created_at), 'YYYY-MM-DD') AS week,
            provenance,
            count(*)::int AS count
       FROM finding_library_occurrences
      WHERE created_at >= now() - interval '12 weeks'
      GROUP BY 1, 2
      ORDER BY 1`,
    [],
  ).rows;

  const reviews = querySync(
    `SELECT count(DISTINCT review_id)::int AS reviews
       FROM finding_library_occurrences ${orgClause}`,
    params,
  ).rows[0]?.reviews || 0;

  const byProv = { deterministic: 0, ai: 0, both: 0, library: 0 };
  for (const row of provenance) byProv[row.provenance] = Number(row.count || 0);
  const total = Object.values(byProv).reduce((sum, value) => sum + value, 0);
  const deterministicShare = total
    ? Math.round(((byProv.deterministic + byProv.both + byProv.library) / total) * 1000) / 10
    : 0;

  const falsePositives = Number(dispositionCounts.false_positives || 0);
  const totalOccurrences = Number(dispositionCounts.total || 0);
  return {
    enabled: true,
    classes: Number(totals.classes || 0),
    validated_classes: Number(totals.validated_classes || 0),
    ai_only_classes: Number(totals.ai_only_classes || 0),
    occurrences: Number(totals.occurrences || 0),
    validated_occurrences: Number(totals.validated_occurrences || 0),
    false_positives: falsePositives,
    false_positive_classes: Number(dispositionCounts.false_positive_classes || 0),
    false_positive_rate: totalOccurrences ? Math.round((falsePositives / totalOccurrences) * 1000) / 10 : 0,
    active_detectors: Number(activeDetectors),
    reviews,
    by_provenance: byProv,
    deterministic_share: deterministicShare,
    families,
    weekly,
  };
}

const SORT_COLUMNS = {
  title: "title",
  family: "owasp_category",
  severity: "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END",
  occurrences: "occurrences_count",
  reviews: "reviews_count",
  status: "status",
  ai_only: "ai_only",
  last_seen: "last_seen",
};

export function listLibraryEntries({ orgId = null, q = "", family = "", status = "", sort = "last_seen", dir = "desc", limit = 100, offset = 0 } = {}) {
  if (!databaseEnabled()) return { entries: [], total: 0 };
  const where = [];
  const params = [];
  if (orgId) { params.push(orgId); where.push(`(org_id = $${params.length} OR org_id = '')`); }
  if (q) { params.push(`%${q}%`); where.push(`(title ILIKE $${params.length} OR family ILIKE $${params.length})`); }
  if (family) { params.push(family); where.push(`owasp_category = $${params.length}`); }
  if (status) { params.push(status); where.push(`status = $${params.length}`); }
  const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
  params.push(Math.max(1, Math.min(500, Number(limit) || 100)));
  const limitIndex = params.length;
  params.push(Math.max(0, Number(offset) || 0));
  const offsetIndex = params.length;
  const total = querySync(`SELECT count(*)::int AS count FROM finding_library ${clause}`, params.slice(0, limitIndex - 1)).rows[0]?.count || 0;
  const sortExpr = SORT_COLUMNS[sort] || SORT_COLUMNS.last_seen;
  const direction = String(dir).toLowerCase() === "asc" ? "ASC" : "DESC";
  const entries = querySync(
    `SELECT id, org_id, class_key, family, owasp_category AS family, owasp_title, title, severity, category, cwe, anchor, status,
            occurrences_count, reviews_count, validated_count, ai_only, first_seen, last_seen,
            description, impact, recommendation,
            (SELECT count(*)::int FROM finding_library_occurrences o
              WHERE o.library_id = finding_library.id AND o.validation = 'false_positive') AS false_positives
       FROM finding_library ${clause}
      ORDER BY ${sortExpr} ${direction} NULLS LAST, last_seen DESC
      LIMIT $${limitIndex} OFFSET $${offsetIndex}`,
    params,
  ).rows;
  return { entries, total: Number(total) };
}

export function getLibraryClass(id) {
  if (!databaseEnabled()) return null;
  const entry = querySync("SELECT * FROM finding_library WHERE id = $1", [id]).rows[0] || null;
  if (!entry) return null;
  const occurrences = querySync(
    `SELECT o.*,
            COALESCE(NULLIF(o.project_name, ''), r.data->>'project') AS project,
            COALESCE(NULLIF(o.app_name, ''), r.data->>'app_name', NULLIF(o.project_name, ''), r.data->>'project') AS app_name,
            r.created_at AS review_created,
            (r.id IS NOT NULL) AS review_alive
       FROM finding_library_occurrences o
       LEFT JOIN reviews r ON r.id = o.review_id
      WHERE o.library_id = $1
      ORDER BY o.created_at DESC
      LIMIT 200`,
    [id],
  ).rows.map((row) => {
    const reviewAlive = row.review_alive === true || row.review_alive === "t" || row.review_alive === 1;
    const gone = Boolean(row.source_gone_at) || !reviewAlive;
    return {
      ...row,
      source_gone: gone,
      review_alive: reviewAlive && !row.source_gone_at,
      project: row.project || (gone ? "Deleted project" : null),
      app_name: row.app_name || (gone ? "Deleted project" : null),
    };
  });
  return { entry, occurrences };
}
