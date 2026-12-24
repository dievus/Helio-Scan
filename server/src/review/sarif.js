import { mastgForFinding } from "../dynamic/mastg.js";
import { mastgIosForFinding } from "../dynamic/mastg-ios.js";

const MASVS_RULES = [
  { pattern: /exported|deep.?link|browsable|intent|component|provider/i, id: "MASVS-PLATFORM-1", title: "Platform interaction and exported components" },
  { pattern: /webview|javascript bridge|javascript interface/i, id: "MASVS-PLATFORM-2", title: "WebView and platform interaction" },
  { pattern: /backup|external storage|shared preference|clipboard|logging|temp file|secret|credential/i, id: "MASVS-STORAGE-1", title: "Sensitive data storage" },
  { pattern: /cleartext|hardcoded ip|loopback|emulator address|network security/i, id: "MASVS-NETWORK-1", title: "Network communication" },
  { pattern: /trust.?all|hostname verif|certificate validation|pinning|tls/i, id: "MASVS-NETWORK-2", title: "TLS and certificate validation" },
  { pattern: /weak crypt|md5|sha-?1|ecb|des\b/i, id: "MASVS-CRYPTO-1", title: "Cryptographic algorithms" },
  { pattern: /insecure random|random number/i, id: "MASVS-CRYPTO-2", title: "Random number generation" },
  { pattern: /raw sql|sqlite|sql injection/i, id: "MASVS-CODE-4", title: "Input validation and injection" },
  { pattern: /debuggable|debug certificate|test.?only|shared user|signature|tamper|root|emulator/i, id: "MASVS-RESILIENCE-1", title: "Resilience and tamper resistance" },
  { pattern: /min.?sdk|outdated android|sdk/i, id: "MASVS-PLATFORM-3", title: "Platform version and hardening" },
  { pattern: /sdk|tracker|analytics|advertis|permission|privacy/i, id: "MASVS-PRIVACY-1", title: "Privacy and data collection" },
  { pattern: /native|jni|dynamic load|reflection|command exec/i, id: "MASVS-CODE-1", title: "Native code and code execution" },
];

const OWASP_MOBILE_RULES = [
  { pattern: /credential|hardcoded|secret|token|password|api[ -]?key|key material|private key/i, id: "M1", title: "Improper Credential Usage" },
  { pattern: /dependency|supply|typosquat|sdk|tracker|signing|dynamic code|sbom|license/i, id: "M2", title: "Inadequate Supply Chain Security" },
  { pattern: /auth|idor|authorization|ownership|mass assignment|role|tenant|permission|binder|aidl|caller check/i, id: "M3", title: "Insecure Authentication/Authorization" },
  { pattern: /injection|sql|command|webview|path traversal|deserialization|xss|input|output/i, id: "M4", title: "Insufficient Input/Output Validation" },
  { pattern: /cleartext|tls|pinning|trust.?all|mixed content|token in url|http/i, id: "M5", title: "Insecure Communication" },
  { pattern: /privacy|pii|consent|tracking|backup|retention|att|logging|logcat/i, id: "M6", title: "Inadequate Privacy Controls" },
  { pattern: /binary|tamper|repackag|debuggable|debug certificate|asset|premium|dynamic code/i, id: "M7", title: "Insufficient Binary Protections" },
  { pattern: /misconfig|exported|debuggable|staging|dev mode|verbose|network security/i, id: "M8", title: "Security Misconfigurations" },
  { pattern: /storage|shared preference|sqlite|backup|external storage|cache|temp file|clipboard|keystore/i, id: "M9", title: "Insecure Data Storage" },
  { pattern: /crypto|md5|sha-?1|ecb|des\b|random|key|iv|predictable/i, id: "M10", title: "Insufficient Cryptography" },
];

const OWASP_BY_RULE = [
  [/^det\.apk\.(secrets|logging|binder)$/, ["M1"]],
  [/^det\.secret\./, ["M1"]],
  [/^det\.apk\.(dynamic_code|license|signing|debug_cert|high_value_assets)$/, ["M2", "M7"]],
  [/^det\.(deps|supply|license)\./, ["M2"]],
  [/^det\.route\.(idor|mass_assignment|auth)$/, ["M3"]],
  [/^det\.(app|apk)\.(sql_concat|command|raw_sql|webview)$/, ["M4"]],
  [/^det\.apk\.(cleartext|trust_all|pinning|weak_tls|token_url|mixed_content)$/, ["M5"]],
  [/^det\.app\.tls_verify_off$/, ["M5"]],
  [/^det\.apk\.(pii_logging|device_ids|contacts)$/, ["M6"]],
  [/^det\.privacy\./, ["M6"]],
  [/^det\.apk\.(debuggable|dev_flags)$/, ["M7", "M8"]],
  [/^det\.apk\.(exported|provider_uri|staging)$/, ["M8"]],
  [/^det\.android\.url_forwarding$/, ["M4", "M8"]],
  [/^det\.apk\.(backup|external_storage|temp_files|clipboard)$/, ["M6", "M9"]],
  [/^det\.apk\.(weak_crypto|insecure_random|predictable_key)$/, ["M10"]],
  [/^det\.app\.(weak_crypto|gcm_tag)$/, ["M10"]],
];

// Explicit title rules. OWASP Mobile categories overlap heavily, so the
// finding title is the most reliable signal and is checked before rule IDs and
// impact prose.
const OWASP_TITLE_OVERRIDES = [
  [/excessive (?:and )?dangerous permissions/i, "M6"],
  [/stored in shared preferences/i, "M9"],
  [/hardcoded (?:ip|host|address|endpoint)/i, "M8"],
  [/keyservice|key service|device_key|device key/i, "M1"],
  [/raw sql|sql injection|execsql|rawquery|sqlite/i, "M4"],
  [/binder|aidl/i, "M3"],
  [/mutable pendingintent/i, "M7"],
  [/cleartext|trust-?all|pinning|tls|ssl|url query|token in url/i, "M5"],
  [/tapjacking|hookable|hooking|frida|debug certificate|debuggable|dynamic[ _-]?code|tamper|repackag|client-side license|premium check|high-value assets?|signed with .*debug/i, "M7"],
  [/javascript execution|javascript bridge|webview|deserialization|command|path traversal|injection|xss/i, "M4"],
  [/backup|external storage|temporary file|clipboard|file read|local file/i, "M9"],
  [/contacts|sms|device identifiers|personal data|analytics|advertising|tracker|\bprivacy\b|\blogging\b|\bpii\b/i, "M6"],
  [/exported|components?|activity|service|provider|receiver|deep.?link|app link|oauth|manifest|staging|outdated android|android versions|min sdk|loopback|misconfig|pendingintent/i, "M8"],
  [/hardcoded|credential|api[ -]?key|access key|app key|secret|token|aws|firebase project identifiers/i, "M1"],
  [/math\.random|java\.util\.random|randomness|predictable|weak crypto|aes|ecb|md5|sha-?1|\bdes\b|key material|crypto/i, "M10"],
  [/dependency|supply|third-party sdk|librar(?:y|ies)|cve/i, "M2"],
  [/auth|permission|caller|idor|role|tenant/i, "M3"],
  [/crash|anr/i, "M8"],
];

const FAMILY_OWASP = {
  "secrets.hardcoded": "M1",
  "secrets.embedded_flag": "M1",
  "crypto.weak": "M10",
  "tls.trust_all": "M5",
  "tls.pinning_absent": "M5",
  "network.cleartext": "M5",
  "network.loopback": "M8",
  "android.debuggable": "M7",
  "android.backup": "M9",
  "android.external_storage": "M9",
  "android.temp_files": "M9",
  "android.exported_component": "M8",
  "android.deep_link": "M8",
  "android.webview": "M4",
  "android.dynamic_code": "M7",
  "android.entitlement": "M7",
  "android.permissions": "M6",
  "android.min_sdk": "M8",
  "android.shell": "M4",
  "storage.sql": "M4",
  "privacy.logging": "M6",
  "config.debug": "M8",
  "web.cors": "M8",
  "web.csrf": "M8",
  "web.injection": "M4",
  "supply.dependency": "M2",
  "supply.assets": "M7",
};

const OWASP_WEB_RULES = [
  { id: "A01", title: "Broken Access Control", pattern: /access control|authorization|authz|idor|ownership|role|tenant|permission|mass assignment|unauthenticated|csrf|websocket auth|graphql mutation/i },
  { id: "A02", title: "Cryptographic Failures", pattern: /credential|secret|token|password|api[ -]?key|private key|weak crypt|crypto|tls|ssl|cleartext|pinning|certificate|hash|encrypt|random/i },
  { id: "A03", title: "Injection", pattern: /injection|sql|command|eval|xss|deserialization|path traversal|template|ldap|xpath|html sink|sendfile/i },
  { id: "A04", title: "Insecure Design", pattern: /design|business logic|race|rate limit|license|syntax|parse|privacy/i },
  { id: "A05", title: "Security Misconfiguration", pattern: /misconfig|debug|dev mode|verbose|cors|header|nginx|docker|container|kubernetes|k8s|terraform|staging|environment|backup|file|metadata/i },
  { id: "A06", title: "Vulnerable and Outdated Components", pattern: /dependency|component|outdated|advisory|cve|license|copyleft/i },
  { id: "A07", title: "Identification and Authentication Failures", pattern: /authentication|session|jwt|login|mfa|password policy/i },
  { id: "A08", title: "Software and Data Integrity Failures", pattern: /integrity|supply chain|typosquat|lockfile|workflow_run|pull_request_target|ci\/cd|unpinned action|deserialization/i },
  { id: "A09", title: "Security Logging and Monitoring Failures", pattern: /logging|logcat|monitor|audit|pii/i },
  { id: "A10", title: "Server-Side Request Forgery", pattern: /ssrf|server-side request/i },
];

const OWASP_WEB_BY_RULE = [
  [/^det\.secret\./, ["A02"]],
  [/^det\.env\./, ["A05"]],
  [/^det\.file\.(private_key|credential)$/, ["A02"]],
  [/^det\.file\./, ["A05"]],
  [/^det\.app\.(tls_verify_off|weak_crypto|gcm_tag)$/, ["A02"]],
  [/^det\.app\.(sql_concat|command|eval|deserialization|html_sink|sendfile)$/, ["A03"]],
  [/^det\.app\.csrf_off$/, ["A01"]],
  [/^det\.app\./, ["A05"]],
  [/^det\.route\.(auth|idor|mass_assignment)$/, ["A01"]],
  [/^det\.route\.rate_limit$/, ["A04"]],
  [/^det\.route\./, ["A01"]],
  [/^det\.ci\.(expression_injection|pr_target|workflow_run|state_machine|pr_target_permissions)$/, ["A08"]],
  [/^det\.ci\./, ["A06"]],
  [/^det\.(docker|container|k8s|tf|nginx)\./, ["A05"]],
  [/^det\.shell\./, ["A03"]],
  [/^det\.api\.(openapi_http_server|grpc_plaintext|grpc_insecure)$/, ["A02"]],
  [/^det\.api\.(openapi_unauthenticated|websocket_auth|graphql_mutation_auth)$/, ["A01"]],
  [/^det\.api\./, ["A05"]],
  [/^det\.deps\./, ["A06"]],
  [/^det\.supply\./, ["A08"]],
  [/^det\.license\./, ["A06"]],
  [/^det\.privacy\./, ["A09"]],
  [/^det\.syntax\./, ["A04"]],
];

function owaspWebCategory(id) {
  const rule = OWASP_WEB_RULES.find((item) => item.id === id);
  return { id, title: rule?.title || "OWASP Top 10" };
}

export function owaspWebForFinding(finding = {}, family = null) {
  const ruleId = String(finding.rule_id || "");
  const title = String(finding.title || "");
  const mapped = OWASP_WEB_BY_RULE.find(([pattern]) => pattern.test(ruleId));
  if (mapped) return mapped[1].map((id) => owaspWebCategory(id));
  const matches = OWASP_WEB_RULES.filter((rule) => rule.pattern.test(`${title} ${finding.category || ""}`));
  const selected = matches.length ? matches : [{ id: "A05", title: "Security Misconfiguration" }];
  const seen = new Set();
  return selected.filter((rule) => {
    if (seen.has(rule.id)) return false;
    seen.add(rule.id);
    return true;
  }).map((rule) => ({ id: rule.id, title: rule.title }));
}

function owaspCategory(id) {
  const rule = OWASP_MOBILE_RULES.find((item) => item.id === id);
  return { id, title: rule?.title || "OWASP Mobile Top 10" };
}

export function owaspForFinding(finding = {}, family = null) {
  const ruleId = String(finding.rule_id || "");
  // The title decides the category. A broad category such as "privacy" used
  // to outrank the title and pull SDK supply-chain findings into M6.
  const title = String(finding.title || "");
  const headline = `${title} ${finding.category || ""}`;
  const titleOverride = OWASP_TITLE_OVERRIDES.find(([pattern]) => pattern.test(title));
  if (titleOverride) return [owaspCategory(titleOverride[1])];
  if (family && FAMILY_OWASP[family]) return [owaspCategory(FAMILY_OWASP[family])];
  const mapped = OWASP_BY_RULE.find(([pattern]) => pattern.test(ruleId));
  if (mapped) {
    return mapped[1].map((id) => owaspCategory(id));
  }
  // Fall back to the generic patterns, title first, then impact prose.
  const body = `${headline} ${finding.impact || ""}`;
  const matches = OWASP_MOBILE_RULES.filter((rule) => rule.pattern.test(headline));
  const fallback = matches.length ? matches : OWASP_MOBILE_RULES.filter((rule) => rule.pattern.test(body));
  const selected = fallback.length ? fallback : [{ id: "M8", title: "Security Misconfigurations" }];
  const seen = new Set();
  return selected
    .filter((rule) => {
      if (seen.has(rule.id)) return false;
      seen.add(rule.id);
      return true;
    })
    .map((rule) => ({ id: rule.id, title: rule.title }));
}

export function annotateOwaspCategories(findings = []) {
  for (const finding of findings) {
    finding.owasp = owaspForFinding(finding);
  }
}

export function masvsForFinding(finding = {}) {
  const text = `${finding.title || ""} ${finding.category || ""} ${finding.impact || ""}`;
  const matches = MASVS_RULES.filter((rule) => rule.pattern.test(text));
  const selected = matches.length ? matches : [{ id: "MASVS-CODE-1", title: "Code quality and security" }];
  const seen = new Set();
  return selected
    .filter((rule) => {
      if (seen.has(rule.id)) return false;
      seen.add(rule.id);
      return true;
    })
    .map((rule) => ({ id: rule.id, title: rule.title }));
}

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function buildSarif(document = {}, { review = {}, context = {} } = {}) {
  const findings = (Array.isArray(document.findings) ? document.findings : [])
    .filter((finding) => finding && !finding.false_positive);
  const iosPlatform = Boolean(context?.ios) || /\.ipa$/i.test(String(review?.filename || ""));
  const rules = new Map();
  const results = [];
  for (const finding of findings) {
    const masvs = Array.isArray(finding.masvs) && finding.masvs.length ? finding.masvs : masvsForFinding(finding);
    const mastg = Array.isArray(finding.mastg) && finding.mastg.length
      ? finding.mastg
      : iosPlatform ? mastgIosForFinding(finding) : mastgForFinding(finding);
    const primary = mastg[0] || { id: iosPlatform ? "MASTG-TEST-0000" : "MASTG-TEST-0000", title: iosPlatform ? "iOS security test" : "Android security test" };
    if (!rules.has(primary.id)) {
      rules.set(primary.id, {
        id: primary.id,
        name: primary.title.replace(/[^A-Za-z0-9]+/g, ""),
        shortDescription: { text: primary.title },
        helpUri: `https://mas.owasp.org/MASTG/tests/${iosPlatform ? "ios" : "android"}/`,
      });
    }
    const evidence = Array.isArray(finding.evidence) && finding.evidence.length ? finding.evidence[0] : null;
    const location = evidence?.path
      ? {
        physicalLocation: {
          artifactLocation: { uri: String(evidence.path) },
          region: {
            startLine: Number(evidence.line_start) || 1,
            endLine: Number(evidence.line_end) || Number(evidence.line_start) || 1,
            snippet: evidence.excerpt ? { text: String(evidence.excerpt).slice(0, 2000) } : undefined,
          },
        },
      }
      : undefined;
    results.push({
      ruleId: primary.id,
      level: sarifLevel(finding.severity),
      message: {
        text: `${finding.title || "Android finding"}${finding.impact ? `: ${String(finding.impact).slice(0, 1200)}` : ""}`,
      },
      ...(location ? { locations: [location] } : {}),
      properties: {
        severity: finding.severity || "unknown",
        owasp: (Array.isArray(finding.owasp) && finding.owasp.length ? finding.owasp : owaspForFinding(finding)).map((item) => item.id),
        confidence: finding.confidence || null,
        category: finding.category || null,
        status: finding.status || null,
        masvs: masvs.map((item) => item.id),
        mastg: mastg.map((item) => item.id),
        source: finding.source || "static",
      },
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "HelioScan",
          informationUri: "https://github.com/dievus/helio-scan",
          rules: [...rules.values()],
        },
      },
      results,
      properties: {
        review_id: review.id || null,
        project: context.project || review.app_name || review.project || null,
        scan_speed: review.scan_speed || null,
        generated_at: new Date().toISOString(),
      },
    }],
  };
}
