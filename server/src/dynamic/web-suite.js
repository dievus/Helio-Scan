import crypto from "node:crypto";
import { config } from "../config.js";
import { isInternalHost, isPrivateIp } from "../net/private-host.js";
import { owaspCoverage, wstgCoverage } from "./wstg.js";
import { refreshSummary, renumberDocument } from "../review/findings.js";

const BLOCKED_HOSTS = new Set(["169.254.169.254", "metadata.google.internal", "metadata", "instance-data", "100.100.100.200", "0.0.0.0", "::"]);

export const WEB_SUITE_CATALOG = [
  {
    id: "info",
    label: "Information gathering",
    description: "Fingerprint the target, inspect HTML, scripts, links, comments, robots.txt, sitemap.xml, and security.txt.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-INFO-01", "WSTG-INFO-02", "WSTG-INFO-05", "WSTG-INFO-06", "WSTG-INFO-07"],
    owasp: ["A05", "A06"],
  },
  {
    id: "config",
    label: "Configuration and deployment",
    description: "Check security headers, CORS, cookie flags, HTTP methods, directory listing, backups, and exposed configuration/API docs.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-CONF-01", "WSTG-CONF-02", "WSTG-CONF-04", "WSTG-CONF-07"],
    owasp: ["A05"],
  },
  {
    id: "error",
    label: "Error handling",
    description: "Probe malformed requests and diagnostic endpoints for stack traces, verbose errors, and debug exposure.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-ERRH-01", "WSTG-ERRH-02"],
    owasp: ["A05", "A09"],
  },
  {
    id: "tls",
    label: "Cryptography and transport",
    description: "Check TLS versions, ciphers, certificate trust, cleartext HTTP, mixed content, and sensitive data in URLs.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-CRYP-01", "WSTG-CRYP-02", "WSTG-CRYP-03", "WSTG-CRYP-04"],
    owasp: ["A02"],
  },
  {
    id: "auth",
    label: "Authentication",
    description: "Inspect login forms, CSRF tokens, authentication errors, SQL-injection login bypass, and login rate limiting.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-ATHN-01", "WSTG-ATHN-02", "WSTG-ATHN-03", "WSTG-ATHN-04", "WSTG-ATHN-07"],
    owasp: ["A07", "A03"],
  },
  {
    id: "identity",
    label: "Identity management",
    description: "Inspect registration, login, and password-recovery surfaces for enumeration, weak policy, and missing controls.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-IDNT-01", "WSTG-IDNT-02", "WSTG-IDNT-03", "WSTG-IDNT-04"],
    owasp: ["A07"],
  },
  {
    id: "session",
    label: "Session management",
    description: "Inspect cookie flags, session tokens, JWT headers/claims, CSRF tokens, and session lifetime.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-SESS-02", "WSTG-SESS-05", "WSTG-SESS-06", "WSTG-SESS-07"],
    owasp: ["A01", "A07"],
  },
  {
    id: "access",
    label: "Authorization",
    description: "Probe administrative endpoints, forced browsing, unauthenticated APIs, and object-level authorization.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-ATHZ-04"],
    owasp: ["A01"],
  },
  {
    id: "proxy",
    label: "Proxy request mutation",
    description: "Capture real same-origin requests and mutate query, form, JSON, header, and cookie inputs, replaying each request and comparing the response.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-INPV-01", "WSTG-INPV-05"],
    owasp: ["A03"],
  },
  {
    id: "input",
    label: "Input validation",
    description: "Reflected XSS, SQLi, open redirect, path traversal, command injection, SSTI, SSRF, XXE, NoSQL, LDAP, JNDI, and CRLF probes against query parameters and form fields.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-INPV-01", "WSTG-INPV-02", "WSTG-INPV-04", "WSTG-INPV-05", "WSTG-INPV-12", "WSTG-INPV-18", "WSTG-INPV-19"],
    owasp: ["A01", "A03", "A10"],
  },
  {
    id: "business",
    label: "Business logic",
    description: "Submit negative/zero quantities, price tampering, and coupon reuse probes. Requires state-changing testing.",
    kind: "http",
    safety: "state_changing",
    default: false,
    wstg: ["WSTG-BUSL-01", "WSTG-BUSL-02", "WSTG-BUSL-04"],
    owasp: ["A04"],
  },
  {
    id: "client",
    label: "Client-side testing",
    description: "Browser-driven DOM XSS, storage, CSP, clickjacking, mixed content, postMessage, and service worker checks.",
    kind: "browser",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-CLNT-01", "WSTG-CLNT-09", "WSTG-CLNT-11", "WSTG-CLNT-12"],
    owasp: ["A03", "A05"],
  },
  {
    id: "api",
    label: "API testing",
    description: "Discover OpenAPI/Swagger/GraphQL, test introspection, unauthenticated APIs, excessive data exposure, object authorization, rate limiting, mass assignment, and OAuth redirect/PKCE parameters.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-APIT-01", "WSTG-APIT-02", "WSTG-APIT-03"],
    owasp: ["A01", "A03", "A05"],
  },
  {
    id: "defenses",
    label: "Application defenses",
    description: "Fingerprint WAFs, CDNs, bot management, rate limiting, and security-header hardening. Reports observed defenses as inventory, not as vulnerabilities.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-INFO-02", "WSTG-CONF-01", "WSTG-CONF-07"],
    owasp: ["A05"],
  },
  {
    id: "exposure",
    label: "Content discovery and DAST",
    description: "Run ffuf content discovery and Nuclei exposure/misconfiguration/CVE templates.",
    kind: "tool",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-CONF-04", "WSTG-INFO-06"],
    owasp: ["A05", "A06"],
  },
  {
    id: "components",
    label: "Components and supply chain",
    description: "Inspect JavaScript libraries, third-party scripts, Subresource Integrity, and source maps.",
    kind: "http",
    safety: "read_only",
    default: true,
    wstg: ["WSTG-INFO-07", "WSTG-CLNT-11"],
    owasp: ["A06", "A08"],
  },
];

const WSTG_MODULE_MAP = [
  ["WSTG-INFO-01", "info"], ["WSTG-INFO-02", "info"], ["WSTG-INFO-05", "info"], ["WSTG-INFO-06", "info"], ["WSTG-INFO-07", "info"],
  ["WSTG-CONF-01", "config"], ["WSTG-CONF-02", "config"], ["WSTG-CONF-04", "config"], ["WSTG-CONF-07", "config"],
  ["WSTG-ERRH-01", "error"], ["WSTG-ERRH-02", "error"],
  ["WSTG-CRYP-01", "tls"], ["WSTG-CRYP-02", "tls"], ["WSTG-CRYP-03", "tls"], ["WSTG-CRYP-04", "tls"],
  ["WSTG-ATHN-01", "auth"], ["WSTG-ATHN-02", "auth"], ["WSTG-ATHN-03", "auth"], ["WSTG-ATHN-04", "auth"], ["WSTG-ATHN-07", "auth"],
  ["WSTG-IDNT-01", "identity"], ["WSTG-IDNT-02", "identity"], ["WSTG-IDNT-03", "identity"], ["WSTG-IDNT-04", "identity"],
  ["WSTG-SESS-02", "session"], ["WSTG-SESS-05", "session"], ["WSTG-SESS-06", "session"], ["WSTG-SESS-07", "session"],
  ["WSTG-ATHZ-01", "access"], ["WSTG-ATHZ-02", "access"], ["WSTG-ATHZ-03", "access"], ["WSTG-ATHZ-04", "access"],
  ["WSTG-INPV-01", "input"], ["WSTG-INPV-02", "input"], ["WSTG-INPV-04", "input"], ["WSTG-INPV-05", "input"], ["WSTG-INPV-12", "input"], ["WSTG-INPV-18", "input"], ["WSTG-INPV-19", "input"],
  ["WSTG-BUSL-01", "business"], ["WSTG-BUSL-02", "business"], ["WSTG-BUSL-04", "business"],
  ["WSTG-CLNT-01", "client"], ["WSTG-CLNT-09", "client"], ["WSTG-CLNT-11", "client"], ["WSTG-CLNT-12", "client"],
  ["WSTG-APIT-01", "api"], ["WSTG-APIT-02", "api"], ["WSTG-APIT-03", "api"],
];

export function webCoverageSummary(modules = []) {
  const enabled = new Set((Array.isArray(modules) ? modules : []).map((module) => module.id));
  const covered = [];
  const missing = [];
  for (const [id, module] of WSTG_MODULE_MAP) {
    (enabled.has(module) ? covered : missing).push({ id, module });
  }
  return {
    covered,
    missing,
    owasp: {
      A01: enabled.has("access") || enabled.has("input"),
      A02: enabled.has("tls") || enabled.has("session"),
      A03: enabled.has("input") || enabled.has("api"),
      A04: enabled.has("business"),
      A05: enabled.has("config") || enabled.has("error") || enabled.has("client"),
      A06: enabled.has("components") || enabled.has("exposure"),
      A07: enabled.has("auth") || enabled.has("identity") || enabled.has("session"),
      A08: enabled.has("components"),
      A09: enabled.has("error"),
      A10: enabled.has("input"),
    },
  };
}

function normalizeAllowedHosts(allowedHosts) {
  return (Array.isArray(allowedHosts) ? allowedHosts : [])
    .map((item) => String(item || "").trim().toLowerCase())
    .filter(Boolean);
}

export function normalizeWebTarget(raw, { allowedHosts = [] } = {}) {
  let url;
  try {
    url = new URL(String(raw || "").trim());
  } catch {
    throw Object.assign(new Error("Target must be a valid http(s) URL."), { status: 400 });
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw Object.assign(new Error("Target must use http or https."), { status: 400 });
  }
  if (url.username || url.password) {
    throw Object.assign(new Error("Do not put credentials in the target URL."), { status: 400 });
  }
  const host = url.hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  const allowed = new Set([...normalizeAllowedHosts(allowedHosts)]);
  const configuredOrigin = (() => {
    try { return new URL(config.publicBaseUrl).origin; } catch { return null; }
  })();
  const isAppOrigin = Boolean(configuredOrigin && url.origin === configuredOrigin);
  if (BLOCKED_HOSTS.has(host)) {
    throw Object.assign(new Error("That target host is blocked."), { status: 400 });
  }
  if (isInternalHost(host) && !isAppOrigin && !allowed.has(host)) {
    throw Object.assign(new Error("Private, loopback, and internal targets are blocked unless the host is in the allowed-hosts list."), { status: 400 });
  }
  if (isPrivateIp(host) && !isAppOrigin && !allowed.has(host)) {
    throw Object.assign(new Error("Private, loopback, and internal targets are blocked unless the host is in the allowed-hosts list."), { status: 400 });
  }
  return {
    href: url.href.replace(/\/+$/, ""),
    origin: url.origin,
    host,
    basePath: url.pathname.replace(/\/+$/, ""),
    isAppOrigin,
  };
}

export function buildWebSuite({
  target,
  requested = [],
  auth = {},
  allowStateChanging = false,
  allowedHosts = [],
  maxRequests = 300,
  staticHints = [],
} = {}) {
  const normalizedTarget = normalizeWebTarget(target, { allowedHosts });
  const hasAuth = Boolean(
    auth && (
      auth.mode === "login"
      || auth.mode === "headers"
      || auth.mode === "cookie"
      || (auth.headers && Object.keys(auth.headers).length)
      || (auth.cookies && Object.keys(auth.cookies).length)
      || auth.token
    ),
  );
  const requestedSet = new Set(Array.isArray(requested) && requested.length
    ? requested
    : WEB_SUITE_CATALOG.filter((entry) => entry.default !== false).map((entry) => entry.id));
  if (hasAuth) requestedSet.add("auth");
  const modules = WEB_SUITE_CATALOG
    .filter((entry) => requestedSet.has(entry.id))
    .map((entry) => ({
      id: entry.id,
      label: entry.label,
      kind: entry.kind,
      safety: entry.safety,
      wstg: entry.wstg,
      owasp: entry.owasp,
    }));
  return {
    target: normalizedTarget,
    modules,
    auth: auth && typeof auth === "object" ? auth : {},
    allowStateChanging: Boolean(allowStateChanging),
    allowedHosts: normalizeAllowedHosts(allowedHosts),
    maxRequests: Math.max(1, Math.min(2000, Number(maxRequests) || 300)),
    staticHints: Array.isArray(staticHints) ? staticHints.slice(0, 60) : [],
    coverage: webCoverageSummary(modules),
  };
}

export function webScanSummary(modules = []) {
  const counts = { total: modules.length, confirmed: 0, completed: 0, not_reproduced: 0, inconclusive: 0, skipped: 0, failed: 0 };
  for (const module of modules) {
    if (counts[module.status] != null) counts[module.status] += 1;
  }
  return counts;
}

function nextFindingId(findings, severity = "medium") {
  const used = new Set(findings.map((finding) => finding.id));
  let index = 1;
  while (used.has(`WEB-${String(index).padStart(2, "0")}`)) index += 1;
  return `WEB-${String(index).padStart(2, "0")}`;
}

function normalizeEvidence(items) {
  return (Array.isArray(items) ? items : items ? [items] : []).slice(0, 5).map((item) => ({
    path: String(item?.path || item?.url || "web-scan").slice(0, 500),
    line_start: Number(item?.line_start) || 1,
    line_end: Number(item?.line_end) || 1,
    excerpt: String(item?.excerpt || "").slice(0, 4000),
    claim: String(item?.claim || "Observed during web application testing.").slice(0, 500),
    runtime: true,
  }));
}

export function applyWebScanResults({ document, modules = [], target = "web://local", review = null } = {}) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  let added = 0;
  let updated = 0;
  let removed = 0;
  const newKeys = new Set();
  for (const module of modules) {
    for (const raw of Array.isArray(module.findings) ? module.findings : []) {
      newKeys.add(String(raw.key || `${module.id}:${raw.title}`).slice(0, 300));
    }
  }
  // Remove web scan findings from earlier runs that this run no longer
  // reproduces. Findings from other sources and manually triaged findings are
  // left untouched.
  for (let index = findings.length - 1; index >= 0; index -= 1) {
    const finding = findings[index];
    const isWeb = finding.source === "web_scan" || finding.dynamic_validation?.kind === "web_scan";
    if (isWeb && finding.web_key && !newKeys.has(finding.web_key)) {
      findings.splice(index, 1);
      removed += 1;
    }
  }
  const byKey = new Map();
  for (const finding of findings) {
    if (finding.web_key) byKey.set(finding.web_key, finding);
  }
  for (const module of modules) {
    const moduleFindings = Array.isArray(module.findings) ? module.findings : [];
    for (const raw of moduleFindings) {
      const key = String(raw.key || `${module.id}:${raw.title}`).slice(0, 300);
      const exercised = module.coverage?.exercised === true
        || ["confirmed", "not_reproduced", "failed", "inconclusive"].includes(module.status);
      const validationStatus = module.status
        || raw.status
        || (exercised ? "inconclusive" : "needs_validation");
      const validation = {
        kind: "web_scan",
        status: validationStatus,
        scope: validationStatus === "confirmed" && exercised ? "direct" : undefined,
        reason: module.reason || null,
        runner: "web",
        module: module.id,
        module_label: module.label,
        wstg: module.wstg || raw.wstg || [],
        owasp: module.owasp || raw.owasp || [],
        observations: Array.isArray(module.observations) ? module.observations.slice(0, 50) : [],
        target: typeof target === "string" ? target : target?.href || null,
        checked_at: new Date().toISOString(),
      };
      const existing = byKey.get(key);
      if (existing) {
        existing.dynamic_validation = validation;
        existing.wstg = raw.wstg || existing.wstg || [];
        existing.owasp = raw.owasp || existing.owasp || [];
        if (["critical", "high", "medium", "low"].includes(raw.severity)) existing.severity = raw.severity;
        if (raw.confidence) existing.confidence = raw.confidence;
        if (Array.isArray(raw.cwe) && raw.cwe.length) existing.cwe = raw.cwe;
        if (!existing.proof_of_concept && raw.proof_of_concept) existing.proof_of_concept = raw.proof_of_concept;
        if (raw.remediation && typeof raw.remediation === "object") existing.remediation = raw.remediation;
        const evidence = normalizeEvidence(raw.evidence);
        existing.evidence = [...(existing.evidence || []), ...evidence.filter((item) => !(existing.evidence || []).some((old) => old.path === item.path && old.excerpt === item.excerpt))].slice(0, 10);
        updated += 1;
        continue;
      }
      const finding = {
        id: nextFindingId(findings, raw.severity),
        severity: ["critical", "high", "medium", "low"].includes(raw.severity) ? raw.severity : "medium",
        category: raw.category || "security",
        title: String(raw.title || `${module.label} finding`).slice(0, 300),
        impact: String(raw.impact || "Observed during web application testing.").slice(0, 2000),
        evidence: normalizeEvidence(raw.evidence),
        recommendation: String(raw.recommendation || "Review the affected endpoint and apply the appropriate remediation.").slice(0, 2000),
        effort: "M",
        owner: "Web",
        verification: "Re-run the web scan module and confirm the finding is no longer reproducible.",
        confidence: raw.confidence || "medium",
        status: ["confirmed", "partially_confirmed", "needs_validation", "accepted", "not_reproduced", "inconclusive"].includes(raw.status)
          ? (raw.status === "confirmed" && !exercised ? "needs_validation" : raw.status)
          : (validationStatus === "confirmed" ? "confirmed" : "needs_validation"),
        source: "web_scan",
        sources: ["web_scan"],
        web_key: key,
        wstg: raw.wstg || module.wstg || [],
        owasp: raw.owasp || module.owasp || [],
        cwe: raw.cwe || [],
        proof_of_concept: raw.proof_of_concept || null,
        remediation: raw.remediation && typeof raw.remediation === "object"
          ? raw.remediation
          : {
            kind: "manual",
            summary: String(raw.recommendation || "Apply the recommended remediation.").slice(0, 1000),
            status: "needs_validation",
          },
        dynamic_validation: validation,
      };
      findings.push(finding);
      byKey.set(key, finding);
      added += 1;
    }
  }
  if (document && Array.isArray(document.findings)) document.findings = findings;
  renumberDocument(document);
  refreshSummary(document);
  return { added, updated, removed, findings };
}

export function webScanReport(modules = [], target = null) {
  return {
    target: typeof target === "string" ? target : target?.href || null,
    counts: webScanSummary(modules),
    modules,
    wstg: wstgCoverage(modules),
    owasp: owaspCoverage(modules),
  };
}
