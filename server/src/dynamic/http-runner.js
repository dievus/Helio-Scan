import { CREDENTIAL_VALUES, replaceCredentialMarkers } from "./credential-markers.js";
export { CREDENTIAL_VALUES };
import { config } from "../config.js";
import { internalTarget } from "./target.js";
import { isInternalHost } from "../net/private-host.js";

// Authorized local targets commonly use self-signed certificates. Node fetch
// validates TLS by default, which would block dynamic verification before a
// PoC can run. Keep it permissive by default; set
// DYNAMIC_VERIFY_INSECURE_TLS=false to enforce certificate validation.
if (config.dynamicVerifyInsecureTls) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

const MAX_BODY_BYTES = 64 * 1024;
const MAX_STORED_BODY = 4000;
const MAX_STEPS = 25;
const POC_SAFETY_ORDER = { read_only: 0, state_changing: 1, destructive: 2 };
const MAX_EXTRACTED = 20;
const ALLOWED_METHODS = new Set(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]);
const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const FORBIDDEN_HEADERS = new Set([
  "host", "content-length", "transfer-encoding", "connection", "upgrade",
  "proxy-authorization", "proxy-authenticate", "te", "trailer",
]);
// Cookie is a normal request header. It is redacted from stored evidence.
const REDACTED_HEADERS = new Set(["authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"]);
const BLOCKED_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata",
  "instance-data",
  "100.100.100.200",
  "0.0.0.0",
  "::",
]);

function stringValue(value, max = 4000) {
  return String(value ?? "").trim().slice(0, max);
}

export function abortError() {
  const error = new Error("Verification cancelled.");
  error.name = "AbortError";
  return error;
}

export function abortableSleep(ms, signal) {
  if (signal?.aborted) return Promise.reject(abortError());
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    function onAbort() {
      clearTimeout(timer);
      reject(abortError());
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function combineSignals(...signals) {
  if (typeof AbortSignal.any === "function") return AbortSignal.any(signals);
  const controller = new AbortController();
  for (const signal of signals) {
    if (signal.aborted) {
      controller.abort();
      break;
    }
    signal.addEventListener("abort", () => controller.abort(), { once: true });
  }
  return controller.signal;
}

export function normalizeTarget(raw) {
  let url;
  try {
    const text = String(raw || "").trim().replace(/^(https?:\/\/)+/i, (match) => (/^https:\/\//i.test(match) ? "https://" : "http://"));
    url = new URL(text);
  } catch {
    throw new Error("Target must be a valid http(s) URL.");
  }
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Target must use http or https.");
  if (url.username || url.password) throw new Error("Do not put credentials in the target URL.");
  const host = url.hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  if (BLOCKED_HOSTS.has(host)) throw new Error("That target host is blocked.");
  const configuredOrigin = (() => {
    try { return new URL(config.publicBaseUrl).origin; } catch { return null; }
  })();
  const isAppOrigin = Boolean(configuredOrigin && url.origin === configuredOrigin);
  const basePath = url.pathname.replace(/\/+$/, "");
  return {
    href: url.href.replace(/\/+$/, ""),
    origin: url.origin,
    basePath,
    isAppOrigin,
  };
}

export function tokenizeShell(input) {
  const text = String(input || "").replace(/\\\r?\n/g, " ");
  const tokens = [];
  let current = "";
  let quote = null;
  let escaped = false;
  for (const character of text) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "\\") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (character === quote) quote = null;
      else current += character;
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      continue;
    }
    if (/\s/.test(character)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += character;
  }
  if (current) tokens.push(current);
  return tokens;
}

export function parseCurl(code) {
  const text = String(code || "").replace(/\\\r?\n/g, " ");
  const lines = text.split(/\r?\n/).filter((line) => /\bcurl\b/.test(line));
  const line = lines[0] || text;
  const curlIndex = line.search(/\bcurl\b/);
  if (curlIndex < 0) return null;
  const tokens = tokenizeShell(line.slice(curlIndex)).slice(1);
  const headers = {};
  let method = null;
  let url = null;
  let body = null;
  let cookie = null;
  let userAgent = null;
  let insecure = false;
  let unsupported = null;

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    const next = tokens[index + 1];
    if (token === "-X" || token === "--request") {
      method = String(next || "").toUpperCase();
      index += 1;
    } else if (token === "-H" || token === "--header") {
      const raw = String(next || "");
      const colon = raw.indexOf(":");
      if (colon > 0) headers[raw.slice(0, colon).trim()] = raw.slice(colon + 1).trim();
      index += 1;
    } else if (token === "-d" || token === "--data" || token === "--data-raw" || token === "--data-binary" || token === "--data-urlencode") {
      body = String(next ?? "");
      if (!method) method = "POST";
      index += 1;
    } else if (token === "--json") {
      body = String(next ?? "");
      if (!method) method = "POST";
      if (!Object.keys(headers).some((name) => name.toLowerCase() === "content-type")) {
        headers["Content-Type"] = "application/json";
      }
      index += 1;
    } else if (token === "-F" || token === "--form") {
      unsupported = "Multipart form probes are not supported in this verification run.";
      index += 1;
    } else if (token === "-u" || token === "--user") {
      const credentials = String(next || "");
      headers.Authorization = `Basic ${Buffer.from(credentials).toString("base64")}`;
      index += 1;
    } else if (token === "-b" || token === "--cookie") {
      cookie = String(next || "");
      index += 1;
    } else if (token === "-A" || token === "--user-agent") {
      userAgent = String(next || "");
      index += 1;
    } else if (token === "-I" || token === "--head") {
      method = "HEAD";
    } else if (token === "-k" || token === "--insecure") {
      insecure = true;
    } else if (token === "--url") {
      url = String(next || "");
      index += 1;
    } else if (token === "-o" || token === "--output" || token === "--max-time" || token === "-m") {
      index += 1;
    } else if (["-s", "-S", "-i", "-v", "-L", "--silent", "--show-error", "--include", "--verbose", "--location", "--compressed"].includes(token)) {
      // No value.
    } else if (!token.startsWith("-") && !url) {
      url = token;
    }
  }

  if (cookie) headers.Cookie = cookie;
  if (userAgent) headers["User-Agent"] = userAgent;
  if (!method) method = body != null ? "POST" : "GET";
  if (!url) return null;
  return { method, url, headers, body, insecure, unsupported };
}

const VARIABLE_ALIASES = {
  TARGET_EMAIL: ["email", "EMAIL", "target_email", "admin_email"],
  EMAIL: ["TARGET_EMAIL", "email", "target_email", "admin_email"],
  ADMIN_EMAIL: ["email", "EMAIL", "target_email", "admin_email"],
  ORG_ADMIN_TOKEN: ["admin_token", "org_admin_token", "orgadmin_token", "token"],
  MUST_CHANGE_TOKEN: ["must_change_token", "change_token", "changetoken", "token"],
  ADMIN_TOKEN: ["org_admin_token", "admin_token", "token"],
  TOKEN: ["magic_token", "MAGIC_TOKEN", "access_token", "token"],
  MAGIC_TOKEN: ["magic_token", "MAGIC_TOKEN"],
  CHANGE_TOKEN: ["must_change_token", "change_token", "token"],
};

function resolveVariable(name, variables) {
  if (variables && Object.prototype.hasOwnProperty.call(variables, name)) {
    const direct = variables[name];
    if (direct !== undefined && direct !== null && String(direct).trim() !== "") return direct;
  }
  const aliases = VARIABLE_ALIASES[String(name).toUpperCase()] || [];
  for (const alias of aliases) {
    if (variables && Object.prototype.hasOwnProperty.call(variables, alias)) {
      const direct = variables[alias];
      if (direct !== undefined && direct !== null && String(direct).trim() !== "") return direct;
    }
    const match = Object.keys(variables || {}).find((key) => key.toLowerCase() === alias.toLowerCase());
    if (match) {
      const value = variables[match];
      if (value !== undefined && value !== null && String(value).trim() !== "") return value;
    }
  }
  return undefined;
}

export function replacePlaceholders(value, variables, targetHref) {
  let text = String(value ?? "");
  const names = new Set([
    ...Object.keys(variables || {}),
    ...findUnresolvedPlaceholders(text),
  ]);
  for (const name of names) {
    const replacement = name === "BASE_URL" ? targetHref : resolveVariable(name, variables);
    if (replacement === undefined || replacement === null) continue;
    const safeName = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const replacementText = String(replacement);
    text = text.replace(new RegExp(`<${safeName}>`, "g"), replacementText);
    text = text.replace(new RegExp(`\\$\\{${safeName}\\}`, "g"), replacementText);
    text = text.replace(new RegExp(`\\{\\{\\s*${safeName}\\s*\\}\\}`, "g"), replacementText);
  }
  const credentials = variables && typeof variables === "object" ? variables[CREDENTIAL_VALUES] : null;
  if (credentials && typeof credentials === "object") text = replaceCredentialMarkers(text, credentials);
  return text;
}

function normalizeRedactedPlaceholders(value) {
  return String(value || "")
    .replace(/<REDACTED_(?:TOKEN|JWT|API_KEY|AWS_KEY)>/g, "<TOKEN>")
    .replace(/<REDACTED_PRIVATE_KEY>/g, "<PRIVATE_KEY>")
    .replace(/<REDACTED>/g, "<TOKEN>");
}

export function findUnresolvedPlaceholders(value) {
  const text = String(value || "");
  const names = new Set();
  const pattern = /<([A-Za-z_][A-Za-z0-9_]*)>|\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}|\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
  let match;
  while ((match = pattern.exec(text))) {
    names.add(match[1] || match[2] || match[3]);
  }
  return [...names];
}

function missingPlaceholderReason(location, names) {
  if (!names.length) return null;
  return `Unresolved placeholder${names.length === 1 ? "" : "s"} in ${location}: ${names.map((name) => `<${name}>`).join(", ")}. These values are not present in the uploaded source. Provide test data if you have it, or skip this PoC.`;
}

const RESPONSE_SECRET_PATTERNS = [
  ["AWS access key", /\bAKIA[0-9A-Z]{16}\b/],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["Stripe live key", /\bsk_live_[0-9A-Za-z]{20,}\b/],
  ["GitHub token", /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/],
  ["Slack token", /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/],
  ["JWT", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
  ["Private key", /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/],
];
const RESPONSE_ASSIGNMENT = /(password|passwd|pwd|secret|(?:access|refresh|id)[_-]?token|token|api[_-]?key|session|cookie|authorization)\b["']?\s*[=:]\s*["']?([^\s"',;]{6,})/gi;

export function extractResponseSecrets(text, label = "HTTP response") {
  const output = [];
  const seen = new Set();
  const body = String(text || "");
  for (const [kind, pattern] of RESPONSE_SECRET_PATTERNS) {
    const match = pattern.exec(body);
    if (!match) continue;
    const key = `${kind}:${match[0]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    output.push({ source: "http-response", kind, label, value: match[0], metadata: {} });
    if (output.length >= 20) return output;
  }
  let match;
  while ((match = RESPONSE_ASSIGNMENT.exec(body)) && output.length < 20) {
    const key = `${match[1].toLowerCase()}:${match[2]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    output.push({
      source: "http-response",
      kind: "response-assignment",
      label: `${match[1]} in ${label}`,
      value: match[2],
      metadata: {},
    });
  }
  return output;
}

export function redactText(value) {
  return String(value || "")
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "<REDACTED_PRIVATE_KEY>")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "<REDACTED_AWS_KEY>")
    .replace(/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, "<REDACTED_TOKEN>")
    .replace(/\bsk-[A-Za-z0-9]{20,}\b/g, "<REDACTED_API_KEY>")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "<REDACTED_JWT>")
    .replace(/(Bearer\s+)[A-Za-z0-9._-]{12,}/gi, "$1<REDACTED_TOKEN>")
    .replace(/((?:password|passwd|pwd|token|api[_-]?key|secret)=)[^&\s]+/gi, "$1<REDACTED>");
}

export function redactHeaders(headers = {}) {
  const output = {};
  for (const [name, value] of Object.entries(headers)) {
    const sensitive = REDACTED_HEADERS.has(name.toLowerCase()) || /(auth|token|key|secret|session|cookie)/i.test(name);
    output[name] = sensitive ? "<REDACTED>" : redactText(value).slice(0, 1000);
  }
  return output;
}

async function readLimited(response, maxBytes) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  while (size < maxBytes) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    const remaining = maxBytes - size;
    const chunk = value.length > remaining ? value.slice(0, remaining) : value;
    chunks.push(Buffer.from(chunk));
    size += chunk.length;
    if (value.length > remaining) break;
  }
  try { await reader.cancel(); } catch { /* ignore */ }
  return Buffer.concat(chunks).toString("utf8");
}

function statusList(value) {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => Number(item))
    .filter((item) => Number.isInteger(item) && item >= 100 && item <= 599)
    .slice(0, 10);
}

function markerList(value) {
  if (value == null) return [];
  const items = Array.isArray(value) ? value : [value];
  return items
    .map((item) => stringValue(item, 500))
    .filter(Boolean)
    .slice(0, 10);
}

function normalizeExpect(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const expect = {};
  const statusIn = statusList(raw.status_in ?? raw.status);
  if (statusIn.length) expect.status_in = statusIn;
  const statusFixed = statusList(raw.status_fixed ?? raw.fixed_status_in);
  if (statusFixed.length) expect.status_fixed = statusFixed;
  const bodyContains = markerList(raw.body_contains ?? raw.body_contains_any);
  if (bodyContains.length) expect.body_contains = bodyContains;
  const bodyNotContains = markerList(raw.body_not_contains);
  if (bodyNotContains.length) expect.body_not_contains = bodyNotContains;
  const bodyFixed = markerList(raw.body_fixed ?? raw.fixed_body_contains);
  if (bodyFixed.length) expect.body_fixed = bodyFixed;
  if (raw.headers && typeof raw.headers === "object" && !Array.isArray(raw.headers)) {
    expect.headers = Object.fromEntries(
      Object.entries(raw.headers)
        .map(([name, value]) => [String(name || ""), markerList(value)])
        .filter(([name, values]) => name && values.length),
    );
  }
  if (raw.headers_not && typeof raw.headers_not === "object" && !Array.isArray(raw.headers_not)) {
    expect.headers_not = Object.fromEntries(
      Object.entries(raw.headers_not)
        .map(([name, value]) => [String(name || ""), markerList(value)])
        .filter(([name, values]) => name && values.length),
    );
  }
  return Object.keys(expect).length ? expect : null;
}

function normalizeExtract(raw) {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((item) => item && typeof item === "object" && !Array.isArray(item))
    .map((item) => {
      const name = stringValue(item.name, 80);
      const from = stringValue(item.from, 20).toLowerCase();
      if (!name || !["json", "body", "header", "cookie"].includes(from)) return null;
      return {
        name,
        from,
        path: stringValue(item.path, 300) || null,
        regex: stringValue(item.regex, 500) || null,
        header: stringValue(item.header, 120) || null,
        cookie: stringValue(item.cookie, 120) || null,
      };
    })
    .filter(Boolean)
    .slice(0, MAX_EXTRACTED);
}

function normalizeStep(raw, index) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const method = String(raw.method || (raw.body != null ? "POST" : "GET")).toUpperCase();
  if (!ALLOWED_METHODS.has(method)) return { invalid: `Unsupported HTTP method: ${method}.` };
  const path = stringValue(raw.path ?? raw.url, 2000);
  if (!path) return { invalid: `Step ${index + 1} has no path.` };
  return {
    id: stringValue(raw.id, 60) || `step-${index + 1}`,
    method,
    path,
    headers: raw.headers && typeof raw.headers === "object" && !Array.isArray(raw.headers) ? { ...raw.headers } : {},
    body: raw.body == null ? null : raw.body,
    follow_redirects: Boolean(raw.follow_redirects),
    extract: normalizeExtract(raw.extract ?? raw.save),
    expect: normalizeExpect(raw.expect),
    expect_fixed: normalizeExpect(raw.expect_fixed),
  };
}

function topLevelExpectations(poc) {
  const request = poc.request && typeof poc.request === "object" ? poc.request : {};
  const vulnerable = {};
  const fixed = {};
  const vulnerableStatuses = [
    ...statusList(request.expected_status_vulnerable),
    ...statusList(poc.expected_status_vulnerable),
  ];
  const fixedStatuses = [
    ...statusList(request.expected_status_fixed),
    ...statusList(poc.expected_status_fixed),
  ];
  if (vulnerableStatuses.length) vulnerable.status_in = [...new Set(vulnerableStatuses)];
  if (fixedStatuses.length) fixed.status_in = [...new Set(fixedStatuses)];
  const vulnerableBody = markerList(request.expected_vulnerable_body ?? poc.expected_vulnerable_body);
  const fixedBody = markerList(request.expected_fixed_body ?? poc.expected_fixed_body);
  if (vulnerableBody.length) vulnerable.body_contains = vulnerableBody;
  if (fixedBody.length) fixed.body_contains = fixedBody;
  return {
    vulnerable: Object.keys(vulnerable).length ? vulnerable : null,
    fixed: Object.keys(fixed).length ? fixed : null,
  };
}

export function buildHttpPoC(finding, { target, variables = {}, headers = {} }) {
  const poc = finding.proof_of_concept || {};
  if (!poc || poc.type !== "http") return { skip: "Not an HTTP proof of concept." };
  if (poc.status === "omitted_for_safety") return { skip: "PoC was omitted for safety." };
  if (poc.safety === "destructive") return { skip: "Destructive PoCs are not executed." };
  const capturedPlaceholders = String(poc.code || "").match(/<CAPTURED_[A-Z_]+>/gi) || [];
  if (capturedPlaceholders.length) {
    return {
      skip: `The PoC depends on an unresolved captured credential (${[...new Set(capturedPlaceholders)].join(", ")}). Capture a real session header from the app or provide the value before running dynamic verification.`,
      missing: [...new Set(capturedPlaceholders)],
    };
  }

  let rawSteps = null;
  if (Array.isArray(poc.request?.steps) && poc.request.steps.length) {
    rawSteps = poc.request.steps;
  } else if (poc.request && (poc.request.path || poc.request.steps === undefined && poc.request.method)) {
    rawSteps = [{ ...poc.request, id: "request" }];
  } else if (poc.code) {
    const parsed = parseCurl(poc.code);
    if (!parsed) return { skip: "The PoC does not contain a parseable curl request." };
    if (parsed.unsupported) return { skip: parsed.unsupported };
    if (parsed.insecure) return { skip: "TLS verification cannot be disabled for this verification run." };
    rawSteps = [{
      id: "request",
      method: parsed.method,
      path: parsed.url,
      headers: parsed.headers,
      body: parsed.body,
    }];
  }
  if (!rawSteps || !rawSteps.length) {
    return { skip: "No structured request or curl command is available." };
  }
  if (rawSteps.length > MAX_STEPS) {
    return { skip: `PoC has ${rawSteps.length} steps; the limit is ${MAX_STEPS}.` };
  }

  const steps = [];
  for (let index = 0; index < rawSteps.length; index += 1) {
    const step = normalizeStep(rawSteps[index], index);
    if (!step) return { skip: `Step ${index + 1} is not a valid object.` };
    if (step.invalid) return { skip: step.invalid };
    steps.push(step);
  }

  const fallback = topLevelExpectations(poc);
  const last = steps[steps.length - 1];
  if (!last.expect && fallback.vulnerable) last.expect = fallback.vulnerable;
  if (!last.expect_fixed && fallback.fixed) last.expect_fixed = fallback.fixed;

  const rawCleanup = Array.isArray(poc.request?.cleanup) ? poc.request.cleanup : [];
  const cleanup = [];
  for (let index = 0; index < rawCleanup.length && index < 10; index += 1) {
    const step = normalizeStep(rawCleanup[index], index);
    if (!step || step.invalid) continue;
    cleanup.push(step);
  }

  const declaration = POC_SAFETY_ORDER[poc.safety] ?? 0;
  const stateChanging = steps.some((step) => STATE_CHANGING_METHODS.has(step.method));
  return {
    steps,
    cleanup,
    variables: { ...variables },
    defaultHeaders: headers && typeof headers === "object" ? { ...headers } : {},
    safety: stateChanging && declaration < 1 ? "state_changing" : (poc.safety || "read_only"),
    title: poc.title || finding.title,
  };
}

function prepareHeaders(defaultHeaders, requestHeaders, variables, target) {
  const merged = {};
  for (const source of [defaultHeaders, requestHeaders]) {
    for (const [name, value] of Object.entries(source || {})) {
      const headerName = String(name || "").trim();
      if (!headerName || FORBIDDEN_HEADERS.has(headerName.toLowerCase())) continue;
      if (!/^[A-Za-z0-9!#$%&'*+\-.^_|~]+$/.test(headerName)) {
        return { skip: `Invalid header name: ${headerName}.` };
      }
      const replaced = replacePlaceholders(normalizeRedactedPlaceholders(value), variables, target.href);
      const missing = findUnresolvedPlaceholders(replaced);
      if (missing.length) {
        if (missing.every((name) => /^REDACTED/i.test(name))) continue;
        return { skip: missingPlaceholderReason(`header ${headerName}`, missing), missing };
      }
      if (/[\r\n]/.test(String(replaced))) return { skip: `Invalid newline in header ${headerName}.` };
      merged[headerName] = String(replaced);
    }
  }
  return { headers: merged };
}

function buildUrl(rawUrl, target) {
  try {
    if (/^https?:\/\//i.test(rawUrl)) return new URL(rawUrl);
    const pathPart = rawUrl.startsWith("/") ? rawUrl : `/${rawUrl}`;
    return new URL(`${target.basePath}${pathPart}`, target.origin);
  } catch {
    return null;
  }
}

function targetIsHttp(target) {
  try {
    return /^https?:$/i.test(new URL(String(target?.href || "")).protocol);
  } catch {
    return false;
  }
}

export function buildStepRequest(step, target, variables, defaultHeaders, cookieJar) {
  if (!target || !target.origin) {
    return { skip: "No HTTP target origin is configured for this verification; HTTP checks require an explicit http(s) target URL." };
  }
  const prepared = prepareHeaders(defaultHeaders, step.headers, variables, target);
  if (prepared.skip) return prepared;
  const rawUrl = replacePlaceholders(normalizeRedactedPlaceholders(step.path), variables, target.href);
  const missingUrl = findUnresolvedPlaceholders(rawUrl);
  if (missingUrl.length) return { skip: missingPlaceholderReason(`step ${step.id} URL`, missingUrl), missing: missingUrl };
  const url = buildUrl(rawUrl, target);
  if (!url) return { skip: `Could not build a request URL from ${rawUrl}.` };
  if (url.origin !== target.origin) {
    // PoCs are often generated against a local lab origin (localhost,
    // 127.0.0.1, host.docker.internal). When the operator retargets the scan
    // to a container-reachable address, keep the path and query but move the
    // request onto the approved target origin. Non-internal origins are still
    // rejected.
    //
    // Android verification uses a placeholder target (android://...). Absolute
    // internal lab URLs must stay intact; rewriting them onto local-emulator
    // produces http://local-emulator/... and fails with "fetch failed".
    if (!isInternalHost(url.hostname)) {
      return { skip: "Request URL is outside the approved target origin." };
    }
    if (targetIsHttp(target)) {
      const targetUrl = new URL(target.href);
      url.protocol = targetUrl.protocol;
      url.hostname = targetUrl.hostname;
      url.port = targetUrl.port;
    }
  }

  const headers = { ...prepared.headers };
  if (!Object.keys(headers).some((name) => name.toLowerCase() === "cookie")) {
    const cookie = cookieHeader(cookieJar, url);
    if (cookie) headers.Cookie = cookie;
  }

  let body = null;
  if (!["GET", "HEAD"].includes(step.method) && step.body != null) {
    body = typeof step.body === "string" ? step.body : JSON.stringify(step.body);
    body = replacePlaceholders(normalizeRedactedPlaceholders(body), variables, target.href);
    const missingBody = findUnresolvedPlaceholders(body);
    if (missingBody.length) return { skip: missingPlaceholderReason(`step ${step.id} body`, missingBody), missing: missingBody };
  }

  return { url, method: step.method, headers, body };
}

function cookieHeader(jar, url) {
  const store = jar.get(url.hostname);
  if (!store || !store.size) return "";
  return [...store.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function storeCookies(jar, url, response) {
  const values = typeof response.headers.getSetCookie === "function"
    ? response.headers.getSetCookie()
    : (response.headers.get("set-cookie") || "").split(/,(?=[^;=\s]+=)/).filter(Boolean);
  if (!values.length) return;
  const store = jar.get(url.hostname) || new Map();
  for (const raw of values) {
    const first = String(raw || "").split(";")[0];
    const equals = first.indexOf("=");
    if (equals <= 0) continue;
    const name = first.slice(0, equals).trim();
    const value = first.slice(equals + 1).trim();
    if (!name) continue;
    if (/max-age=0|expires=thu, 01 jan 1970/i.test(String(raw))) store.delete(name);
    else store.set(name, value);
  }
  jar.set(url.hostname, store);
}

function jsonValue(body, path) {
  try {
    let value = JSON.parse(body);
    for (const part of String(path || "").split(".").filter(Boolean)) {
      if (value == null) return undefined;
      const index = /^\d+$/.test(part) ? Number(part) : part;
      value = value[index];
    }
    if (value == null) return undefined;
    return typeof value === "string" ? value : JSON.stringify(value);
  } catch {
    return undefined;
  }
}

function extractValue(spec, response, body, jar, url) {
  if (spec.from === "json") {
    return spec.path ? jsonValue(body, spec.path) : undefined;
  }
  if (spec.from === "header") {
    const name = spec.header || spec.path;
    return name ? response.headers.get(name) ?? undefined : undefined;
  }
  if (spec.from === "cookie") {
    const name = spec.cookie || spec.name;
    return name ? jar.get(url.hostname)?.get(name) : undefined;
  }
  if (spec.from === "body") {
    if (!spec.regex) return undefined;
    try {
      const match = new RegExp(spec.regex, "s").exec(body);
      if (!match) return undefined;
      return match[1] ?? match[0];
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function evaluateExpectations(expect, response, body) {
  if (!expect) return { present: false, matched: true, fixedMatched: false, checks: [] };
  const checks = [];
  let matched = true;
  let fixedMatched = false;
  if (expect.status_in) {
    const passed = expect.status_in.includes(response.status);
    checks.push({ kind: "status_in", expected: expect.status_in.join(", "), actual: String(response.status), passed });
    if (!passed) matched = false;
  }
  if (expect.status_fixed) {
    const passed = expect.status_fixed.includes(response.status);
    checks.push({ kind: "status_fixed", expected: expect.status_fixed.join(", "), actual: String(response.status), passed });
    if (passed) fixedMatched = true;
  }
  if (expect.body_contains) {
    for (const marker of expect.body_contains) {
      const passed = body.includes(marker);
      checks.push({ kind: "body_contains", expected: marker, actual: passed ? "present" : "absent", passed });
      if (!passed) matched = false;
    }
  }
  if (expect.body_not_contains) {
    for (const marker of expect.body_not_contains) {
      const passed = !body.includes(marker);
      checks.push({ kind: "body_not_contains", expected: marker, actual: passed ? "absent" : "present", passed });
      if (!passed) matched = false;
    }
  }
  if (expect.body_fixed) {
    for (const marker of expect.body_fixed) {
      const passed = body.includes(marker);
      checks.push({ kind: "body_fixed", expected: marker, actual: passed ? "present" : "absent", passed });
      if (passed) fixedMatched = true;
    }
  }
  if (expect.headers) {
    for (const [name, values] of Object.entries(expect.headers)) {
      const actual = response.headers.get(name) || "";
      for (const marker of values) {
        const passed = actual.includes(marker);
        checks.push({ kind: "header_contains", expected: `${name}: ${marker}`, actual: passed ? "present" : "absent", passed });
        if (!passed) matched = false;
      }
    }
  }
  if (expect.headers_not) {
    for (const [name, values] of Object.entries(expect.headers_not)) {
      const actual = response.headers.get(name) || "";
      for (const marker of values) {
        const passed = !actual.includes(marker);
        checks.push({ kind: "header_not_contains", expected: `${name}: ${marker}`, actual: passed ? "absent" : "present", passed });
        if (!passed) matched = false;
      }
    }
  }
  return { present: checks.length > 0, matched, fixedMatched, checks };
}

async function fetchWithRedirects(url, options, { maxRedirects = 0, allowedOrigin = null } = {}) {
  let currentUrl = url;
  let currentOptions = { ...options, redirect: "manual" };
  const redirects = [];
  for (let count = 0; ; count += 1) {
    const response = await fetch(currentUrl, currentOptions);
    const location = response.headers.get("location");
    const isRedirect = [301, 302, 303, 307, 308].includes(response.status) && location;
    if (!isRedirect || count >= maxRedirects) {
      return { response, finalUrl: currentUrl, redirects };
    }
    let nextUrl;
    try { nextUrl = new URL(location, currentUrl); } catch { return { response, finalUrl: currentUrl, redirects }; }
    if (allowedOrigin && nextUrl.origin !== allowedOrigin) {
      redirects.push({ from: currentUrl.href, to: nextUrl.href, status: response.status, followed: false, reason: "outside approved origin" });
      return { response, finalUrl: currentUrl, redirects };
    }
    redirects.push({ from: currentUrl.href, to: nextUrl.href, status: response.status, followed: true });
    try { await response.body?.cancel(); } catch { /* best effort */ }
    if (response.status === 303 || ((response.status === 301 || response.status === 302) && !["GET", "HEAD"].includes(currentOptions.method))) {
      currentOptions = { ...currentOptions, method: "GET", body: undefined };
    }
    currentUrl = nextUrl;
  }
}

export async function runHttpPoC(plan, {
  target,
  allowStateChanging = false,
  signal,
  requestTimeoutMs = config.dynamicRequestTimeoutMs,
  rateMs = config.dynamicRateMs,
  onStep = () => {},
} = {}) {
  const started = Date.now();
  const requestTarget = internalTarget(target);
  const stateChanging = plan.steps.some((step) => STATE_CHANGING_METHODS.has(step.method));
  const variables = { ...(plan.variables || {}) };
  const defaultHeaders = { ...(plan.defaultHeaders || {}) };
  const jar = new Map();
  const evidenceSteps = [];
  const sensitiveSecrets = [];
  let lastEvaluation = null;
  let lastStep = null;
  let initialFailure = null;
  let earlyResult = null;

  const firstBuild = plan.steps.length
    ? buildStepRequest(plan.steps[0], requestTarget, variables, defaultHeaders, jar)
    : null;
  if (firstBuild?.skip) {
    return {
      status: "skipped",
      reason: firstBuild.skip,
      missing: firstBuild.missing || [],
      runner: "http",
      evidence: { runner: "http", target: target.href, steps: [] },
      duration_ms: Date.now() - started,
    };
  }
  if (stateChanging && !allowStateChanging) {
    return {
      status: "skipped",
      reason: "State-changing probe blocked; enable state-changing verification explicitly.",
      runner: "http",
      evidence: { runner: "http", target: target.href, steps: [] },
      duration_ms: Date.now() - started,
    };
  }

  for (const step of plan.steps) {
    if (signal?.aborted) throw abortError();
    const built = buildStepRequest(step, requestTarget, variables, defaultHeaders, jar);
    if (built.skip) {
      initialFailure = { status: "skipped", reason: built.skip, missing: built.missing || [] };
      break;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), requestTimeoutMs);
    const requestSignal = signal ? combineSignals(controller.signal, signal) : controller.signal;
    const stepStarted = Date.now();
    try {
      const { response, finalUrl, redirects } = await fetchWithRedirects(
        built.url,
        {
          method: built.method,
          headers: built.headers,
          body: ["GET", "HEAD"].includes(built.method) ? undefined : built.body,
          signal: requestSignal,
        },
        {
          maxRedirects: step.follow_redirects ? 5 : 0,
          allowedOrigin: targetIsHttp(requestTarget) ? requestTarget.origin : built.url.origin,
        },
      );
      const responseBody = await readLimited(response, MAX_BODY_BYTES);
      sensitiveSecrets.push(...extractResponseSecrets(responseBody, `${step.id} ${built.method} ${built.url.pathname}${built.url.search}`));
      storeCookies(jar, built.url, response);
      const extracted = [];
      for (const spec of step.extract) {
        const value = extractValue(spec, response, responseBody, jar, built.url);
        if (value === undefined || value === null || String(value).trim() === "") {
          extracted.push({ name: spec.name, ok: false });
        } else {
          variables[spec.name] = String(value);
          extracted.push({ name: spec.name, ok: true });
        }
      }
      const evaluation = evaluateExpectations(step.expect, response, responseBody);
      const fixedEvaluation = evaluateExpectations(step.expect_fixed, response, responseBody);
      const responseHeaders = {};
      for (const [name, value] of response.headers.entries()) responseHeaders[name] = value;
      const evidence = {
        id: step.id,
        phase: "probe",
        method: built.method,
        path: `${finalUrl.pathname}${finalUrl.search}`,
        redirects,
        request_headers: redactHeaders(built.headers),
        request_body: redactText(built.body || "").slice(0, MAX_STORED_BODY) || null,
        response_status: response.status,
        response_headers: redactHeaders(responseHeaders),
        response_excerpt: redactText(responseBody).slice(0, MAX_STORED_BODY),
        assertions: evaluation.checks,
        fixed_assertions: fixedEvaluation.checks,
        extracted: extracted.map((item) => `${item.name}:${item.ok ? "ok" : "missing"}`),
        duration_ms: Date.now() - stepStarted,
      };
      evidenceSteps.push(evidence);
      lastStep = step;
      lastEvaluation = { evaluation, fixedEvaluation, extracted, evidence };
      onStep(evidence);
      if (evaluation.present && !evaluation.matched && !fixedEvaluation.present) {
        earlyResult = {
          status: "inconclusive",
          reason: `Step ${step.id} did not match its expectations.`,
        };
        break;
      }
      if (extracted.some((item) => !item.ok)) {
        earlyResult = {
          status: "inconclusive",
          reason: `Step ${step.id} did not return every extracted variable: ${extracted.filter((item) => !item.ok).map((item) => item.name).join(", ")}.`,
        };
        break;
      }
    } catch (error) {
      if (signal?.aborted) throw abortError();
      const message = error?.name === "AbortError"
        ? `Request timed out after ${Math.round(requestTimeoutMs / 1000)}s.`
        : String(error?.message || error);
      evidenceSteps.push({
        id: step.id,
        method: built.method,
        path: `${built.url.pathname}${built.url.search}`,
        request_headers: redactHeaders(built.headers),
        request_body: redactText(built.body || "").slice(0, MAX_STORED_BODY) || null,
        response_status: null,
        response_headers: {},
        response_excerpt: "",
        assertions: [],
        fixed_assertions: [],
        extracted: [],
        error: message,
        duration_ms: Date.now() - stepStarted,
      });
      earlyResult = { status: "failed", reason: message };
      break;
    } finally {
      clearTimeout(timer);
    }
    await abortableSleep(rateMs, signal);
  }

  const cleanupSteps = [];
  if (Array.isArray(plan.cleanup) && plan.cleanup.length) {
    const cleanupStateChanging = plan.cleanup.some((step) => STATE_CHANGING_METHODS.has(step.method));
    if (cleanupStateChanging && !allowStateChanging) {
      cleanupSteps.push({
        id: "cleanup",
        phase: "cleanup",
        status: "skipped",
        reason: "State-changing cleanup was not run because state-changing verification is disabled.",
      });
    } else {
      for (const step of plan.cleanup) {
        if (signal?.aborted) break;
        const built = buildStepRequest(step, requestTarget, variables, defaultHeaders, jar);
        if (built.skip) {
          cleanupSteps.push({ id: step.id, phase: "cleanup", status: "skipped", reason: built.skip });
          continue;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), requestTimeoutMs);
        const requestSignal = signal ? combineSignals(controller.signal, signal) : controller.signal;
        const stepStarted = Date.now();
        try {
          const { response, finalUrl, redirects } = await fetchWithRedirects(
            built.url,
            {
              method: built.method,
              headers: built.headers,
              body: ["GET", "HEAD"].includes(built.method) ? undefined : built.body,
              signal: requestSignal,
            },
            {
              maxRedirects: step.follow_redirects ? 5 : 0,
              allowedOrigin: targetIsHttp(requestTarget) ? requestTarget.origin : built.url.origin,
            },
          );
          const responseBody = await readLimited(response, MAX_BODY_BYTES);
          storeCookies(jar, finalUrl, response);
          cleanupSteps.push({
            id: step.id,
            phase: "cleanup",
            status: "completed",
            method: built.method,
            path: `${finalUrl.pathname}${finalUrl.search}`,
            redirects,
            response_status: response.status,
            response_excerpt: redactText(responseBody).slice(0, MAX_STORED_BODY),
            duration_ms: Date.now() - stepStarted,
          });
        } catch {
          cleanupSteps.push({
            id: step.id,
            phase: "cleanup",
            status: signal?.aborted ? "cancelled" : "failed",
            method: built.method,
            path: `${built.url.pathname}${built.url.search}`,
            duration_ms: Date.now() - stepStarted,
          });
        } finally {
          clearTimeout(timer);
        }
        await abortableSleep(rateMs, signal);
      }
    }
  }

  if (earlyResult) {
    return {
      ...earlyResult,
      runner: "http",
      evidence: { runner: "http", target: target.href, steps: evidenceSteps, cleanup: cleanupSteps, sensitive: sensitiveSecrets },
      duration_ms: Date.now() - started,
    };
  }

  if (initialFailure) {
    return {
      ...initialFailure,
      runner: "http",
      evidence: { runner: "http", target: target.href, steps: evidenceSteps, cleanup: cleanupSteps, sensitive: sensitiveSecrets },
      duration_ms: Date.now() - started,
    };
  }

  const evaluation = lastEvaluation?.evaluation;
  if (evaluation?.present && evaluation.matched) {
    return {
      status: "confirmed",
      reason: `Step ${lastStep?.id || "request"} matched the expected vulnerable behavior.`,
      runner: "http",
      evidence: { runner: "http", target: target.href, steps: evidenceSteps, cleanup: cleanupSteps, sensitive: sensitiveSecrets },
      duration_ms: Date.now() - started,
    };
  }
  if (lastEvaluation?.fixedEvaluation?.present && lastEvaluation.fixedEvaluation.matched) {
    return {
      status: "not_reproduced",
      reason: `Step ${lastStep?.id || "request"} matched the expected fixed behavior.`,
      runner: "http",
      evidence: { runner: "http", target: target.href, steps: evidenceSteps, cleanup: cleanupSteps, sensitive: sensitiveSecrets },
      duration_ms: Date.now() - started,
    };
  }
  return {
    status: "inconclusive",
    reason: "No expected vulnerable or fixed status/body marker matched. Review the request and response manually.",
    runner: "http",
    evidence: { runner: "http", target: target.href, steps: evidenceSteps, sensitive: sensitiveSecrets },
    duration_ms: Date.now() - started,
  };
}
