import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { runWebSuite } from "./suite.mjs";

// Authorized scans frequently target self-signed certificates. Node fetch
// validates TLS by default. Opt in to permissive TLS only for an authorized
// target with a self-signed certificate; the TLS inspection module still reads
// the certificate with its own no-data handshake.
if (String(process.env.WEB_SCAN_INSECURE_TLS || "false").toLowerCase() === "true") {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

const PORT = Number(process.env.PORT || 8080);
const RUNNER_TOKEN = String(process.env.WEB_RUNNER_TOKEN || "").trim();
const MAX_BODY = 2 * 1024 * 1024;
const PROXY_PORT_START = Number(process.env.WEB_PROXY_PORT_START || 19000);
const PROXY_PORT_END = Number(process.env.WEB_PROXY_PORT_END || 19020);
const PROXY_ROOT = process.env.WEB_PROXY_ROOT || "/data/web-proxy";
const state = { runs: new Map(), proxies: new Map(), detail: "Idle." };

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}

function publicError(error, fallback = "The request failed. Check the runner logs for details.") {
  log("request error", String(error?.stack || error?.message || error).slice(0, 3000));
  const status = Number(error?.status) || 500;
  const message = String(error?.message || "");
  if (status < 500 && message && message.length <= 300 && !/[/\\]|\bat\s+\S+\s*\(|stack/i.test(message)) return message;
  return fallback;
}

function authorized(req) {
  if (!RUNNER_TOKEN) return false;
  const expected = Buffer.from(`Bearer ${RUNNER_TOKEN}`);
  const actual = Buffer.from(String(req.headers.authorization || ""));
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY) {
        reject(new Error("Request body is too large."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function send(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}


function safeKey(value) {
  return String(value || "review").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "review";
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function proxyDir(reviewId) {
  return path.join(PROXY_ROOT, safeKey(reviewId));
}

function proxySummary(proxy) {
  if (!proxy) return { running: false, detail: "Proxy is not running." };
  const running = Boolean(proxy.child && proxy.child.exitCode === null && !proxy.stopped);
  return {
    running,
    host: "0.0.0.0",
    port: proxy.port,
    username: proxy.username,
    password: proxy.password,
    ca_url: `/api/reviews/${encodeURIComponent(proxy.reviewId)}/web-proxy/ca`,
    flow_count: proxy.flowCount || 0,
    started_at: proxy.startedAt,
    detail: running ? `Proxy listening on port ${proxy.port}.` : "Proxy stopped.",
  };
}

async function portAvailable(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", () => resolve(false));
    server.once("listening", () => server.close(() => resolve(true)));
    server.listen(port, "0.0.0.0");
  });
}

async function findProxyPort() {
  for (let port = PROXY_PORT_START; port <= PROXY_PORT_END; port += 1) {
    const used = [...state.proxies.values()].some((proxy) => proxy.port === port && proxy.child?.exitCode === null && !proxy.stopped);
    if (used) continue;
    if (await portAvailable(port)) return port;
  }
  throw Object.assign(new Error(`No web proxy ports are available in ${PROXY_PORT_START}-${PROXY_PORT_END}.`), { status: 409 });
}

function tailFile(file, limit = 2000) {
  try {
    const text = fs.readFileSync(file, "utf8");
    return text.slice(-limit);
  } catch {
    return "";
  }
}

async function waitForProxy(proxy) {
  const caFile = path.join(proxy.caDir, "mitmproxy-ca-cert.pem");
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    if (proxy.child.exitCode !== null) {
      throw Object.assign(new Error(`mitmdump exited during startup: ${tailFile(proxy.logFile, 1000)}`), { status: 502 });
    }
    if (fs.existsSync(caFile)) return;
    await sleep(300);
  }
  throw Object.assign(new Error(`mitmdump did not create its CA certificate. ${tailFile(proxy.logFile, 1000)}`), { status: 502 });
}

async function startProxy(reviewId) {
  const existing = state.proxies.get(reviewId);
  if (existing?.child?.exitCode === null && !existing.stopped) return proxySummary(existing);
  const port = await findProxyPort();
  const dir = proxyDir(reviewId);
  const caDir = path.join(dir, "mitm");
  const flowFile = path.join(dir, "flows.jsonl");
  const logFile = path.join(dir, "mitmdump.log");
  fs.mkdirSync(caDir, { recursive: true });
  fs.chmodSync(dir, 0o700);
  try { fs.chmodSync(caDir, 0o700); } catch { /* ignore */ }
  const username = String(reviewId || "review").slice(0, 8) || "review";
  const password = crypto.randomBytes(12).toString("hex");
  const out = fs.openSync(logFile, "a");
  const child = spawn("mitmdump", [
    "--listen-host", "0.0.0.0",
    "--listen-port", String(port),
    "--set", `confdir=${caDir}`,
    "--set", `proxyauth=${username}:${password}`,
    "-s", "/app/mitm-addon.py",
  ], {
    env: { ...process.env, WEB_PROXY_FLOW_FILE: flowFile },
    stdio: ["ignore", out, out],
    detached: true,
  });
  child.unref();
  const proxy = { reviewId, child, port, username, password, dir, caDir, flowFile, logFile, startedAt: new Date().toISOString(), stopped: false, flowCount: 0 };
  state.proxies.set(reviewId, proxy);
  await waitForProxy(proxy);
  return proxySummary(proxy);
}

async function stopProxy(reviewId) {
  const proxy = state.proxies.get(reviewId);
  if (!proxy) return { running: false, detail: "Proxy is not running." };
  proxy.stopped = true;
  try { process.kill(-proxy.child.pid, "SIGTERM"); } catch { try { proxy.child.kill("SIGTERM"); } catch { /* ignore */ } }
  await sleep(500);
  try { proxy.child.kill("SIGKILL"); } catch { /* ignore */ }
  return proxySummary(proxy);
}

function readProxyFlows(reviewId, limit = 500) {
  const proxy = state.proxies.get(reviewId);
  const dir = proxy?.dir || proxyDir(reviewId);
  const flowFile = proxy?.flowFile || path.join(dir, "flows.jsonl");
  let lines = [];
  try { lines = fs.readFileSync(flowFile, "utf8").split(/\r?\n/).filter(Boolean); } catch { lines = []; }
  const entries = [];
  for (const line of lines.slice(-Math.max(1, Math.min(Number(limit) || 500, 2000)))) {
    try { entries.push(JSON.parse(line)); } catch { /* ignore partial line */ }
  }
  if (proxy) proxy.flowCount = lines.length;
  return { flows: entries, count: lines.length };
}

async function replayProxyFlow(reviewId, payload) {
  const flowId = String(payload.flow_id || "");
  const { flows } = readProxyFlows(reviewId, 2000);
  const original = flows.find((flow) => flow.id === flowId);
  if (!original) throw Object.assign(new Error("Captured flow not found."), { status: 404 });
  let target;
  try { target = new URL(payload.url || original.url); } catch { throw Object.assign(new Error("Replay URL is invalid."), { status: 400 }); }
  if (!/^https?:$/.test(target.protocol)) throw Object.assign(new Error("Only HTTP and HTTPS replay is allowed."), { status: 400 });
  const allowedHosts = new Set(flows.map((flow) => { try { return new URL(flow.url).host; } catch { return null; } }).filter(Boolean));
  if (!allowedHosts.has(target.host)) throw Object.assign(new Error("Replay host must match a captured request host."), { status: 400 });
  const method = String(payload.method || original.method || "GET").toUpperCase();
  const headers = payload.headers && typeof payload.headers === "object" ? payload.headers : original.request_headers;
  const body = payload.body != null ? String(payload.body) : original.request_body;
  const started = Date.now();
  const response = await fetch(target.href, {
    method,
    headers,
    body: ["GET", "HEAD"].includes(method) ? undefined : body,
    redirect: "manual",
    signal: AbortSignal.timeout(20000),
  });
  const responseBody = await response.text().catch(() => "");
  return {
    status: response.status,
    status_text: response.statusText,
    headers: Object.fromEntries(response.headers.entries()),
    body: responseBody.slice(0, 200000),
    duration_ms: Date.now() - started,
  };
}

function runSummary(run) {
  return {
    run_id: run.id,
    started_at: run.started_at,
    target: run.target || null,
    current: run.current || null,
  };
}

function refreshDetail() {
  state.detail = state.runs.size ? `${state.runs.size} active web scan run(s).` : "Idle.";
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  if (url.pathname === "/health") {
    return send(res, 200, {
      ok: true,
      active: state.runs.size > 0,
      active_runs: state.runs.size,
      detail: state.detail,
    });
  }
  if (!authorized(req)) {
    return send(res, 401, { error: "Unauthorized." });
  }

  if (url.pathname === "/web-suite" && req.method === "POST") {
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch (error) {
      return send(res, 400, { error: publicError(error, "The request body is invalid.") });
    }
    const runId = String(payload.run_id || crypto.randomUUID()).slice(0, 200);
    // A restart with the same run id supersedes the previous run. Different
    // run ids are independent and execute concurrently.
    const previous = state.runs.get(runId);
    if (previous) {
      try { previous.controller.abort(); } catch { /* ignore */ }
      state.runs.delete(runId);
    }
    const controller = new AbortController();
    const run = {
      id: runId,
      started_at: new Date().toISOString(),
      target: payload.target || null,
      current: null,
      controller,
    };
    state.runs.set(runId, run);
    refreshDetail();
    const onDisconnect = () => {
      if (!res.writableEnded) {
        try { controller.abort(); } catch { /* ignore */ }
      }
    };
    res.on("close", onDisconnect);
    try {
      const result = await runWebSuite({
        target: payload.target,
        modules: payload.modules,
        auth: payload.auth,
        allowStateChanging: payload.allow_state_changing === true,
        allowedHosts: payload.allowed_hosts,
        maxRequests: payload.max_requests,
        staticHints: payload.static_hints,
        signal: controller.signal,
        onProgress: (progress) => {
          run.current = progress;
        },
      });
      return send(res, 200, { ...result, run_id: runId });
    } catch (error) {
      const reason = publicError(error, "The web scan failed. Check the runner logs for details.");
      return send(res, controller.signal.aborted ? 499 : 500, { error: reason, run_id: runId });
    } finally {
      res.off("close", onDisconnect);
      state.runs.delete(runId);
      refreshDetail();
    }
  }

  if (url.pathname === "/web-suite/status" && req.method === "GET") {
    const runId = String(url.searchParams.get("run_id") || "").trim();
    if (runId) {
      const run = state.runs.get(runId);
      if (!run) return send(res, 404, { active: false, run_id: runId, error: "Run not found." });
      return send(res, 200, { active: true, ...runSummary(run) });
    }
    return send(res, 200, {
      active: state.runs.size > 0,
      active_runs: state.runs.size,
      detail: state.detail,
      runs: [...state.runs.values()].map(runSummary),
    });
  }

  if (url.pathname === "/web-suite/cancel" && req.method === "POST") {
    let payload = {};
    try { payload = JSON.parse(await readBody(req)); } catch { payload = {}; }
    const runId = String(payload.run_id || url.searchParams.get("run_id") || "").trim();
    if (runId) {
      const run = state.runs.get(runId);
      if (!run) return send(res, 404, { error: "Run not found.", run_id: runId });
      try { run.controller.abort(); } catch { /* ignore */ }
      return send(res, 200, { ok: true, cancelled: true, run_id: runId });
    }
    let cancelled = 0;
    for (const run of state.runs.values()) {
      try { run.controller.abort(); cancelled += 1; } catch { /* ignore */ }
    }
    return send(res, 200, { ok: true, cancelled });
  }


  if (url.pathname === "/web-proxy/start" && req.method === "POST") {
    let payload = {};
    try { payload = JSON.parse(await readBody(req)); } catch { payload = {}; }
    const reviewId = String(payload.review_id || "").trim();
    if (!reviewId) return send(res, 400, { error: "review_id is required." });
    try {
      return send(res, 200, { proxy: await startProxy(reviewId) });
    } catch (error) {
      return send(res, error.status || 502, { error: publicError(error, "Could not start the web proxy.") });
    }
  }

  if (url.pathname === "/web-proxy/stop" && req.method === "POST") {
    let payload = {};
    try { payload = JSON.parse(await readBody(req)); } catch { payload = {}; }
    const reviewId = String(payload.review_id || "").trim();
    if (!reviewId) return send(res, 400, { error: "review_id is required." });
    return send(res, 200, { proxy: await stopProxy(reviewId) });
  }

  if (url.pathname === "/web-proxy/status" && req.method === "GET") {
    const reviewId = String(url.searchParams.get("review_id") || "").trim();
    if (!reviewId) return send(res, 400, { error: "review_id is required." });
    return send(res, 200, { proxy: proxySummary(state.proxies.get(reviewId)) });
  }

  if (url.pathname === "/web-proxy/flows" && req.method === "GET") {
    const reviewId = String(url.searchParams.get("review_id") || "").trim();
    if (!reviewId) return send(res, 400, { error: "review_id is required." });
    return send(res, 200, readProxyFlows(reviewId, url.searchParams.get("limit")));
  }

  if (url.pathname === "/web-proxy/flows/clear" && req.method === "POST") {
    let payload = {};
    try { payload = JSON.parse(await readBody(req)); } catch { payload = {}; }
    const reviewId = String(payload.review_id || "").trim();
    if (!reviewId) return send(res, 400, { error: "review_id is required." });
    const proxy = state.proxies.get(reviewId);
    const flowFile = proxy?.flowFile || path.join(proxyDir(reviewId), "flows.jsonl");
    try { fs.writeFileSync(flowFile, ""); } catch { /* ignore */ }
    if (proxy) proxy.flowCount = 0;
    return send(res, 200, { ok: true, count: 0 });
  }

  if (url.pathname === "/web-proxy/replay" && req.method === "POST") {
    let payload = {};
    try { payload = JSON.parse(await readBody(req)); } catch { payload = {}; }
    const reviewId = String(payload.review_id || "").trim();
    if (!reviewId) return send(res, 400, { error: "review_id is required." });
    try {
      return send(res, 200, { response: await replayProxyFlow(reviewId, payload) });
    } catch (error) {
      return send(res, error.status || 502, { error: publicError(error, "The replay failed.") });
    }
  }

  if ((url.pathname === "/web-proxy/ca" || url.pathname === "/web-proxy/ca.pem") && req.method === "GET") {
    const reviewId = String(url.searchParams.get("review_id") || "").trim();
    const proxy = state.proxies.get(reviewId);
    const caFile = proxy?.caDir ? path.join(proxy.caDir, "mitmproxy-ca-cert.pem") : path.join(proxyDir(reviewId), "mitm", "mitmproxy-ca-cert.pem");
    try {
      const pem = fs.readFileSync(caFile, "utf8");
      res.writeHead(200, { "Content-Type": "application/x-pem-file", "Content-Disposition": 'attachment; filename="helio-scan-web-proxy-ca.pem"', "Cache-Control": "no-store" });
      return res.end(pem);
    } catch {
      return send(res, 404, { error: "Proxy CA is not available. Start the web proxy first." });
    }
  }

  return send(res, 404, { error: "Not found." });
});

server.requestTimeout = 0;
server.headersTimeout = 0;
server.listen(PORT, "0.0.0.0", () => log(`web-runner listening on :${PORT}; tools=${process.env.WEB_RUNNER_TOOLS || "unknown"}`));
