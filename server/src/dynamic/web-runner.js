import { config } from "../config.js";

function configured() {
  return Boolean(config.webRunnerUrl);
}

function base() {
  return String(config.webRunnerUrl).replace(/\/+$/, "");
}

function headers() {
  return {
    "Content-Type": "application/json",
    ...(config.webRunnerToken ? { Authorization: `Bearer ${config.webRunnerToken}` } : {}),
  };
}

export function webRunnerConfigured() {
  return configured();
}

export async function webRunnerStatus() {
  if (!configured()) return { configured: false, online: false, detail: "Web runner is not configured." };
  try {
    const response = await fetch(`${base()}/health`, { signal: AbortSignal.timeout(5000) });
    const body = await response.json().catch(() => ({}));
    return { configured: true, online: response.ok, ...body };
  } catch (error) {
    return { configured: true, online: false, detail: String(error?.message || error) };
  }
}

export function webRunnerPlanPayload(plan, runId = null) {
  const target = plan?.target?.href || plan?.target || "";
  const allowedHosts = plan?.allowed_hosts ?? plan?.allowedHosts;
  const staticHints = plan?.static_hints ?? plan?.staticHints;
  const maxRequests = plan?.max_requests ?? plan?.maxRequests;
  return {
    target,
    modules: Array.isArray(plan?.modules) ? plan.modules : [],
    auth: plan?.auth && typeof plan.auth === "object" ? plan.auth : {},
    allow_state_changing: (plan?.allow_state_changing ?? plan?.allowStateChanging) === true,
    allowed_hosts: Array.isArray(allowedHosts) ? allowedHosts : [],
    max_requests: Number(maxRequests) || undefined,
    static_hints: Array.isArray(staticHints) ? staticHints : [],
    ...(runId ? { run_id: runId } : {}),
  };
}

export async function runWebSuite(plan, { signal = null, timeoutMs = config.webScanTimeoutMs, runId = null } = {}) {
  if (!configured()) {
    return { status: "skipped", reason: "Web runner is not configured.", modules: [], duration_ms: 0 };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const requestSignal = signal ? AbortSignal.any([controller.signal, signal]) : controller.signal;
  try {
    const response = await fetch(`${base()}/web-suite`, {
      method: "POST",
      headers: headers(),
      body: JSON.stringify(webRunnerPlanPayload(plan, runId)),
      signal: requestSignal,
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      return {
        status: "failed",
        reason: body.error || `Web runner returned HTTP ${response.status}.`,
        modules: [],
        duration_ms: 0,
      };
    }
    return {
      status: body.status || "completed",
      reason: body.reason || null,
      modules: Array.isArray(body.modules) ? body.modules : [],
      duration_ms: body.duration_ms || 0,
    };
  } catch (error) {
    if (signal?.aborted) {
      const abort = new Error("Web scan cancelled.");
      abort.name = "AbortError";
      throw abort;
    }
    return { status: "failed", reason: String(error?.message || error).slice(0, 1000), modules: [], duration_ms: 0 };
  } finally {
    clearTimeout(timer);
  }
}

export async function cancelWebSuite(runId = null) {
  if (!configured()) return { ok: false };
  try {
    const response = await fetch(`${base()}/web-suite/cancel`, {
      method: "POST",
      headers: headers(),
      body: JSON.stringify(runId ? { run_id: runId } : {}),
      signal: AbortSignal.timeout(5000),
    });
    return await response.json().catch(() => ({ ok: response.ok }));
  } catch {
    return { ok: false };
  }
}

async function proxyRequest(pathname, { method = "GET", body = null, timeoutMs = 20000 } = {}) {
  if (!configured()) throw Object.assign(new Error("Web runner is not configured."), { status: 503 });
  const response = await fetch(`${base()}${pathname}`, {
    method,
    headers: headers(),
    ...(body ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw Object.assign(new Error(payload.error || `Web runner returned HTTP ${response.status}.`), { status: response.status });
  }
  return response;
}

export async function startWebProxy(reviewId) {
  const response = await proxyRequest("/web-proxy/start", { method: "POST", body: { review_id: reviewId } });
  return response.json();
}

export async function stopWebProxy(reviewId) {
  const response = await proxyRequest("/web-proxy/stop", { method: "POST", body: { review_id: reviewId } });
  return response.json();
}

export async function webProxyStatus(reviewId) {
  const response = await proxyRequest(`/web-proxy/status?review_id=${encodeURIComponent(reviewId)}`);
  return response.json();
}

export async function webProxyFlows(reviewId, limit = 500) {
  const response = await proxyRequest(`/web-proxy/flows?review_id=${encodeURIComponent(reviewId)}&limit=${encodeURIComponent(limit)}`);
  return response.json();
}

export async function clearWebProxyFlows(reviewId) {
  const response = await proxyRequest("/web-proxy/flows/clear", { method: "POST", body: { review_id: reviewId } });
  return response.json();
}

export async function replayWebProxy(reviewId, payload = {}) {
  const response = await proxyRequest("/web-proxy/replay", { method: "POST", body: { review_id: reviewId, ...payload }, timeoutMs: 30000 });
  return response.json();
}

export async function webProxyCa(reviewId) {
  const response = await proxyRequest(`/web-proxy/ca?review_id=${encodeURIComponent(reviewId)}`);
  return response.text();
}
