import { config } from "../config.js";
import { internalTarget } from "./target.js";
import { resolveCredentialMarkersDeep } from "./credential-markers.js";

const MAX_STEPS = 25;
const ALLOWED_ACTIONS = new Set([
  "goto", "fill", "click", "press", "wait_for", "wait_for_url",
  "wait", "assert_text", "assert_url", "assert_selector", "screenshot",
]);
const BLOCKED_HOSTS = new Set([
  "169.254.169.254", "metadata.google.internal", "metadata", "instance-data",
  "100.100.100.200", "0.0.0.0",
]);

function stringValue(value, max = 2000) {
  return String(value ?? "").trim().slice(0, max);
}

function stringList(value, max = 10) {
  if (value == null) return [];
  return (Array.isArray(value) ? value : [value])
    .map((item) => stringValue(item, 500))
    .filter(Boolean)
    .slice(0, max);
}

function normalizeStep(raw, index) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const action = stringValue(raw.action, 40).toLowerCase().replace(/[- ]/g, "_");
  if (!ALLOWED_ACTIONS.has(action)) return { invalid: `Unsupported browser action: ${action || "(missing)"}.` };
  const step = { id: stringValue(raw.id, 60) || `step-${index + 1}`, action };
  if (["goto", "wait_for_url", "assert_url"].includes(action)) {
    step.path = stringValue(raw.path ?? raw.url, 2000);
    if (!step.path) return { invalid: `Browser step ${index + 1} has no path.` };
  }
  if (["fill", "press"].includes(action)) {
    step.selector = stringValue(raw.selector, 500);
    step.value = stringValue(raw.value, 2000);
    if (!step.selector) return { invalid: `Browser step ${index + 1} has no selector.` };
  }
  if (["click", "wait_for", "assert_selector"].includes(action)) {
    step.selector = stringValue(raw.selector, 500);
    if (!step.selector) return { invalid: `Browser step ${index + 1} has no selector.` };
  }
  if (["wait_for", "assert_selector"].includes(action)) {
    step.state = ["attached", "detached", "visible", "hidden"].includes(raw.state) ? raw.state : "visible";
  }
  if (action === "wait") {
    step.ms = Math.min(30000, Math.max(0, Number(raw.ms) || 1000));
  }
  if (action === "assert_text") {
    step.text = stringValue(raw.text, 1000);
    step.selector = stringValue(raw.selector, 500) || "body";
    if (!step.text) return { invalid: `Browser step ${index + 1} has no expected text.` };
  }
  if (action === "screenshot") step.name = stringValue(raw.name, 80) || null;
  return step;
}

export function browserRunnerConfigured() {
  return Boolean(String(config.browserRunnerUrl || "").trim());
}

export function isBlockedBrowserUrl(raw) {
  try {
    const url = new URL(raw);
    if (!["http:", "https:"].includes(url.protocol)) return true;
    const host = url.hostname.toLowerCase();
    return BLOCKED_HOSTS.has(host);
  } catch {
    return false;
  }
}

export function buildBrowserPoC(finding, { target, variables = {} }) {
  const poc = finding.proof_of_concept || {};
  if (poc.type !== "browser") return { skip: "Not a browser proof of concept." };
  if (poc.status === "omitted_for_safety") return { skip: "PoC was omitted for safety." };
  if (poc.safety === "destructive") return { skip: "Destructive PoCs are not executed." };
  const rawSteps = Array.isArray(poc.request?.steps) ? poc.request.steps : [];
  if (!rawSteps.length) return { skip: "No structured browser steps are available." };
  if (rawSteps.length > MAX_STEPS) return { skip: `PoC has ${rawSteps.length} browser steps; the limit is ${MAX_STEPS}.` };
  const steps = [];
  for (let index = 0; index < rawSteps.length; index += 1) {
    const normalized = normalizeStep(rawSteps[index], index);
    if (!normalized) return { skip: `Browser step ${index + 1} is not a valid object.` };
    if (normalized.invalid) return { skip: normalized.invalid };
    const step = resolveCredentialMarkersDeep(normalized, variables);
    if (step.path) {
      let url;
      try {
        url = /^https?:\/\//i.test(step.path)
          ? new URL(step.path)
          : new URL(`${target.basePath}${step.path.startsWith("/") ? "" : "/"}${step.path}`, target.origin);
      } catch {
        return { skip: `Could not build a browser URL from ${step.path}.` };
      }
      if (url.origin !== target.origin) return { skip: "Browser step URL is outside the approved target origin." };
      if (isBlockedBrowserUrl(url.href)) return { skip: "Browser step targets a blocked host." };
      step.path = `${url.pathname}${url.search}${url.hash}`;
    }
    steps.push(step);
  }
  const rawExpect = poc.request?.expect && typeof poc.request.expect === "object" ? poc.request.expect : null;
  const expect = rawExpect ? resolveCredentialMarkersDeep(rawExpect, variables) : null;
  return {
    steps,
    expect: expect ? {
      url_contains: stringList(expect.url_contains),
      text_contains: stringList(expect.text_contains),
      text_not_contains: stringList(expect.text_not_contains),
      selector_present: stringList(expect.selector_present),
      selector_absent: stringList(expect.selector_absent),
    } : null,
    variables: { ...variables },
    title: poc.title || finding.title,
    safety: poc.safety || "read_only",
  };
}

export async function browserRunnerStatus() {
  if (!browserRunnerConfigured()) {
    return { configured: false, ready: false, detail: "Browser runner is not configured." };
  }
  const base = String(config.browserRunnerUrl).replace(/\/+$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const response = await fetch(`${base}/health`, { signal: controller.signal });
    const payload = await response.json().catch(() => ({}));
    return {
      configured: true,
      ready: Boolean(payload.ready),
      idle: Boolean(payload.idle),
      detail: payload.detail || (payload.ready ? "Browser runner is ready." : "Browser runner is idle."),
    };
  } catch (error) {
    return {
      configured: true,
      ready: false,
      detail: /ECONNREFUSED|EAI_AGAIN|ENOTFOUND|fetch failed|aborted/i.test(String(error?.message || error))
        ? "Browser runner is not reachable. Start the browser-runner service."
        : String(error?.message || error),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runBrowserPoC(plan, { reviewId, target, signal } = {}) {
  const started = Date.now();
  if (!browserRunnerConfigured()) {
    return {
      status: "skipped",
      reason: "Browser runner is not configured. Start the browser-runner service.",
      runner: "browser",
      evidence: { runner: "browser", target: target?.href || null, steps: [] },
      duration_ms: 0,
    };
  }
  if (signal?.aborted) {
    const error = new Error("Verification cancelled.");
    error.name = "AbortError";
    throw error;
  }
  const base = String(config.browserRunnerUrl).replace(/\/+$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.browserRunnerTimeoutMs);
  const requestSignal = signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([controller.signal, signal])
    : controller.signal;
  try {
    const response = await fetch(`${base}/run`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(config.browserRunnerToken ? { Authorization: `Bearer ${config.browserRunnerToken}` } : {}),
      },
      body: JSON.stringify({
        review_id: reviewId,
        target: internalTarget(target)?.href || null,
        steps: plan.steps,
        expect: plan.expect,
        timeout_ms: config.browserRunnerTimeoutMs,
      }),
      signal: requestSignal,
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      return {
        status: "failed",
        reason: payload.error || `Browser runner returned HTTP ${response.status}.`,
        runner: "browser",
        evidence: { runner: "browser", target: target?.href || null, steps: [] },
        duration_ms: Date.now() - started,
      };
    }
    return {
      status: payload.status || "inconclusive",
      reason: payload.reason || "Browser runner completed without a reason.",
      runner: "browser",
      evidence: {
        runner: "browser",
        target: target?.href || null,
        steps: Array.isArray(payload.steps) ? payload.steps : [],
        screenshot_path: payload.screenshot_path || null,
        console: Array.isArray(payload.console) ? payload.console : [],
        final_url: payload.final_url || null,
      },
      duration_ms: payload.duration_ms || Date.now() - started,
    };
  } catch (error) {
    if (signal?.aborted) {
      const abort = new Error("Verification cancelled.");
      abort.name = "AbortError";
      throw abort;
    }
    const message = error?.name === "AbortError"
      ? `Browser runner timed out after ${Math.round(config.browserRunnerTimeoutMs / 1000)}s.`
      : String(error?.message || error);
    const unreachable = /ECONNREFUSED|EAI_AGAIN|ENOTFOUND|fetch failed|socket hang up/i.test(message);
    return {
      status: unreachable ? "skipped" : "failed",
      reason: unreachable
        ? "Browser runner is not reachable. Start the browser-runner service."
        : message,
      runner: "browser",
      evidence: { runner: "browser", target: target?.href || null, steps: [] },
      duration_ms: Date.now() - started,
    };
  } finally {
    clearTimeout(timer);
  }
}
