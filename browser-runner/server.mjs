import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { chromium } from "playwright";

const PORT = Number(process.env.PORT || 8080);
const DATA_DIR = String(process.env.BROWSER_DATA_DIR || "/data");
const RUNNER_TOKEN = String(process.env.BROWSER_RUNNER_TOKEN || "").trim();
const DEFAULT_TIMEOUT = Number(process.env.BROWSER_STEP_TIMEOUT_MS || 15000);
const IDLE_STOP_MS = Number(process.env.BROWSER_IDLE_STOP_MS || 600000);
const MAX_BODY = 1024 * 1024;
const BLOCKED_HOSTS = new Set([
  "169.254.169.254", "metadata.google.internal", "metadata", "instance-data",
  "100.100.100.200", "0.0.0.0",
]);

const state = { browser: null, queue: Promise.resolve(), detail: "Idle. Chromium starts on the next verification.", activeRuns: 0, idleTimer: null };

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

function truncate(value, max = 4000) {
  const text = String(value ?? "");
  return text.length > max ? `${text.slice(0, max)}\n[truncated]` : text;
}

async function ensureBrowser() {
  if (state.browser) return state.browser;
  state.detail = "Starting Chromium.";
  state.browser = await chromium.launch({
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
  });
  state.detail = "Chromium is ready.";
  return state.browser;
}

function beginRun() {
  state.activeRuns += 1;
  if (state.idleTimer) {
    clearTimeout(state.idleTimer);
    state.idleTimer = null;
  }
}

function endRun() {
  state.activeRuns = Math.max(0, state.activeRuns - 1);
  scheduleIdleStop();
}

function scheduleIdleStop() {
  if (state.activeRuns > 0 || !state.browser) return;
  if (state.idleTimer) clearTimeout(state.idleTimer);
  state.idleTimer = setTimeout(async () => {
    try {
      await state.browser?.close();
    } catch { /* ignore */ }
    state.browser = null;
    state.detail = "Idle. Chromium starts on the next verification.";
    log("browser stopped after idle timeout");
  }, IDLE_STOP_MS);
  state.idleTimer.unref?.();
}

function absoluteUrl(target, rawPath) {
  const base = new URL(target);
  const url = new URL(rawPath, base.origin);
  if (url.origin !== base.origin) throw new Error("Browser step is outside the approved target origin.");
  if (BLOCKED_HOSTS.has(url.hostname.toLowerCase())) throw new Error("Browser step targets a blocked host.");
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Browser step must use http or https.");
  return url.href;
}

function evaluateExpect(expect, pageUrl, bodyText, presentSelectors) {
  if (!expect || typeof expect !== "object") return { present: false, matched: false, checks: [] };
  const checks = [];
  let matched = true;
  const add = (kind, expected, actual, passed) => {
    checks.push({ kind, expected, actual, passed });
    if (!passed) matched = false;
  };
  for (const marker of Array.isArray(expect.url_contains) ? expect.url_contains : []) {
    add("url_contains", marker, pageUrl, pageUrl.includes(marker));
  }
  for (const marker of Array.isArray(expect.text_contains) ? expect.text_contains : []) {
    add("text_contains", marker, bodyText.includes(marker) ? "present" : "absent", bodyText.includes(marker));
  }
  for (const marker of Array.isArray(expect.text_not_contains) ? expect.text_not_contains : []) {
    add("text_not_contains", marker, bodyText.includes(marker) ? "present" : "absent", !bodyText.includes(marker));
  }
  for (const selector of Array.isArray(expect.selector_present) ? expect.selector_present : []) {
    add("selector_present", selector, presentSelectors.has(selector) ? "present" : "absent", presentSelectors.has(selector));
  }
  for (const selector of Array.isArray(expect.selector_absent) ? expect.selector_absent : []) {
    add("selector_absent", selector, presentSelectors.has(selector) ? "present" : "absent", !presentSelectors.has(selector));
  }
  return { present: checks.length > 0, matched, checks };
}

async function capture(reviewId, page) {
  if (!/^[A-Za-z0-9_-]+$/.test(reviewId || "")) return null;
  const dir = path.join(DATA_DIR, "reviews", reviewId, "browser-evidence");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${Date.now()}-screenshot.png`);
  await page.screenshot({ path: file, fullPage: true });
  return path.relative(DATA_DIR, file).split(path.sep).join("/");
}

async function handleRun(payload) {
  const target = String(payload.target || "");
  let targetUrl;
  try {
    targetUrl = new URL(target);
  } catch {
    return { status: 400, body: { error: "A valid target URL is required." } };
  }
  if (!["http:", "https:"].includes(targetUrl.protocol)) {
    return { status: 400, body: { error: "Target must use http or https." } };
  }
  const steps = Array.isArray(payload.steps) ? payload.steps : [];
  if (!steps.length || steps.length > 25) {
    return { status: 400, body: { error: "Browser PoC must contain between 1 and 25 steps." } };
  }
  const browser = await ensureBrowser();
  beginRun();
  const started = Date.now();
  const context = await browser.newContext({
    ignoreHTTPSErrors: false,
    viewport: { width: 1280, height: 800 },
  });
  const page = await context.newPage();
  const consoleMessages = [];
  page.on("console", (message) => {
    if (consoleMessages.length < 50) consoleMessages.push({ type: message.type(), text: truncate(message.text(), 500) });
  });
  page.on("pageerror", (error) => {
    if (consoleMessages.length < 50) consoleMessages.push({ type: "pageerror", text: truncate(error.message, 500) });
  });
  const results = [];
  try {
    for (const step of steps) {
      const timeout = Math.min(30000, Math.max(1000, Number(step.timeout_ms) || DEFAULT_TIMEOUT));
      const startedStep = Date.now();
      try {
        if (step.action === "goto") {
          const url = absoluteUrl(target, step.path || "/");
          const response = await page.goto(url, { waitUntil: "domcontentloaded", timeout });
          results.push({ id: step.id, action: step.action, url: page.url(), status: response?.status() ?? null, duration_ms: Date.now() - startedStep });
        } else if (step.action === "fill") {
          await page.fill(step.selector, step.value ?? "", { timeout });
          results.push({ id: step.id, action: step.action, selector: step.selector, duration_ms: Date.now() - startedStep });
        } else if (step.action === "click") {
          await page.click(step.selector, { timeout });
          results.push({ id: step.id, action: step.action, selector: step.selector, url: page.url(), duration_ms: Date.now() - startedStep });
        } else if (step.action === "press") {
          await page.press(step.selector, step.value ?? "Enter", { timeout });
          results.push({ id: step.id, action: step.action, selector: step.selector, duration_ms: Date.now() - startedStep });
        } else if (step.action === "wait_for" || step.action === "assert_selector") {
          await page.waitForSelector(step.selector, { state: step.state || "visible", timeout });
          results.push({ id: step.id, action: step.action, selector: step.selector, duration_ms: Date.now() - startedStep });
        } else if (step.action === "wait_for_url") {
          await page.waitForURL((url) => url.href.includes(step.path), { timeout });
          results.push({ id: step.id, action: step.action, url: page.url(), duration_ms: Date.now() - startedStep });
        } else if (step.action === "wait") {
          await page.waitForTimeout(step.ms || 1000);
          results.push({ id: step.id, action: step.action, duration_ms: Date.now() - startedStep });
        } else if (step.action === "assert_text") {
          const text = await page.textContent(step.selector || "body") || "";
          if (!text.includes(step.text)) throw new Error(`Expected text not found: ${step.text}`);
          results.push({ id: step.id, action: step.action, text: step.text, duration_ms: Date.now() - startedStep });
        } else if (step.action === "assert_url") {
          if (!page.url().includes(step.path)) throw new Error(`Expected URL not found: ${step.path}`);
          results.push({ id: step.id, action: step.action, url: page.url(), duration_ms: Date.now() - startedStep });
        } else if (step.action === "screenshot") {
          const file = await capture(payload.review_id, page);
          results.push({ id: step.id, action: step.action, screenshot_path: file, duration_ms: Date.now() - startedStep });
        }
      } catch (error) {
        results.push({
          id: step.id,
          action: step.action,
          error: truncate(error?.message || error, 1000),
          duration_ms: Date.now() - startedStep,
        });
        return {
          status: 200,
          body: {
            status: "inconclusive",
            reason: `Browser step ${step.id || step.action} failed: ${truncate(error?.message || error, 500)}`,
            steps: results,
            final_url: page.url(),
            screenshot_path: await capture(payload.review_id, page),
            console: consoleMessages,
            duration_ms: Date.now() - started,
          },
        };
      }
    }
    const bodyText = truncate(await page.textContent("body") || "", 20000);
    const presentSelectors = new Set();
    const selectorsToCheck = new Set([
      ...steps.map((step) => step.selector).filter(Boolean),
      ...(Array.isArray(payload.expect?.selector_present) ? payload.expect.selector_present : []),
      ...(Array.isArray(payload.expect?.selector_absent) ? payload.expect.selector_absent : []),
    ]);
    for (const selector of selectorsToCheck) {
      try {
        if (await page.$(selector)) presentSelectors.add(selector);
      } catch { /* ignore invalid selector */ }
    }
    const evaluation = evaluateExpect(payload.expect, page.url(), bodyText, presentSelectors);
    const screenshot = await capture(payload.review_id, page);
    let status = "inconclusive";
    let reason = "Browser steps completed without a configured expectation. Review the screenshot and console output.";
    if (evaluation.present && evaluation.matched) {
      status = "confirmed";
      reason = "The final browser state matched the expected vulnerable behavior.";
    } else if (evaluation.present) {
      reason = "The final browser state did not match the configured expectation.";
    }
    return {
      status: 200,
      body: {
        status,
        reason,
        steps: results,
        final_url: page.url(),
        screenshot_path: screenshot,
        console: consoleMessages,
        checks: evaluation.checks,
        duration_ms: Date.now() - started,
      },
    };
  } finally {
    await context.close();
    endRun();
  }
}

function authorized(req) {
  if (!RUNNER_TOKEN) return false;
  const expected = Buffer.from(`Bearer ${RUNNER_TOKEN}`);
  const actual = Buffer.from(String(req.headers.authorization || ""));
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error("Request body is too large."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}")); }
      catch { reject(new Error("Request body must be valid JSON.")); }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  res.setHeader("Content-Type", "application/json");
  if (url.pathname === "/health") {
    res.statusCode = 200;
    res.end(JSON.stringify({ ok: true, ready: Boolean(state.browser), idle: !state.browser, detail: state.detail }));
    return;
  }
  if (!authorized(req)) {
    res.statusCode = 401;
    res.end(JSON.stringify({ error: "Unauthorized." }));
    return;
  }
  if (url.pathname !== "/run" || req.method !== "POST") {
    res.statusCode = 404;
    res.end(JSON.stringify({ error: "Not found." }));
    return;
  }
  let body;
  try { body = await readBody(req); }
  catch (error) {
    res.statusCode = 400;
    res.end(JSON.stringify({ error: publicError(error) }));
    return;
  }
  let result;
  try {
    result = await new Promise((resolve, reject) => {
      state.queue = state.queue.then(async () => {
        try { resolve(await handleRun(body)); }
        catch (error) { reject(error); }
      });
    });
  } catch (error) {
    res.statusCode = 500;
    res.end(JSON.stringify({ error: publicError(error) }));
    return;
  }
  res.statusCode = result.status;
  res.end(JSON.stringify(result.body));
});

process.on("SIGTERM", async () => {
  try { await state.browser?.close(); } catch { /* ignore */ }
  process.exit(0);
});

server.listen(PORT, "0.0.0.0", () => {
  log(`browser-runner listening on :${PORT}; Chromium starts on demand`);
});
