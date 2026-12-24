import { resolveCredentialMarkersDeep } from "./credential-markers.js";
import path from "node:path";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { config } from "../config.js";
import { getGlobalSettings } from "../settings.js";
import { store as reviewStore } from "../store.js";
import { componentCommand } from "../review/apk.js";
import { abortableSleep, abortError } from "./http-runner.js";
import { reviewRunnerTarget, cachedReviewRunner } from "./android-runner-pool.js";
import { createEnvelopeKeyPair, isEnvelopeString, unsealDeep } from "../net/envelope.js";

// Per-review envelope keys: the runner receives only the public key and seals
// captured credentials before they cross the API/progress boundary. The
// private key stays in server memory and is never sent to the runner.
const suiteEnvelopeKeys = new Map();

function suiteEnvelopeKey(reviewId) {
  if (!reviewId) {
    const pair = createEnvelopeKeyPair();
    return { ...pair, ephemeral: true };
  }
  const key = String(reviewId);
  const existing = suiteEnvelopeKeys.get(key);
  if (existing) {
    existing.at = Date.now();
    return existing;
  }
  const pair = createEnvelopeKeyPair();
  const entry = { ...pair, at: Date.now(), ephemeral: false };
  suiteEnvelopeKeys.set(key, entry);
  if (suiteEnvelopeKeys.size > 50) {
    const oldest = [...suiteEnvelopeKeys.entries()].sort((a, b) => a[1].at - b[1].at)[0];
    if (oldest) suiteEnvelopeKeys.delete(oldest[0]);
  }
  return entry;
}

function unsealSuitePayload(payload, reviewId, keyPair = null) {
  const privateKey = keyPair?.privateKey || suiteEnvelopeKeys.get(String(reviewId || ""))?.privateKey;
  if (!privateKey) return payload;
  return unsealDeep(payload, privateKey);
}

function redactSealedProgress(value) {
  if (isEnvelopeString(value)) return "[encrypted captured credential]";
  if (Array.isArray(value)) return value.map(redactSealedProgress);
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) out[key] = redactSealedProgress(item);
    return out;
  }
  return value;
}

const MAX_COMMANDS = 20;
const ALLOWED_COMMANDS = new Set([
  "shell", "wait-for-device", "get-state", "get-serialno", "devices",
  "logcat", "exec-out", "pull", "forward", "reverse",
  "install", "install-multiple", "uninstall", "backup", "root", "unroot",
]);

const APK_TOOL_COMMANDS = new Set(["keytool", "apksigner"]);
const TOOL_COMMANDS = new Set([...APK_TOOL_COMMANDS, "curl"]);

const PACKAGE_MANAGER_COMMANDS = new Set(["install", "install-multiple", "uninstall"]);

const HELPER_PLACEHOLDER = /<HELPER(?:_[A-Z]+)?>|\bHELPER_(?:APK|PACKAGE)\b/i;

const BLOCKED_SHELL_TOKENS = new Set([
  "reboot", "shutdown", "halt", "poweroff", "recovery", "sideload", "wipe",
  "factory_reset", "format", "mkfs", "dd", "rm", "mv", "cp", "chmod", "chown",
]);

const BLOCKED_SHELL_PHRASES = [
  /\bpm\s+clear\b/i,
  /\bpm\s+uninstall\b/i,
  /\bpm\s+disable\b/i,
  /\bpm\s+enable\b/i,
  /\bsettings\s+put\b/i,
  /\bsvc\s+(?:power|wifi|data|bluetooth)\b/i,
  /\bam\s+force-stop\b/i,
  /\bcmd\s+(?:wifi|bluetooth|telephony)\b/i,
  /\bcontent\s+(?:delete|update|insert)\b/i,
];

export function androidRunnerConfigured() {
  return Boolean(String(config.androidRunnerUrl || "").trim() || config.playgroundImage);
}

export async function androidDeviceLiveStream(reviewId, { mode = null, signal = null } = {}) {
  const target = await runnerTarget(reviewId, { mode });
  if (!target) throw Object.assign(new Error("Android runner is not configured."), { status: 503 });
  const response = await fetch(`${target.base}/device/h264?review_id=${encodeURIComponent(reviewId || "")}`, {
    headers: target.token ? { Authorization: `Bearer ${target.token}` } : {},
    signal,
  });
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    let message = `Android runner returned ${response.status}.`;
    try { message = JSON.parse(text).error || message; } catch { /* ignore */ }
    throw Object.assign(new Error(message), { status: response.status });
  }
  if (!response.body) throw Object.assign(new Error("The Android runner returned an empty live stream."), { status: 502 });
  return response;
}

async function syncExternalConfigTo(base, token) {
  if (!base) return;
  const settings = getGlobalSettings();
  await postJson(`${base}/external/config`, {
    adb_server: settings.external_adb_server || "",
    serial: settings.external_serial || "",
  }, {
    timeoutMs: 10000,
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  }).catch(() => null);
}

async function syncExternalConfig() {
  const target = await runnerTarget(null, { mode: "external" }).catch(() => null);
  if (!target) return;
  await syncExternalConfigTo(target.base, target.token);
}

// The runner keeps the external ADB address and serial in memory. A runner
// restart (image rebuild, crash) clears them, so device status and start must
// re-send the saved settings instead of reporting "not configured" until the
// next full scan. Cache briefly because status is polled.
let externalConfigSyncedAt = 0;
async function ensureExternalConfigSynced() {
  if (Date.now() - externalConfigSyncedAt < 10000) return;
  externalConfigSyncedAt = Date.now();
  await syncExternalConfig().catch(() => null);
}

function storedDeviceMode(reviewId) {
  const review = reviewId ? reviewStore.get(reviewId) : null;
  if (!review) return null;
  const dynamic = review.dynamic;
  if (dynamic && ["queued", "running"].includes(String(dynamic.status || "")) && dynamic.device_mode) {
    return String(dynamic.device_mode);
  }
  return review.android_scan?.device_mode || null;
}

function modeForReview(reviewId, mode = null) {
  return resolveRequestedDeviceMode(mode || storedDeviceMode(reviewId));
}

export async function androidExternalDevices() {
  // The shared runner owns the external ADB connection. Do not scope this to
  // a review; the infrastructure view needs every authorized device on the
  // configured ADB server, not just the currently leased one.
  await syncExternalConfig();
  return androidDeviceRequest("/devices", { timeoutMs: 25000 });
}

export function resolveRequestedDeviceMode(mode = null) {
  return String(mode || config.androidDeviceMode || "emulator").trim();
}

async function runnerTarget(reviewId, { create = false, mode = null, apiLevel = null } = {}) {
  // Calls that do not pass a mode (status polling, screenshots, module
  // commands) must still resolve to the same host the scan started on.
  // Otherwise an external-device scan starts on the shared runner but every
  // later request looks for a review-specific container that does not exist.
  // Device controls (shell, proxy, Frida, CA, install) do not always pass a
  // mode. Resolve it from the review so an external scan does not fall back to
  // an emulator runner and report "Android runner is not configured".
  const requestedMode = resolveRequestedDeviceMode(mode || storedDeviceMode(reviewId));
  if (reviewId && !mode && requestedMode !== "external") {
    // Calls that do not pass a mode (screenshot, input, stop, shell, install)
    // must use the runner already assigned to this review. Otherwise an
    // emulator review on a server whose default mode is "external" would send
    // those requests to the shared external runner.
    const cached = cachedReviewRunner(reviewId);
    if (cached) {
      return { base: `http://${cached.containerName}:8080`, token: cached.token, runner: cached };
    }
  }
  if (reviewId) {
    let targetError = null;
    const target = await reviewRunnerTarget(reviewId, { create, mode: requestedMode, apiLevel }).catch((error) => {
      targetError = error;
      return null;
    });
    if (target) return target;
    // A review scan must never silently fall back to the shared runner. Only
    // external-device mode is intentionally routed through the shared host.
    if (requestedMode !== "external") {
      if (targetError) {
        throw Object.assign(new Error(targetError.message || "The Android runner could not be prepared."), {
          status: targetError.status || 503,
        });
      }
      return null;
    }
  }
  const base = String(config.androidRunnerUrl || "").replace(/\/+$/, "");
  return base ? { base, token: config.androidRunnerToken || "" } : null;
}

export async function androidDeviceRequest(pathname, { reviewId = null, create = false, mode = null, apiLevel = null, method = "GET", body = null, binary = false, timeoutMs = 30000, signal = null, envelope = false } = {}) {
  if (signal?.aborted) throw abortError();
  const envelopeKey = envelope && body ? suiteEnvelopeKey(reviewId || body.review_id || null) : null;
  const requestBody = envelopeKey && body
    ? { ...body, encryption_public_key: envelopeKey.publicKey }
    : body;
  const target = await runnerTarget(reviewId, { create, mode, apiLevel });
  if (!target) throw Object.assign(new Error("Android runner is not configured."), { status: 503 });
  const base = target.base;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const requestSignal = signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([controller.signal, signal])
    : controller.signal;
  try {
    const response = await fetch(`${base}${pathname}`, {
      method,
      headers: {
        ...(target.token ? { Authorization: `Bearer ${target.token}` } : {}),
        ...(requestBody ? { "Content-Type": "application/json" } : {}),
      },
      body: requestBody ? JSON.stringify(requestBody) : undefined,
      signal: requestSignal,
    });
    if (!response.ok) {
      const text = await response.text().catch(() => "");
      let message = `Android runner returned ${response.status}.`;
      try { message = JSON.parse(text).error || message; } catch { /* ignore */ }
      throw Object.assign(new Error(message), { status: response.status });
    }
    if (binary) {
      return {
        buffer: Buffer.from(await response.arrayBuffer()),
        contentType: response.headers.get("content-type") || "image/png",
      };
    }
    const payload = await response.json().catch(() => ({}));
    return envelopeKey ? unsealSuitePayload(payload, reviewId || body?.review_id || null, envelopeKey) : payload;
  } finally {
    clearTimeout(timer);
  }
}

export function androidAttackerHost(reviewId, payload = {}, { mode = null, apiLevel = null, signal = null } = {}) {
  return androidDeviceRequest("/attacker/host", {
    reviewId,
    create: true,
    mode,
    apiLevel,
    method: "POST",
    body: { review_id: reviewId, ...payload },
    timeoutMs: 30000,
    signal,
  });
}

export function androidAttackerResult(reviewId, token, { mode = null, apiLevel = null, signal = null } = {}) {
  return androidDeviceRequest(`/attacker/result/${encodeURIComponent(String(token || ""))}`, {
    reviewId,
    mode,
    apiLevel,
    timeoutMs: 15000,
    signal,
  });
}

export function androidDeviceLogs(reviewId, since = 0) {
  return androidDeviceRequest(`/logs?since=${Number(since) || 0}`, {
    reviewId,
    create: false,
    timeoutMs: 10000,
  });
}

export async function androidDeviceStatus(reviewId = null, { mode = null, signal = null } = {}) {
  const resolved = modeForReview(reviewId, mode);
  if (resolved === "external") await ensureExternalConfigSynced();
  try {
    const status = await androidDeviceRequest("/health", { reviewId, mode: mode || (reviewId ? resolved : null), timeoutMs: 5000, signal });
    if (reviewId && resolved !== "external") {
      const target = await reviewRunnerTarget(reviewId, { create: false, mode: resolved }).catch(() => null);
      const hostPort = target?.runner?.adbHostPort || null;
      if (hostPort) {
        status.adb_host_port = hostPort;
        status.adb_connect_command = `adb connect 127.0.0.1:${hostPort}`;
        status.scrcpy_command = `scrcpy -s 127.0.0.1:${hostPort}`;
      }
    }
    return status;
  } catch (error) {
    if (!reviewId || error?.status === 503) {
      return {
        configured: true,
        ready: false,
        booting: false,
        idle: true,
        detail: reviewId ? "No dedicated Android runner is running for this review yet." : "Android runner is not configured.",
      };
    }
    throw error;
  }
}

export async function androidDeviceStart(reviewId, { lease = true, mode = null, apiLevel = null, signal = null } = {}) {
  if (modeForReview(reviewId, mode) === "external") await ensureExternalConfigSynced();
  return androidDeviceRequest("/device/start", { reviewId, create: true, mode, apiLevel, method: "POST", body: { review_id: reviewId, lease, mode, api_level: apiLevel }, timeoutMs: 120000, signal });
}


// A scan must not run a module while the emulator is still booting or the
// requested image is being installed. Start the device, then poll until the
// runner reports the exact API level as ready.
export async function waitForAndroidDevice(reviewId, {
  mode = null,
  apiLevel = null,
  signal = null,
  timeoutMs = Math.max(config.androidRunnerTimeoutMs, 20 * 60 * 1000),
} = {}) {
  const started = Date.now();
  let lastStartError = null;
  let startFailures = 0;
  let startedOnce = false;
  let lastStartAt = 0;
  while (Date.now() - started < timeoutMs) {
    if (signal?.aborted) throw abortError();
    if (!startedOnce || Date.now() - lastStartAt > 15000) {
      try {
        await androidDeviceStart(reviewId, { mode, apiLevel, lease: true, signal });
        startedOnce = true;
      } catch (error) {
        // A request timeout also surfaces as AbortError. Only the caller's
        // signal means the run was actually cancelled; otherwise this is a
        // transient start failure and the loop should retry.
        if (signal?.aborted) throw abortError();
        lastStartError = error;
        startFailures += 1;
        if (startFailures >= 3) {
          throw Object.assign(new Error(`Android runner could not start: ${String(error?.message || error).slice(0, 500)}`), { status: 502 });
        }
      } finally {
        lastStartAt = Date.now();
      }
    }
    const status = await androidDeviceStatus(reviewId, { mode, signal }).catch((error) => {
      // A 5s health poll can time out while the emulator is booting. That is
      // not a cancellation; keep polling.
      if (signal?.aborted) throw abortError();
      lastStartError = error;
      return null;
    });
    const wantedApi = mode === "external" ? null : (Number(apiLevel) || null);
    const fallbackApi = Number(config.androidApiLevel32) || 30;
    const abiFallback = status?.abi_fallback === true
      && Number(status.configured_api_level) === wantedApi
      && Number(status.api_level) === fallbackApi;
    if (status?.ready
      && !status.booting
      && (!wantedApi || Number(status.api_level) === wantedApi || abiFallback)) {
      return status;
    }
    await abortableSleep(2000, signal);
  }
  throw Object.assign(new Error(
    `Android device did not become ready${apiLevel ? ` for API ${apiLevel}` : ""} within ${Math.round(timeoutMs / 1000)}s. `
    + `The scan was not started, so no module results were fabricated.${lastStartError ? ` Last runner error: ${String(lastStartError.message || lastStartError).slice(0, 300)}` : ""}`,
  ), { status: 504 });
}

export function androidDeviceStop(reviewId = null, { mode = null } = {}) {
  return androidDeviceRequest("/device/stop", {
    reviewId,
    mode,
    method: "POST",
    body: reviewId ? { review_id: reviewId } : {},
    timeoutMs: 30000,
  });
}

export function androidDeviceReset(reviewId = null) {
  return androidDeviceRequest("/reset", {
    reviewId,
    method: "POST",
    body: {},
    timeoutMs: 300000,
  });
}

export function androidDeviceMitmLog(reviewId, lines = 100, includeNoise = false) {
  return androidDeviceRequest(`/device/mitm/log?review_id=${encodeURIComponent(reviewId)}&lines=${encodeURIComponent(lines)}&include_noise=${includeNoise ? "1" : "0"}`, { reviewId, timeoutMs: 15000 });
}

export function androidDeviceProxyFlows(reviewId, { limit = 200, includeNoise = false } = {}) {
  return androidDeviceRequest(`/device/proxy/flows?review_id=${encodeURIComponent(reviewId)}&limit=${encodeURIComponent(limit)}&include_noise=${includeNoise ? "1" : "0"}`, { reviewId, timeoutMs: 20000 });
}

export function androidDeviceProxyReplay(reviewId, payload = {}) {
  let url = payload.url;
  try {
    const parsed = new URL(url);
    if (["localhost", "127.0.0.1", "::1", "[::1]"].includes(parsed.hostname)) {
      parsed.hostname = "host.docker.internal";
      url = parsed.href;
    }
  } catch { /* keep the supplied URL */ }
  return androidDeviceRequest("/device/proxy/replay", {
    reviewId,
    method: "POST",
    body: { ...payload, url, review_id: reviewId },
    timeoutMs: 60000,
  });
}

export function androidDeviceMitmSecrets(reviewId) {
  return androidDeviceRequest(`/device/mitm/secrets?review_id=${encodeURIComponent(reviewId)}`, { reviewId, timeoutMs: 20000 });
}

export function androidDeviceScreenshot(reviewId, { mode = null } = {}) {
  return androidDeviceRequest(`/device/screenshot?review_id=${encodeURIComponent(reviewId)}`, { reviewId, mode, binary: true, timeoutMs: 30000 });
}

export function androidDeviceInput(reviewId, payload, { mode = null } = {}) {
  return androidDeviceRequest("/device/input", { reviewId, mode, method: "POST", body: { ...payload, review_id: reviewId }, timeoutMs: 30000 });
}

export function androidDeviceAdb(reviewId, command, { manual = false, mode = null } = {}) {
  return androidDeviceRequest("/device/adb", { reviewId, mode, method: "POST", body: { review_id: reviewId, command, manual }, timeoutMs: 60000 });
}

export function androidDevicePull(reviewId, devicePath) {
  return androidDeviceRequest("/device/pull", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, path: devicePath },
    timeoutMs: 200000,
  });
}

export function androidDeviceExec(reviewId, command, { mode = null } = {}) {
  return androidDeviceRequest("/device/exec", { reviewId, mode, method: "POST", body: { review_id: reviewId, command }, timeoutMs: 150000 });
}

export function androidDeviceReplay(reviewId, payload = {}) {
  return androidDeviceRequest("/device/replay", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, ...payload },
    timeoutMs: 70000,
  });
}

export function androidDeviceWebSocket(reviewId, payload = {}) {
  return androidDeviceRequest("/device/ws", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, ...payload },
    timeoutMs: 30000,
  });
}

export function androidDeviceTools(reviewId = null) {
  return androidDeviceRequest("/device/tools", { reviewId, timeoutMs: 30000 });
}

export function androidDeviceProxy(reviewId, action, proxy = "") {
  return androidDeviceRequest("/device/proxy", { reviewId, method: "POST", body: { review_id: reviewId, action, proxy }, timeoutMs: 120000 });
}

export function androidDeviceCa(reviewId) {
  return androidDeviceRequest("/device/ca", { reviewId, method: "POST", body: { review_id: reviewId }, timeoutMs: 120000 });
}

export function androidDeviceCaUpload(reviewId, { filename = "", data = "" } = {}) {
  return androidDeviceRequest("/device/ca/upload", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, filename, data },
    timeoutMs: 120000,
  });
}

export function androidDeviceComponents(reviewId, packageName) {
  return androidDeviceRequest(`/device/components?review_id=${encodeURIComponent(reviewId)}&package=${encodeURIComponent(packageName)}`, { reviewId, timeoutMs: 150000 });
}

export function androidDeviceComponent(reviewId, payload) {
  return androidDeviceRequest("/device/component", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, ...payload },
    timeoutMs: 60000,
  });
}

export function androidDeviceFuzzComponents(reviewId, payload) {
  return androidDeviceRequest("/device/fuzz-components", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, ...payload },
    timeoutMs: 600000,
  });
}

export function androidDeviceUnpin(reviewId, packageName, duration = 300) {
  return androidDeviceRequest("/device/unpin", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, package: packageName, duration },
    timeoutMs: 240000,
  });
}

export function androidDeviceUnpinStop(reviewId, packageName) {
  return androidDeviceRequest("/device/unpin/stop", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, package: packageName },
    timeoutMs: 30000,
  });
}

export function androidDeviceUnpinLog(reviewId, log) {
  return androidDeviceRequest(`/device/unpin/log?log=${encodeURIComponent(log)}`, { reviewId, timeoutMs: 30000 });
}

export function androidDeviceFrida(reviewId, action, { mode = null } = {}) {
  return androidDeviceRequest("/device/frida", { reviewId, mode, method: "POST", body: { review_id: reviewId, action }, timeoutMs: 180000 });
}

export function androidDeviceFridaScripts(reviewId) {
  return androidDeviceRequest(`/device/frida/scripts?review_id=${encodeURIComponent(reviewId)}`, { reviewId, timeoutMs: 30000 });
}

export function androidDeviceFridaUpload(reviewId, { filename = "", content = "" } = {}) {
  return androidDeviceRequest("/device/frida/upload", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, filename, content },
    timeoutMs: 60000,
  });
}

export function androidDeviceFridaChain(reviewId, { packageName = "", scripts = [], duration = 300, mode = null } = {}) {
  return androidDeviceRequest("/device/frida/chain", {
    reviewId,
    mode,
    method: "POST",
    body: { review_id: reviewId, package: packageName, scripts, duration },
    timeoutMs: 240000,
  });
}

export function androidDeviceFileHub(reviewId, { helperId = "", ttlSeconds = 300 } = {}) {
  return androidDeviceRequest("/device/file-hub", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, helper_id: helperId, ttl_seconds: ttlSeconds },
    timeoutMs: 30000,
  });
}

export function androidDeviceFridaProbe(reviewId, { packageName = "", script = "", duration = 45, mode = "spawn", launchActivity = null } = {}) {
  const seconds = Math.max(10, Math.min(120, Number(duration) || 45));
  return androidDeviceRequest("/device/frida/probe", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, package: packageName, script, duration: seconds, mode, launch_activity: launchActivity || null },
    timeoutMs: (seconds + 60) * 1000,
  });
}

export function androidDeviceFridaStop(reviewId, packageName) {
  return androidDeviceRequest("/device/frida/stop", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, package: packageName },
    timeoutMs: 30000,
  });
}

export function androidDeviceUninstall(reviewId, packageName) {
  return androidDeviceRequest("/device/uninstall", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, package: packageName },
    timeoutMs: 150000,
  });
}

export function androidDeviceClean(reviewId, keepPackage = null) {
  return androidDeviceRequest("/device/clean", {
    reviewId,
    method: "POST",
    body: { review_id: reviewId, keep: keepPackage || "" },
    timeoutMs: 300000,
  });
}

export function androidDeviceRoot(reviewId) {
  return androidDeviceRequest("/device/root", { reviewId, method: "POST", body: { review_id: reviewId }, timeoutMs: 60000 });
}

export function androidDeviceUnroot(reviewId) {
  return androidDeviceRequest("/device/unroot", { reviewId, method: "POST", body: { review_id: reviewId }, timeoutMs: 60000 });
}

export function androidDeviceInstall(reviewId, payload, { mode = null } = {}) {
  return androidDeviceRequest("/device/install", { reviewId, mode, method: "POST", body: { ...payload, review_id: reviewId }, timeoutMs: 240000 });
}

export async function restartAndroidRunnerContainer() {
  const base = String(config.androidRunnerUrl || "").replace(/\/+$/, "");
  if (!base) return false;
  return new Promise((resolve) => {
    const target = new URL(`${base}/admin/restart`);
    const transport = target.protocol === "https:" ? https : http;
    const request = transport.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || undefined,
      path: `${target.pathname}${target.search}`,
      method: "POST",
      headers: config.androidRunnerToken ? { Authorization: `Bearer ${config.androidRunnerToken}` } : {},
    }, (response) => {
      response.resume();
      response.on("end", () => resolve(response.statusCode >= 200 && response.statusCode < 300));
    });
    request.setTimeout(10000, () => request.destroy());
    request.on("error", () => resolve(false));
    request.end();
  });
}

async function waitForAndroidRunner(base, signal) {
  const deadline = Date.now() + 20 * 60 * 1000;
  while (Date.now() < deadline) {
    if (signal?.aborted) {
      const error = new Error("Verification cancelled.");
      error.name = "AbortError";
      throw error;
    }
    try {
      const response = await fetch(`${base}/health`, { signal });
      if (response.ok) return;
    } catch { /* not reachable yet */ }
    await new Promise((resolve) => setTimeout(resolve, 5000));
  }
  throw new Error("The Android runner did not become reachable within 10 minutes.");
}

// Find the package the review actually stored. APK uploads may live as
// upload.zip, upload.apk, or inside an upload/ folder, so the runner always
// receives a copy named upload.zip.
function resolveAndroidPackage(reviewId) {
  const dir = path.join(config.dataDir, "reviews", reviewId);
  const direct = [
    path.join(dir, "upload.zip"),
    path.join(dir, "upload.apk"),
    path.join(dir, "upload.apks"),
    path.join(dir, "upload.xapk"),
  ];
  for (const candidate of direct) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
  }
  const nested = path.join(dir, "upload");
  if (fs.existsSync(nested)) {
    const found = fs.readdirSync(nested)
      .filter((name) => /\.(?:apk|apks|xapk|zip)$/i.test(name))
      .map((name) => path.join(nested, name))
      .find((file) => fs.existsSync(file) && fs.statSync(file).isFile());
    if (found) return found;
  }
  return null;
}

function uploadAndroidPackage(base, reviewId, token) {
  const file = resolveAndroidPackage(reviewId);
  if (!file) return Promise.reject(new Error("No APK package is available for this review. Upload an APK or APKS and rerun the scan."));
  const target = new URL(`${base}/package/${encodeURIComponent(reviewId)}`);
  const transport = target.protocol === "https:" ? https : http;
  const size = fs.statSync(file).size;
  return new Promise((resolve, reject) => {
    const request = transport.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || undefined,
      path: `${target.pathname}${target.search}`,
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": size,
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        if (response.statusCode >= 200 && response.statusCode < 300) resolve();
        else reject(new Error(`Android package upload returned HTTP ${response.statusCode}: ${Buffer.concat(chunks).toString("utf8").slice(0, 300)}`));
      });
    });
    request.setTimeout(5 * 60 * 1000, () => request.destroy(new Error("Android package upload timed out.")));
    request.on("error", reject);
    fs.createReadStream(file).pipe(request);
  });
}

// The runner only responds after a suite finishes, which can take 10+ minutes.
// Node's global fetch (undici) aborts when response headers take longer than
// 5 minutes, so use the core HTTP client with an explicit socket timeout.
function postJson(url, body, { signal, timeoutMs = 0, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const transport = target.protocol === "https:" ? https : http;
    const payload = JSON.stringify(body);
    const request = transport.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || undefined,
      path: `${target.pathname}${target.search}`,
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(payload),
        ...headers,
      },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json = {};
        try {
          json = JSON.parse(text || "{}");
        } catch {
          json = {};
        }
        resolve({ ok: (response.statusCode || 0) >= 200 && (response.statusCode || 0) < 300, status: response.statusCode || 0, json, text });
      });
    });
    request.on("error", reject);
    if (timeoutMs > 0) {
      request.setTimeout(timeoutMs, () => request.destroy(new Error(`Android runner request timed out after ${Math.round(timeoutMs / 1000)}s.`)));
    }
    if (signal) {
      if (signal.aborted) {
        request.destroy(Object.assign(new Error("Verification cancelled."), { name: "AbortError" }));
        return;
      }
      signal.addEventListener("abort", () => {
        request.destroy(Object.assign(new Error("Verification cancelled."), { name: "AbortError" }));
      }, { once: true });
    }
    request.write(payload);
    request.end();
  });
}

function stringValue(value, max = 4000) {
  return String(value ?? "").trim().slice(0, max);
}

function tokenize(value) {
  const tokens = [];
  let current = "";
  let quote = null;
  for (const character of String(value || "")) {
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

function decodeHostShellArgument(value) {
  let text = String(value || "").trim();
  // PoC code is written for a host shell: `adb shell '...'` and the shell's
  // quote-concatenation form `'\''` for an embedded single quote. The device
  // must receive the decoded command, not the host quoting characters.
  if (text.startsWith("'") && text.endsWith("'")) {
    text = text.slice(1, -1).replace(/'\\''/g, "'");
  } else if (text.startsWith('"') && text.endsWith('"')) {
    text = text.slice(1, -1).replace(/\\"/g, '"');
  }
  return text;
}

function splitShellChain(line) {
  const parts = [];
  let current = "";
  let quote = null;
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (escaped) {
      current += char;
      escaped = false;
      continue;
    }
    if (char === "\\" && quote !== "'") {
      current += char;
      escaped = true;
      continue;
    }
    if (quote) {
      current += char;
      if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      current += char;
      continue;
    }
    if ((char === "&" && line[index + 1] === "&")
      || (char === "|" && line[index + 1] === "|")
      || char === ";") {
      parts.push(current);
      current = "";
      if ((char === "&" || char === "|") && line[index + 1] === char) index += 1;
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts;
}

function splitPipeline(segment) {
  const parts = [];
  let current = "";
  let quote = null;
  let escaped = false;
  for (let index = 0; index < segment.length; index += 1) {
    const char = segment[index];
    if (escaped) {
      current += char;
      escaped = false;
      continue;
    }
    if (char === "\\" && quote !== "'") {
      current += char;
      escaped = true;
      continue;
    }
    if (quote) {
      current += char;
      if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      current += char;
      continue;
    }
    if (char === "|" && segment[index + 1] !== "|" && segment[index - 1] !== "|") {
      parts.push(current);
      current = "";
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts;
}

function shellToken(value) {
  const text = String(value ?? "");
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(text) ? text : `'${text.replace(/'/g, `'\\''`)}'`;
}

function logcatPipeline(argv, stages) {
  if (!argv.length || String(argv[0] || "").toLowerCase() !== "logcat") return null;
  if (!stages.every((tokens) => ["grep", "egrep", "fgrep"].includes(String(tokens[0] || "").toLowerCase()))) return null;
  const logcatArgs = [...argv.slice(1)].map(String);
  // A streaming logcat never returns on its own. Automated verification uses a
  // bounded dump so the grep pipeline completes instead of timing out.
  if (!logcatArgs.includes("-d") && !logcatArgs.some((item) => /^--dump$/i.test(item))) {
    logcatArgs.push("-d", "-t", "500");
  }
  const filters = stages.map((tokens) => tokens.map(shellToken).join(" ")).join(" | ");
  return ["shell", `logcat${logcatArgs.length ? ` ${logcatArgs.map(shellToken).join(" ")}` : ""} | ${filters}`];
}

function parseAndroidCode(code) {
  const commands = [];
  for (const rawLine of String(code || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    for (const segment of splitShellChain(line.replace(/^\$\s*/, ""))) {
      const pipeline = splitPipeline(segment).map((part) => part.trim()).filter(Boolean);
      if (pipeline.length > 1) {
        const first = tokenize(pipeline[0]);
        const adbIndex = first[0] === "adb" ? 0 : first.indexOf("adb");
        if (adbIndex >= 0) {
          const adbArgv = first.slice(adbIndex + 1);
          const converted = logcatPipeline(adbArgv, pipeline.slice(1).map((stage) => tokenize(stage)));
          if (converted) {
            commands.push({ kind: "adb", argv: converted });
            continue;
          }
        }
      }
      const cleaned = segment.trim();
      if (!cleaned) continue;
      // Preserve the device-shell command verbatim so quoting and semicolons
      // survive. Splitting and re-joining argv loses the original quoting.
      const shellMatch = cleaned.match(/^adb\s+shell\s+(.+)$/i);
      if (shellMatch) {
        commands.push({ kind: "adb", argv: ["shell", decodeHostShellArgument(shellMatch[1])] });
        continue;
      }
      const tokens = tokenize(cleaned);
      if (!tokens.length) continue;
      if (TOOL_COMMANDS.has(tokens[0])) {
        commands.push({
          kind: "tool",
          argv: APK_TOOL_COMMANDS.has(tokens[0]) ? withApkPath(tokens) : tokens,
        });
        continue;
      }
      const adbIndex = tokens[0] === "adb" ? 0 : tokens.indexOf("adb");
      if (adbIndex < 0) continue;
      const argv = tokens.slice(adbIndex + 1);
      if (argv.length) commands.push({ kind: "adb", argv });
    }
  }
  return commands;
}

export function parseAdbCode(code) {
  return parseAndroidCode(code)
    .filter((command) => command.kind === "adb")
    .map(({ argv }) => ({ argv }));
}

const APK_ARGUMENT_PATTERN = /^(?:\$\{?apk(?:_path)?\}?|<apk(?:_path)?>|[^/\\\s]+\.apk)$/i;

function normalizeApkArgument(token) {
  return APK_ARGUMENT_PATTERN.test(String(token ?? "").trim()) ? "<APK_PATH>" : String(token ?? "");
}

function withApkPath(argv) {
  const normalized = [];
  let hasApk = false;
  for (const item of argv) {
    const token = normalizeApkArgument(item);
    if (token === "<APK_PATH>") {
      if (hasApk) continue;
      hasApk = true;
    }
    normalized.push(token);
  }
  if (!hasApk) normalized.push("<APK_PATH>");
  return normalized;
}

export function parseToolCode(code) {
  return parseAndroidCode(code).filter((command) => command.kind === "tool");
}

function defaultAdbExpect() {
  return {
    exit_code: 0,
    stdout_nonempty: true,
    stdout_not_contains: [
      "Permission Denial",
      "SecurityException",
      "not debuggable",
      "Permission denied",
      "Error: Activity not started",
      "Error: Not found",
      "unknown package",
      "No result found.",
    ],
    stderr_not_contains: [
      "Exception",
      "IllegalArgumentException",
      "Error:",
      "Error while accessing provider",
      "Unknown URI",
    ],
  };
}

function toolExpect(poc) {
  const expected = String(poc.expected_vulnerable || "");
  const marker = expected.match(/CN=([A-Za-z0-9 ._-]+)/i)?.[0]?.replace(/[.\s]+$/, "")
    || (/android debug/i.test(expected) ? "Android Debug" : null);
  return {
    exit_code: 0,
    stdout_nonempty: true,
    ...(marker ? { stdout_contains: [marker] } : {}),
  };
}

function normalizeCommand(raw, { allowStateChanging = false } = {}) {
  let argv = [];
  if (Array.isArray(raw)) argv = raw.map((item) => String(item ?? ""));
  else if (raw && typeof raw === "object" && Array.isArray(raw.argv)) argv = raw.argv.map((item) => String(item ?? ""));
  else if (typeof raw === "string") argv = tokenize(raw);
  else if (raw && typeof raw === "object" && typeof raw.command === "string") argv = tokenize(raw.command);
  argv = argv.filter((item) => item !== "").slice(0, 40);
  if (!argv.length) return { invalid: "Empty command." };
  const kind = raw && typeof raw === "object" && raw.kind === "tool" ? "tool" : "adb";
  // Structured PoCs sometimes include the host-side `adb` prefix even though
  // argv is expected to start at the adb subcommand. Strip it instead of
  // rejecting a valid command as "adb adb is not allowed". Repeated prefixes
  // and a leading shell prompt marker are tolerated.
  if (kind !== "tool" && argv[0] === "$") argv = argv.slice(1);
  while (kind !== "tool" && /^adb(?:\.exe)?$/i.test(argv[0] || "")) argv = argv.slice(1);
  if (!argv.length) return { invalid: "Empty adb command." };
  if (kind === "tool") {
    if (!TOOL_COMMANDS.has(argv[0])) return { invalid: `Local tool ${argv[0]} is not allowed.` };
    return {
      kind: "tool",
      argv: APK_TOOL_COMMANDS.has(argv[0]) ? withApkPath(argv) : argv,
      id: stringValue(raw?.id, 60) || null,
      expect: raw?.expect && typeof raw.expect === "object" ? raw.expect : null,
    };
  }
  if (PACKAGE_MANAGER_COMMANDS.has(argv[0])) {
    return {
      skip: "This PoC installs or uninstalls an additional package. The dynamic runner only installs the uploaded app under test; run package-manager steps manually on a disposable device.",
    };
  }
  if (!ALLOWED_COMMANDS.has(argv[0])) return { invalid: `adb ${argv[0]} is not allowed for dynamic verification.` };
  if (argv[0] === "shell") {
    const shellArgs = argv.slice(1);
    if (shellArgs.some((item) => BLOCKED_SHELL_TOKENS.has(item.toLowerCase()))) {
      return { invalid: `Destructive adb shell command blocked: adb ${argv.join(" ")}` };
    }
    const joined = shellArgs.join(" ");
    if (!allowStateChanging && BLOCKED_SHELL_PHRASES.some((pattern) => pattern.test(joined))) {
      return { invalid: `State-changing adb command blocked: adb ${argv.join(" ")}` };
    }
  }
  return {
    argv,
    id: stringValue(raw?.id, 60) || null,
    expect: raw?.expect && typeof raw.expect === "object" ? raw.expect : null,
    ...(raw?.tap_action === true ? { tap_action: true } : {}),
  };
}

// AI reviews sometimes emit a useful manual finding with no executable
// command. Rebuild the adb probe from the finding's evidence and the APK
// component map instead of skipping a valid finding.
function customSchemeUrl(text) {
  const matches = String(text || "").match(/\b([a-z][a-z0-9+.-]*):\/\/[^\s"'<>]+/gi) || [];
  const excluded = new Set(["http", "https", "content", "android", "file", "market", "intent", "package", "mailto", "tel", "sms", "ftp"]);
  const full = matches.find((match) => !excluded.has(match.split(":")[0].toLowerCase()));
  if (full) return full;
  const bare = String(text || "").match(/\b([a-z][a-z0-9+.-]*):\/\//i);
  if (bare && !excluded.has(bare[1].toLowerCase())) return `${bare[1]}://probe`;
  return null;
}

function synthesizeManualPoc(finding, context) {
  const apk = context?.apk;
  const packageName = apk?.package;
  if (!packageName) return null;
  const evidence = (Array.isArray(finding.evidence) ? finding.evidence : [])
    .map((item) => `${item?.excerpt || ""} ${item?.claim || ""}`)
    .join("\n");
  const text = `${finding.title || ""}\n${finding.impact || ""}\n${evidence}`;
  const components = [];
  for (const [key, list] of Object.entries(apk.components || {})) {
    const kind = key === "activities" ? "activity"
      : key === "services" ? "service"
        : key === "receivers" ? "receiver"
          : key === "providers" ? "provider" : null;
    if (!kind) continue;
    for (const component of Array.isArray(list) ? list : []) components.push({ ...component, kind });
  }
  const shortName = (name) => String(name || "").split(".").pop();
  const contentUri = text.match(/content:\/\/[^\s"'<>]+/i)?.[0] || null;
  const contentUris = Array.isArray(apk.dex?.content_uris) ? apk.dex.content_uris : [];
  // A custom-scheme finding must be exercised with that scheme, not with an
  // HTTPS deep link that happens to land on the same activity. Only the
  // title/impact define the finding's target; evidence may mention unrelated
  // schemes from the same intent filter.
  const schemeUrl = customSchemeUrl(`${finding.title || ""} ${finding.impact || ""}`);
  if (schemeUrl) {
    return {
      argv: ["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", schemeUrl],
      expect: defaultAdbExpect(),
    };
  }

  // A provider finding usually carries the exact content:// URI in its
  // evidence. Prefer that over matching the class name, which can collide with
  // an activity named ContentProviderActivity.
  if (contentUri && /provider|content|user_pins/i.test(text)) {
    return {
      argv: ["shell", "content", "query", "--uri", contentUri],
      expect: defaultAdbExpect(),
    };
  }

  let component = components.find((item) => {
    const short = shortName(item.name);
    return short && text.includes(short);
  });
  if (!component) {
    component = components.find((item) => (item.authorities || []).some((authority) => text.includes(authority)));
  }
  if (component) {
    if (component.kind === "provider" && contentUri) {
      return {
        argv: ["shell", "content", "query", "--uri", contentUri],
        expect: defaultAdbExpect(),
      };
    }
    const command = componentCommand(component, packageName, contentUris);
    if (command) return command;
  }
  if (/debuggable|run-as|debugger attach/i.test(text)) {
    return {
      argv: ["shell", "run-as", packageName, "id"],
      expect: {
        exit_code: 0,
        stdout_not_contains: ["not debuggable", "Permission denied", "unknown package"],
        stderr_not_contains: ["Exception", "Error:"],
      },
    };
  }
  if (contentUri && /provider|content/i.test(text)) {
    return {
      argv: ["shell", "content", "query", "--uri", contentUri],
      expect: defaultAdbExpect(),
    };
  }
  // Fall back to the only exported component of the kind named in the finding.
  const kind = /provider|content/i.test(text) ? "provider"
    : /receiver|broadcast/i.test(text) ? "receiver"
      : /service/i.test(text) ? "service"
        : /activity|deep.?link|view/i.test(text) ? "activity" : null;
  const candidates = kind ? components.filter((item) => item.kind === kind) : [];
  if (candidates.length === 1) {
    const command = componentCommand(candidates[0], packageName, contentUris);
    if (command) return command;
  }
  return null;
}

function unresolvedAndroidPlaceholders(...values) {
  const found = new Set();
  const ignored = new Set(["APK_PATH", "APK", "EVIDENCE_DIR"]);
  for (const value of values) {
    const text = typeof value === "string" ? value : JSON.stringify(value || "");
    for (const match of String(text || "").matchAll(/<([A-Z][A-Z0-9_]{1,40})>/g)) {
      const name = match[1];
      if (!ignored.has(name)) found.add(name);
    }
  }
  return [...found];
}

export function buildAndroidPoC(finding, options = {}) {
  const allowStateChanging = options.allowStateChanging === true;
  let poc = { ...(finding.proof_of_concept || {}) };
  if (options.variables) poc = resolveCredentialMarkersDeep(poc, options.variables);
  if (/<file>/i.test(String(poc.code || ""))) {
    // Storage PoCs are generated with a <file> placeholder because the static
    // stage does not know which prefs file holds the secret. Resolve it from
    // the runtime evidence; prefer a file whose XML contains token/secret keys.
    const evidenceText = (Array.isArray(finding.evidence) ? finding.evidence : [])
      .map((item) => String(item?.excerpt || ""))
      .join("\n");
    const sections = evidenceText.split(/^---\s+/m);
    let selected = null;
    for (const section of sections) {
      const match = section.match(/\/data\/data\/[^/\s]+\/shared_prefs\/([^/\s]+)\.xml/);
      if (!match) continue;
      if (!selected) selected = match[1];
      if (/<string[^>]*name="[^"]*(?:token|secret|password|api_key|auth)/i.test(section)) {
        selected = match[1];
        break;
      }
    }
    if (!selected) {
      return { skip: "This storage PoC uses an unresolved <file> placeholder and the runtime evidence does not name the shared_preferences file." };
    }
    poc.code = String(poc.code).replace(/<file>/gi, selected);
  }
  const parsedFromCode = parseAndroidCode(poc.code);
  const structuredCommands = (Array.isArray(poc.request?.commands) && poc.request.commands.length > 0)
    || (Array.isArray(poc.commands) && poc.commands.length > 0);
  if (poc.type === "manual" && !parsedFromCode.length && !structuredCommands) {
    const synthesized = synthesizeManualPoc(finding, options.context);
    if (!synthesized) {
      return { skip: "No adb or local-tool commands were found in this manual PoC." };
    }
    return buildAndroidPoC({
      ...finding,
      proof_of_concept: {
        ...poc,
        type: "adb",
        status: "ready_for_manual_validation",
        safety: "read_only",
        code: `adb ${synthesized.argv.join(" ")}`,
        request: {
          commands: [{ ...synthesized, id: "synthesized" }],
          ...(synthesized.expect ? { expect: synthesized.expect } : {}),
        },
      },
    }, options);
  }
  if (poc.type !== "adb" && poc.type !== "manual") {
    return { skip: "Not an Android adb proof of concept." };
  }
  if (poc.status === "omitted_for_safety") return { skip: "PoC was omitted for safety." };
  if (poc.safety === "destructive") return { skip: "Destructive PoCs are not executed." };
  const rawCommands = Array.isArray(poc.request?.commands)
    ? poc.request.commands
    : Array.isArray(poc.commands) && poc.commands.length
      ? poc.commands
      : parsedFromCode;
  if (!rawCommands.length) return { skip: "No structured adb or tool commands are available." };
  const missingPlaceholders = unresolvedAndroidPlaceholders(poc.code, rawCommands);
  if (missingPlaceholders.length) {
    return {
      skip: `PoC uses unresolved placeholder${missingPlaceholders.length === 1 ? "" : "s"} (${missingPlaceholders.map((name) => `<${name}>`).join(", ")}); supply authorized test data or run the documented manual steps instead of executing a literal placeholder.`,
      missing: missingPlaceholders,
    };
  }
  if (rawCommands.length > MAX_COMMANDS) {
    return { skip: `PoC has ${rawCommands.length} commands; the limit is ${MAX_COMMANDS}.` };
  }
  if (rawCommands.some((raw) => HELPER_PLACEHOLDER.test(JSON.stringify(raw)))) {
    return {
      skip: "This PoC requires a helper APK or helper package that is not part of the uploaded app. The dynamic runner cannot supply that test artifact; perform this step manually with an authorized helper APK on a disposable device.",
    };
  }
  if (rawCommands.some((raw) => /<PATH>/.test(JSON.stringify(raw)))) {
    return {
      skip: "This PoC uses an unresolved <PATH> placeholder. Regenerate it with the package's concrete APK path before running dynamic verification.",
    };
  }
  const normalizeProviderSqlArgv = (argv) => {
    if (!Array.isArray(argv) || argv[0] !== "shell" || argv[1] !== "content" || argv[2] !== "query") return argv;
    const whereIndex = argv.indexOf("--where");
    if (whereIndex < 0 || !argv[whereIndex + 1]) return argv;
    const claimText = `${finding.title || ""} ${finding.impact || ""} ${poc.title || ""}`;
    if (!/sql injection|selection.*sql|raw sql|sqlite.*selection|provider.*sql/i.test(claimText)) return argv;
    let value = String(argv[whereIndex + 1]).replace(/\\'/g, "'");
    const compact = value.replace(/\s+/g, " ").trim();
    if (/^["']?%*["']?\s*or\s*["']?1["']?\s*=\s*["']?1["']?%*["']?$/i.test(compact)
      || (/'?\bor\b'?\s*1\s*=\s*'?1/i.test(value) && !/--|\/\*|#/.test(value))) {
      value = "' OR 1=1 --";
    }
    if (value === argv[whereIndex + 1]) return argv;
    const next = [...argv];
    next[whereIndex + 1] = value;
    return next;
  };
  const normalized = [];
  for (const raw of rawCommands) {
    const command = normalizeCommand(raw, { allowStateChanging });
    if (command.skip) return { skip: command.skip };
    if (command.invalid) return { skip: command.invalid };
    command.argv = normalizeProviderSqlArgv(command.argv);
    // Android 8+ blocks background service starts. Use the foreground-service
    // variant so exported services can be exercised from adb.
    if (command.argv?.[0] === "shell" && command.argv?.[1] === "am" && command.argv?.[2] === "startservice") {
      command.argv[2] = "start-foreground-service";
    }
    normalized.push(command);
  }
  // adb backup prompts on the device, but the runner owns the emulator and
  // answers that prompt itself, so keep the command in the plan.
  const commands = normalized;
  // Exported-activity PoCs launch the activity and immediately tap a control.
  // The first frame is often not interactive yet, so the tap and the dump see
  // the empty form instead of the command output. Give the activity a moment
  // to render before a tap/uiautomator step.
  for (let index = 0; index < commands.length - 1; index += 1) {
    const current = (commands[index].argv || []).join(" ");
    const next = (commands[index + 1]?.argv || []).join(" ");
    if (/\bam\s+start\b/.test(current) && /\binput\s+tap\b|uiautomator/i.test(next)) {
      commands.splice(index + 1, 0, { kind: "adb", argv: ["shell", "sleep", "5"] });
      index += 1;
    } else if (/\binput\s+tap\b/.test(current) && /uiautomator/i.test(next)) {
      // The tapped action may do network or shell work; give it time to write
      // the result TextView before dumping the hierarchy.
      commands.splice(index + 1, 0, { kind: "adb", argv: ["shell", "sleep", "3"] });
      index += 1;
    }
  }
  const droppedBackup = false;
  const schemeUrl = customSchemeUrl(`${finding.title || ""} ${finding.impact || ""}`);
  if (schemeUrl && !commands.some((command) => command.argv.join(" ").includes(schemeUrl.split("://")[0] + "://"))) {
    return { skip: `The PoC does not exercise the ${schemeUrl.split("://")[0]}:// scheme named in this finding. Generate an adb command that opens ${schemeUrl} before running dynamic verification.` };
  }
  const hasTool = commands.some((command) => command.kind === "tool");
  const hasBackup = commands.some((command) => command.kind !== "tool" && command.argv?.[0] === "backup");
  const stepText = Array.isArray(poc.steps) ? poc.steps.join("\n") : "";
  const hasUiDriver = commands.some((command) => /\binput\s+(?:tap|text|keyevent|swipe)\b|uiautomator/i.test((command.argv || []).join(" ")));
  const startsActivity = commands.some((command) => /\bam\s+start\b/i.test((command.argv || []).join(" ")));
  const wantsTap = !hasUiDriver && startsActivity
    && /\b(?:tap|press)\b[^\n]{0,80}\b(?:button|run(?: test)?|test|submit|execute|go|send|apply|continue|next|ok)\b/i.test(stepText);
  const inputMatch = stepText.match(/\b(?:enter|type|input)\s+["'`]?([^\n"'`]+?)["'`]?\s+(?:in|into)\s+(?:the\s+)?[^\n.]*?\bfield\b/i);
  const wantsUiInput = !hasUiDriver && startsActivity && inputMatch
    && !commands.some((command) => Array.isArray(command.argv) && command.argv.includes("--es"));
  if (wantsUiInput) {
    const value = String(inputMatch[1] || "").trim();
    if (value) {
      commands.push({
        kind: "adb",
        argv: ["shell", "input", "text", value],
        id: "ui-input",
        ui_input: value,
      });
    }
  }
  if (wantsTap) {
    commands.push({
      kind: "adb",
      argv: ["shell", "input", "tap", "0", "0"],
      id: "tap-action",
      tap_action: true,
    });
  }
  const explicitExpect = poc.request?.expect && typeof poc.request.expect === "object"
    ? poc.request.expect
    : poc.expect && typeof poc.expect === "object" ? poc.expect : null;
  let expect = explicitExpect
    || (hasTool ? toolExpect(poc) : hasBackup ? { exit_code: 0, file_exists: true } : defaultAdbExpect());
  const signalText = `${finding.title || ""} ${finding.impact || ""} ${poc.expected_vulnerable || ""}`;
  if (!hasTool && /uid=|gid=|shell identity|command injection|shell metacharacter/i.test(signalText)
    && !(Array.isArray(explicitExpect?.stdout_contains) && explicitExpect.stdout_contains.length)) {
    // A generic exit-0 launch expectation is not proof of command injection.
    // Require the shell identity produced by the injected command in the app output.
    expect = {
      ...(explicitExpect || {}),
      exit_code: 0,
      stdout_contains: ["uid=", "gid="],
      stdout_not_contains: [...new Set([
        ...(Array.isArray(explicitExpect?.stdout_not_contains) ? explicitExpect.stdout_not_contains : []),
        "Permission Denial", "SecurityException", "not debuggable", "Permission denied", "Error: Activity not started", "unknown package",
      ])],
      stderr_not_contains: [...new Set([
        ...(Array.isArray(explicitExpect?.stderr_not_contains) ? explicitExpect.stderr_not_contains : []),
        "Exception", "IllegalArgumentException", "Error:", "Unknown URI",
      ])],
    };
  } else if (!explicitExpect && !hasTool) {
    if (/sql injection/i.test(signalText) && /blind|true condition|row\(s\)|differential/i.test(signalText)) {
      // A boolean differential intentionally includes a false query that
      // returns no rows. Require the true-side rows, not a nonempty result for
      // every command.
      expect = {
        exit_code: 0,
        stdout_contains: ["Row:"],
        stdout_not_contains: ["Permission Denial", "SecurityException", "not debuggable", "Permission denied", "unknown package"],
        stderr_not_contains: ["Exception", "IllegalArgumentException", "Error:", "Error while accessing provider", "Unknown URI"],
      };
    }
  }
  return {
    commands,
    expect,
    safety: poc.safety || "read_only",
    title: poc.title || finding.title,
    generated_from_code: Boolean(parsedFromCode.length && !poc.request?.commands?.length),
    dropped_backup: droppedBackup,
  };
}

function summarizeExpect(expect) {
  if (!expect) return null;
  return {
    exit_code: Number.isInteger(expect.exit_code) ? expect.exit_code : undefined,
    stdout_nonempty: expect.stdout_nonempty === true ? true : undefined,
    file_exists: expect.file_exists === true ? true : undefined,
    file_min_bytes: Number.isInteger(expect.file_min_bytes) ? expect.file_min_bytes : undefined,
    stdout_contains: Array.isArray(expect.stdout_contains)
      ? expect.stdout_contains.map((item) => stringValue(item, 300)).filter(Boolean).slice(0, 10)
      : undefined,
    stdout_not_contains: Array.isArray(expect.stdout_not_contains)
      ? expect.stdout_not_contains.map((item) => stringValue(item, 300)).filter(Boolean).slice(0, 10)
      : undefined,
    stderr_not_contains: Array.isArray(expect.stderr_not_contains)
      ? expect.stderr_not_contains.map((item) => stringValue(item, 300)).filter(Boolean).slice(0, 10)
      : undefined,
  };
}

let statusCache = { at: 0, value: null };

export async function androidRunnerStatus({ start = false, reviewId = null } = {}) {
  if (!androidRunnerConfigured()) {
    return { configured: false, ready: false, detail: "Android runner is not configured." };
  }
  if (!reviewId && !start && statusCache.value && Date.now() - statusCache.at < 5000) {
    return statusCache.value;
  }
  const cacheValue = (value) => {
    if (!reviewId && !start) statusCache = { at: Date.now(), value };
    return value;
  };
  const target = await runnerTarget(reviewId, { create: false });
  if (!target) {
    return cacheValue({
      configured: true,
      instance_state: "idle",
      ready: false,
      booting: false,
      idle: true,
      detail: "No dedicated Android runner is running for this review yet.",
    });
  }
  const base = target.base;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2000);
  try {
    const response = await fetch(`${base}/health`, {
      headers: target.token ? { Authorization: `Bearer ${target.token}` } : {},
      signal: controller.signal,
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      return cacheValue({
        configured: true,
        instance_state: "unreachable",
        ready: false,
        detail: `Runner returned HTTP ${response.status}.`,
      });
    }
    return cacheValue({
      configured: true,
      instance_state: "running",
      api_level: payload.api_level || config.androidApiLevel || null,
      ready: Boolean(payload.ready),
      booting: Boolean(payload.booting),
      idle: Boolean(payload.idle),
      detail: payload.detail || (payload.ready ? "Android emulator is ready." : "Android emulator is idle."),
      device: payload.device || null,
      mode: payload.mode || "emulator",
      default_mode: payload.default_mode || config.androidDeviceMode,
      playstore: Boolean(payload.playstore),
      playstore_available: Boolean(payload.playstore_available),
      external: Boolean(payload.external),
      external_configured: Boolean(payload.external_configured),
      rooted: Boolean(payload.rooted),
      rootable: Boolean(payload.rootable),
      frida_ready: Boolean(payload.frida_ready),
      frida_reason: payload.frida_reason || null,
      gate: payload.gate || null,
      modes: payload.modes || {
        emulator: true,
        playstore: Boolean(payload.playstore_available),
        external: Boolean(payload.external_configured),
      },
      playstore_adb_proxy_port: payload.playstore_adb_proxy_port || null,
    });
  } catch {
    return cacheValue({
      configured: true,
      instance_state: "unreachable",
      api_level: config.androidApiLevel || null,
      ready: false,
      booting: false,
      idle: false,
      detail: "Android runner is not reachable. Start the local Docker stack.",
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function runAndroidPoC(plan, {
  reviewId,
  target = null,
  filename = "",
  packageName = null,
  allowStateChanging = false,
  credentials = null,
  deviceMode = config.androidDeviceMode,
  apiLevel = config.androidApiLevel,
  useInstalledApp = null,
  gateHints = null,
  signal,
} = {}) {
  const started = Date.now();
  if (plan.safety === "state_changing" && !allowStateChanging) {
    return {
      status: "skipped",
      reason: "State-changing Android probe blocked; enable state-changing verification explicitly.",
      runner: "android",
      evidence: { runner: "android", commands: [] },
      duration_ms: 0,
    };
  }
  if (!androidRunnerConfigured()) {
    return {
      status: "skipped",
      reason: "Android dynamic runner is not configured. Start the dynamic-android Compose profile.",
      runner: "android",
      evidence: { runner: "android", target, commands: [] },
      duration_ms: 0,
    };
  }
  if (signal?.aborted) {
    const error = new Error("Verification cancelled.");
    error.name = "AbortError";
    throw error;
  }

  try {
    await waitForAndroidDevice(reviewId, { mode: deviceMode, apiLevel, signal });
  } catch (error) {
    if (error?.name === "AbortError" || signal?.aborted) throw abortError();
    return {
      status: "failed",
      reason: String(error?.message || error),
      runner: "android",
      evidence: { runner: "android", target, commands: [] },
      duration_ms: Date.now() - started,
    };
  }
  const runner = await runnerTarget(reviewId, { create: true, mode: deviceMode, apiLevel });
  if (!runner) {
    return {
      status: "failed",
      reason: "Android runner became unreachable after the device start request. The PoC was not run.",
      runner: "android",
      evidence: { runner: "android", target, commands: [] },
      duration_ms: Date.now() - started,
    };
  }
  const base = runner.base;
  const runnerToken = runner.token;
  if (deviceMode === "external") await syncExternalConfigTo(base, runnerToken);
  const relativeApk = reviewId ? path.join("reviews", reviewId, "upload.zip") : null;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.androidRunnerTimeoutMs);
  const requestSignal = signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([controller.signal, signal])
    : controller.signal;
  await waitForAndroidRunner(base, requestSignal);
  const commands = [...plan.commands];
  const joined = commands.map((command) => (command.argv || []).join(" ")).join("\n");
  const startsAppFromProbe = commands.some((command) => /\bam\s+start\b/i.test((command.argv || []).join(" ")));
  const needsLocalServiceWarmup = packageName && !startsAppFromProbe && commands.some((command) => {
    const argv = Array.isArray(command.argv) ? command.argv : [];
    return argv[0] === "forward" || (command.kind === "tool" && argv[0] === "curl");
  });
  const needsWarmup = packageName && commands.some((command) => {
    const argv = Array.isArray(command.argv) ? command.argv : [];
    const commandLine = argv.join(" ");
    if (!/am\s+(?:start|startservice|start-foreground-service|broadcast)/i.test(commandLine)) return false;
    // An explicit component launch starts the target activity directly. The
    // launcher warm-up adds unrelated monkey output and may change app state
    // before the probe, so reserve it for implicit intents.
    if (/\bam\s+start\b/i.test(commandLine) && argv.includes("-n")) return false;
    return true;
  });
  if (needsWarmup || needsLocalServiceWarmup) {
    commands.unshift(
      { id: "warmup-launch", kind: "adb", argv: ["shell", "monkey", "-p", packageName, "-c", "android.intent.category.LAUNCHER", "1"] },
      { id: "warmup-wait", kind: "adb", argv: ["shell", "sleep", needsLocalServiceWarmup ? "15" : "2"] },
    );
  }
  try {
    await waitForAndroidRunner(base, requestSignal);
    if (reviewId) {
      await uploadAndroidPackage(base, reviewId, runnerToken);
    }
    const pocEnvelopeKey = suiteEnvelopeKey(reviewId);
    const response = await postJson(`${base}/run`, {
      review_id: reviewId,
      encryption_public_key: pocEnvelopeKey.publicKey,
      apk_path: relativeApk,
      filename,
      package_name: packageName,
      target,
      commands: commands.map((command) => ({
        id: command.id,
        kind: command.kind || "adb",
        argv: command.argv,
        ...(command.tap_action === true ? { tap_action: true } : {}),
        ...(command.ui_input ? { ui_input: command.ui_input } : {}),
      })),
      expect: summarizeExpect(plan.expect),
      api_level: Number(apiLevel) || config.androidApiLevel,
      allow_state_changing: allowStateChanging,
      device_mode: deviceMode,
      use_installed_app: useInstalledApp === null ? deviceMode !== "emulator" : Boolean(useInstalledApp),
      // Dynamic verification runs several probes against the same review build;
      // keep it installed between probes and uninstall it once when the run ends.
      keep_installed: true,
      gate_hints: Array.isArray(gateHints) ? gateHints : undefined,
    }, {
      signal: requestSignal,
      timeoutMs: config.androidRunnerTimeoutMs + 60000,
      headers: runnerToken ? { Authorization: `Bearer ${runnerToken}` } : {},
    });
    const payload = unsealSuitePayload(response.json, reviewId, pocEnvelopeKey);
    if (!response.ok) {
      const reason = payload.error || `Android runner returned HTTP ${response.status}.`;
      const packageManager = /Package manager commands are controlled|adb (?:install|install-multiple|uninstall)/i.test(reason);
      return {
        status: packageManager ? "skipped" : "failed",
        reason: packageManager
          ? "This PoC requires installing or removing an additional package. The dynamic runner only installs the uploaded app under test; run package-manager steps manually on a disposable device."
          : reason,
        runner: "android",
        evidence: { runner: "android", target, commands: [] },
        duration_ms: Date.now() - started,
      };
    }
    return {
      status: payload.status || "inconclusive",
      reason: payload.reason || "Android runner completed without a reason.",
      runner: "android",
      evidence: {
        runner: "android",
        target,
        commands: Array.isArray(payload.commands) ? payload.commands : [],
        screenshot_path: payload.screenshot_path || null,
        logcat_excerpt: payload.logcat_excerpt || null,
        logcat_scope: payload.logcat_scope || null,
        logcat_candidates: Array.isArray(payload.logcat_candidates) ? payload.logcat_candidates : [],
        sensitive: Array.isArray(payload.sensitive) ? payload.sensitive : [],
        device: payload.device || null,
        api_level: payload.api_level || null,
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
      ? `Android runner timed out after ${Math.round(config.androidRunnerTimeoutMs / 1000)}s.`
      : String(error?.message || error);
    const unreachable = /ECONNREFUSED|EAI_AGAIN|ENOTFOUND|fetch failed|socket hang up/i.test(message);
    return {
      status: "failed",
      reason: unreachable
        ? "Android runner became unreachable during the PoC. The step was not skipped; retry once the runner and device are ready."
        : message,
      runner: "android",
      evidence: { runner: "android", target, commands: [] },
      duration_ms: Date.now() - started,
    };
  } finally {
    clearTimeout(timeout);
  }
}

export async function runAndroidTlsProxyCheck({
  reviewId,
  filename = "",
  packageName = null,
  allowStateChanging = false,
  deviceMode = config.androidDeviceMode,
  apiLevel = config.androidApiLevel,
  useInstalledApp = null,
  signal,
} = {}) {
  const started = Date.now();
  const label = packageName || "the app";
  if (!allowStateChanging) {
    return {
      status: "skipped",
      reason: "The certificate-pinning proxy check installs a test CA and changes the device proxy; enable state-changing verification to run it.",
      runner: "android",
      evidence: { runner: "android", target: "android://local-tls-proxy", commands: [] },
      duration_ms: 0,
    };
  }
  if (!androidRunnerConfigured()) {
    return {
      status: "skipped",
      reason: "Android dynamic runner is not configured, so the TLS proxy check could not run.",
      runner: "android",
      evidence: { runner: "android", target: "android://local-tls-proxy", commands: [] },
      duration_ms: 0,
    };
  }
  if (signal?.aborted) throw abortError();
  let proxyStarted = false;
  try {
    await waitForAndroidDevice(reviewId, { mode: deviceMode, apiLevel, signal });
    const runner = await runnerTarget(reviewId, { create: true, mode: deviceMode, apiLevel });
    if (!runner) throw new Error("Android runner became unreachable before the TLS proxy check.");
    const base = runner.base;
    const runnerToken = runner.token;
    await waitForAndroidRunner(base, signal);
    await uploadAndroidPackage(base, reviewId, runnerToken);
    const apkRelative = path.join("reviews", reviewId, "upload.zip");
    // Install/prepare the uploaded build before touching the proxy so an
    // emulator renderer switch cannot discard the proxy or CA setup.
    const prepare = await postJson(`${base}/run`, {
      review_id: reviewId,
      apk_path: apkRelative,
      filename,
      package_name: packageName,
      target: "android://local-tls-proxy",
      commands: [{ id: "tls-prepare", kind: "adb", argv: ["shell", "echo", "helioscan-tls-proxy"] }],
      expect: { exit_code: 0 },
      api_level: Number(apiLevel) || config.androidApiLevel,
      allow_state_changing: true,
      device_mode: deviceMode,
      use_installed_app: useInstalledApp === null ? deviceMode !== "emulator" : Boolean(useInstalledApp),
      keep_installed: true,
    }, {
      signal,
      timeoutMs: config.androidRunnerTimeoutMs + 60000,
      headers: runnerToken ? { Authorization: `Bearer ${runnerToken}` } : {},
    });
    const prepareBody = prepare.json || {};
    if (!prepare.ok || !["confirmed", "inconclusive"].includes(String(prepareBody.status || ""))) {
      return {
        status: prepareBody.status === "skipped" ? "skipped" : "failed",
        reason: prepareBody.reason || `Could not prepare ${label} for the TLS proxy check (HTTP ${prepare.status}).`,
        runner: "android",
        evidence: {
          runner: "android",
          target: "android://local-tls-proxy",
          commands: Array.isArray(prepareBody.commands) ? prepareBody.commands : [],
        },
        duration_ms: Date.now() - started,
      };
    }
    const proxy = await androidDeviceProxy(reviewId, "start");
    proxyStarted = true;
    const caInstalled = Boolean(proxy?.ca_installed);
    const commands = Array.isArray(prepareBody.commands) ? [...prepareBody.commands] : [];
    const launchCommand = packageName
      ? `shell monkey -p ${packageName} -c android.intent.category.LAUNCHER 1`
      : "shell input keyevent 224";
    const launch = await androidDeviceAdb(reviewId, launchCommand, { mode: deviceMode }).catch((error) => ({
      ok: false,
      argv: launchCommand.split(/\s+/),
      exit_code: 1,
      stdout: "",
      stderr: String(error?.message || error),
      duration_ms: 0,
    }));
    commands.push({
      id: "tls-launch",
      kind: "adb",
      argv: Array.isArray(launch.argv) ? launch.argv : launchCommand.split(/\s+/),
      exit_code: launch.exit_code ?? 1,
      stdout: String(launch.stdout || "").slice(0, 4000),
      stderr: String(launch.stderr || "").slice(0, 2000),
    });
    let flows = [];
    const deadline = Date.now() + 12000;
    while (Date.now() < deadline) {
      await abortableSleep(1000, signal);
      const captured = await androidDeviceProxyFlows(reviewId, { limit: 150, includeNoise: false }).catch(() => null);
      flows = Array.isArray(captured?.flows) ? captured.flows : [];
      const https = flows.filter((flow) => /^https:\/\//i.test(String(flow?.url || "")));
      if (https.some((flow) => flow.status != null || flow.error)) break;
    }
    const httpsFlows = flows.filter((flow) => /^https:\/\//i.test(String(flow?.url || "")));
    const intercepted = httpsFlows.filter((flow) => !flow.error && flow.status != null);
    const tlsErrors = httpsFlows.filter((flow) => flow.error && /tls|ssl|certificate|pin|handshake/i.test(String(flow.error)));
    const hosts = [...new Set(intercepted.map((flow) => {
      try { return new URL(flow.url).host; } catch { return String(flow.url || ""); }
    }).filter(Boolean))].slice(0, 10);
    const sampleFlows = httpsFlows.slice(-8).map((flow) => ({
      method: flow.method || null,
      url: flow.url,
      status: flow.status ?? null,
      error: flow.error || null,
      response_bytes: flow.response_size ?? String(flow.response_body || "").length,
    }));
    const observation = {
      type: "tls.proxy_check",
      ca_installed: caInstalled,
      proxy: proxy?.proxy || null,
      https_requests: intercepted.length,
      tls_errors: tlsErrors.length,
      hosts,
      flows: sampleFlows,
    };
    let status = "inconclusive";
    let reason = "";
    let effect = { type: "no_tls_traffic", confidence: "low", summary: "No HTTPS application traffic was observed through the test proxy." };
    if (!caInstalled) {
      status = "skipped";
      reason = "The Android runner could not install the test CA as a system trust anchor (Play Store or non-rooted external devices cannot install system CAs); TLS pinning was not evaluated.";
    } else if (intercepted.length) {
      status = "confirmed";
      reason = `The test proxy installed a system-trusted CA and intercepted ${intercepted.length} HTTPS request${intercepted.length === 1 ? "" : "s"} from ${label}${hosts.length ? ` (${hosts.join(", ")})` : ""}; the app accepted the test CA without certificate pinning.`;
      effect = {
        type: "tls_intercepted",
        confidence: "high",
        summary: `HTTPS traffic from ${label} was readable through a system-trusted test proxy.`,
        hosts,
      };
    } else if (tlsErrors.length) {
      status = "not_reproduced";
      const sample = String(tlsErrors[tlsErrors.length - 1]?.error || "TLS failure").slice(0, 300);
      reason = `The app's HTTPS connection failed through the test proxy with a TLS/certificate error (${sample}); the app did not accept the system-trusted test CA, which is consistent with certificate pinning or strict trust configuration.`;
      effect = {
        type: "tls_rejected",
        confidence: "medium",
        summary: "The app rejected the system-trusted test CA during the TLS handshake.",
      };
    } else {
      status = "inconclusive";
      reason = `The test proxy captured no HTTPS application traffic after launching ${label}. Exercise a sign-in or API request and rerun to evaluate certificate pinning; a lack of observed traffic is not proof either way.`;
    }
    return {
      status,
      reason,
      runner: "android",
      evidence: {
        runner: "android",
        target: "android://local-tls-proxy",
        commands,
        observations: [observation],
        effect,
        cleanup: [`adb shell settings put global http_proxy :0`],
        device: prepareBody.device || null,
        api_level: prepareBody.api_level || null,
      },
      duration_ms: Date.now() - started,
    };
  } catch (error) {
    if (error?.name === "AbortError" || signal?.aborted) throw abortError();
    return {
      status: "failed",
      reason: `Android TLS proxy check failed: ${String(error?.message || error).slice(0, 500)}`,
      runner: "android",
      evidence: { runner: "android", target: "android://local-tls-proxy", commands: [] },
      duration_ms: Date.now() - started,
    };
  } finally {
    if (proxyStarted) {
      await androidDeviceProxy(reviewId, "stop").catch(() => null);
    }
  }
}

export function isTransientAndroidSuiteFailure(result) {
  if (!result || result.status !== "failed") return false;
  const first = Array.isArray(result.modules) ? result.modules[0] : null;
  // A module that already produced commands ran; retrying could duplicate
  // state-changing work. Only retry failures with no execution evidence.
  if (first && Array.isArray(first.commands) && first.commands.length) return false;
  const reason = String(first?.reason || result.reason || "");
  return /runner (?:became|is) unreachable|ECONNREFUSED|EAI_AGAIN|ENOTFOUND|fetch failed|socket hang up|device offline|no devices\/emulators|emulator (?:exited|offline)|HTTP (?:502|503)/i.test(reason);
}

export async function runAndroidSuite(plan, {
  reviewId,
  filename = "",
  packageName = null,
  allowStateChanging = false,
  credentials = null,
  deviceMode = config.androidDeviceMode,
  apiLevel = config.androidApiLevel,
  useInstalledApp = null,
  installExternal = false,
  reuseExistingDevice = false,
  resetGate = false,
  keepInstalled = false,
  cleanupInstalled = false,
  cleanupThirdParty = false,
  clearAppData = false,
  signal,
  onProgress = null,
} = {}) {
  const started = Date.now();
  if (!androidRunnerConfigured()) {
    return {
      status: "skipped",
      reason: "Android dynamic runner is not configured. Start the dynamic-android Compose profile.",
      modules: [],
      duration_ms: 0,
    };
  }
  if (signal?.aborted) {
    const error = new Error("Verification cancelled.");
    error.name = "AbortError";
    throw error;
  }
  const live = reuseExistingDevice ? await androidDeviceStatus(reviewId).catch(() => null) : null;
  const resolvedDeviceMode = reuseExistingDevice && live?.ready
    ? (live.mode === "external" ? "external" : "emulator")
    : deviceMode;
  const resolvedApiLevel = reuseExistingDevice && live?.ready
    ? (Number(live.api_level) || apiLevel)
    : apiLevel;
  const resolvedUseInstalled = resolvedDeviceMode === "external"
    ? true
    : useInstalledApp;
  try {
    if (!(reuseExistingDevice && live?.ready)) {
      if (!reuseExistingDevice && resetGate) {
        await androidDeviceStop(reviewId).catch(() => null);
      }
      await waitForAndroidDevice(reviewId, { mode: resolvedDeviceMode, apiLevel: resolvedApiLevel });
    }
  } catch (error) {
    return {
      status: "failed",
      reason: String(error?.message || error),
      modules: [],
      duration_ms: Date.now() - started,
    };
  }
  const runner = await runnerTarget(reviewId, { create: true, mode: resolvedDeviceMode, apiLevel: resolvedApiLevel });
  if (!runner) {
    return {
      status: "failed",
      reason: "Android runner became unreachable after the device start request. No module results were produced.",
      modules: [],
      duration_ms: Date.now() - started,
    };
  }
  const base = runner.base;
  const runnerToken = runner.token;
  const relativeApk = reviewId ? path.join("reviews", reviewId, "upload.zip") : null;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.androidRunnerTimeoutMs);
  const requestSignal = signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([controller.signal, signal])
    : controller.signal;
  let progressTimer = null;
  if (typeof onProgress === "function" && reviewId) {
    let polling = false;
    progressTimer = setInterval(async () => {
      if (polling) return;
      polling = true;
      try {
        const progressResponse = await fetch(`${base}/suite/status?review_id=${encodeURIComponent(reviewId)}`, {
          headers: runnerToken ? { Authorization: `Bearer ${runnerToken}` } : {},
        });
          if (progressResponse.ok) {
          const progress = await progressResponse.json().catch(() => null);
          if (progress?.reviewId === reviewId) onProgress(redactSealedProgress(progress));
        }
      } catch { /* progress is best-effort */ } finally {
        polling = false;
      }
    }, 1200);
    progressTimer.unref?.();
  }
  const envelopeKey = suiteEnvelopeKey(reviewId);
  try {
    const response = await postJson(`${base}/suite`, {
      review_id: reviewId,
      encryption_public_key: envelopeKey.publicKey,
      apk_path: relativeApk,
      filename,
      package_name: packageName,
      launcher_activity: plan.modules?.[0]?.launcher_activity || plan.launcherActivity || null,
      modules: plan.modules,
      exercise: plan.exercise && Array.isArray(plan.exercise.steps) ? plan.exercise : null,
      gate_hints: Array.isArray(plan.gateHints) ? plan.gateHints : null,
      allow_state_changing: allowStateChanging,
      credentials: credentials && Object.keys(credentials).length ? credentials : null,
      api_level: Number(resolvedApiLevel) || config.androidApiLevel,
      device_mode: resolvedDeviceMode,
      use_installed_app: resolvedUseInstalled === null ? resolvedDeviceMode !== "emulator" : Boolean(resolvedUseInstalled),
      install_external: Boolean(installExternal),
      reset_gate: Boolean(resetGate),
      keep_installed: Boolean(keepInstalled),
      cleanup_installed: Boolean(cleanupInstalled),
      // A warm slot is shared by later reviews. Clean every third-party app at
      // the end of the last module so one review's installs cannot leak into
      // the next review on the same emulator.
      cleanup_third_party: Boolean(cleanupThirdParty && runner.warm),
      clear_app_data: Boolean(clearAppData),
    }, {
      signal: requestSignal,
      timeoutMs: suiteTimeoutMs + 60000,
      headers: runnerToken ? { Authorization: `Bearer ${runnerToken}` } : {},
    });
    const payload = unsealSuitePayload(response.json, reviewId, envelopeKey);
    if (!response.ok) {
      return {
        status: "failed",
        reason: payload.error || `Android runner returned HTTP ${response.status}.`,
        modules: [],
        duration_ms: Date.now() - started,
      };
    }
    return {
      status: payload.status || "completed",
      reason: payload.reason || null,
      environment: payload.environment || null,
      modules: Array.isArray(payload.modules) ? payload.modules : [],
      device: payload.device || null,
      device_mode: payload.device_mode || resolvedDeviceMode,
      install_method: payload.install_method || null,
      install_actions: Array.isArray(payload.install_actions) ? payload.install_actions.map(String) : [],
      use_installed_app: Boolean(payload.use_installed_app),
      gate: payload.gate || null,
      api_level: payload.api_level || null,
      logcat_excerpt: payload.logcat_excerpt || null,
      logcat_candidates: Array.isArray(payload.logcat_candidates) ? payload.logcat_candidates : [],
      sensitive: Array.isArray(payload.sensitive) ? payload.sensitive : [],
      duration_ms: payload.duration_ms || Date.now() - started,
    };
  } catch (error) {
    if (signal?.aborted) {
      const abort = new Error("Verification cancelled.");
      abort.name = "AbortError";
      throw abort;
    }
    const message = error?.name === "AbortError"
      ? `Android suite timed out after ${Math.round(suiteTimeoutMs / 1000)}s.`
      : String(error?.message || error);
    const unreachable = /ECONNREFUSED|EAI_AGAIN|ENOTFOUND|fetch failed|socket hang up/i.test(message);
    return {
      status: "failed",
      reason: unreachable
        ? "Android runner became unreachable during the scan. The modules were not skipped; retry once the runner and device are ready."
        : message,
      modules: [],
      duration_ms: Date.now() - started,
    };
  } finally {
    clearTimeout(timeout);
    if (progressTimer) clearInterval(progressTimer);
  }
}

function suiteResultFromProgress(progress, reviewId = null) {
  const rawBody = progress?.result;
  if (!rawBody || typeof rawBody !== "object") return null;
  const body = unsealSuitePayload(rawBody, reviewId || progress?.reviewId || null);
  return {
    status: body.status || progress.status || "completed",
    reason: body.reason || null,
    environment: body.environment || null,
    modules: Array.isArray(body.modules) ? body.modules : [],
    device: body.device || null,
    device_mode: body.device_mode || null,
    install_method: body.install_method || null,
    install_actions: Array.isArray(body.install_actions) ? body.install_actions.map(String) : [],
    use_installed_app: Boolean(body.use_installed_app),
    gate: body.gate || null,
    api_level: body.api_level || null,
    logcat_excerpt: body.logcat_excerpt || null,
    logcat_candidates: Array.isArray(body.logcat_candidates) ? body.logcat_candidates : [],
    sensitive: Array.isArray(body.sensitive) ? body.sensitive : [],
    duration_ms: body.duration_ms || null,
  };
}

export async function androidSuiteStatus(reviewId) {
  if (!androidRunnerConfigured() || !reviewId) return null;
  const target = await runnerTarget(reviewId, { create: false }).catch(() => null);
  if (!target) return null;
  try {
    const response = await fetch(`${target.base}/suite/status?review_id=${encodeURIComponent(reviewId)}`, {
      headers: target.token ? { Authorization: `Bearer ${target.token}` } : {},
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) return null;
    return await response.json().catch(() => null);
  } catch {
    return null;
  }
}

export async function awaitInFlightAndroidSuite(reviewId, { signal, timeoutMs = config.androidRunnerTimeoutMs } = {}) {
  const deadline = Date.now() + Math.max(1000, Number(timeoutMs) || config.androidRunnerTimeoutMs);
  while (Date.now() < deadline) {
    if (signal?.aborted) throw abortError();
    const progress = await androidSuiteStatus(reviewId);
    if (!progress || progress.status === "idle") return null;
    if (progress.reviewId && String(progress.reviewId) !== String(reviewId)) return null;
    const result = suiteResultFromProgress(progress, reviewId);
    if (result) return result;
    if (progress.status && progress.status !== "running") return null;
    await abortableSleep(1200, signal);
  }
  return null;
}

export async function cancelAndroidSuite(reviewId) {
  if (!androidRunnerConfigured()) return false;
  const target = await runnerTarget(reviewId, { create: false });
  if (!target) return false;
  const base = target.base;
  try {
    const response = await fetch(`${base}/suite/cancel`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(target.token ? { Authorization: `Bearer ${target.token}` } : {}),
      },
      body: JSON.stringify({ review_id: reviewId }),
    });
    return response.ok;
  } catch {
    return false;
  }
}
