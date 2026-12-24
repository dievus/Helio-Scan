import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Docker from "dockerode";
import { config } from "../config.js";
import { getGlobalSettings } from "../settings.js";
import { analyzeApk } from "../review/apk.js";
import { buildAndroidSuite, applyAndroidScanResults } from "../dynamic/android-suite.js";
import { removeTerminalContainersForNetworkOwner, removeTerminalContainersForScope } from "../terminal-containers.js";

const STORE_FILE = path.join(config.dataDir, "playgrounds.json");
const PLAYGROUND_DIR = path.join(config.dataDir, "playground");

// Each Playground container gets its own data root. It must never see the
// API's shared /app/data volume, which contains every review, report, and the
// Vault key.
function playgroundDataDir(sessionId) {
  return path.join(PLAYGROUND_DIR, sessionId, "data");
}

export function playgroundFilePath(session, relative) {
  const base = playgroundDataDir(session.id);
  const file = path.resolve(base, relative);
  if (!file.startsWith(`${base}${path.sep}`)) return null;
  return file;
}
const MAX_APK_BYTES = 1024 * 1024 * 1024;
const SUPPORTED_API_LEVELS = [24, 26, 28, 30, 31, 32, 33, 34, 35, 36];

let dockerClient = null;
let selfInfoCache = null;
let sessions = new Map();
let loaded = false;

function docker() {
  if (!dockerClient) dockerClient = new Docker({ socketPath: config.dockerSocket });
  return dockerClient;
}

function loadSessions() {
  if (loaded) return;
  loaded = true;
  try {
    const parsed = JSON.parse(fs.readFileSync(STORE_FILE, "utf8"));
    for (const session of Array.isArray(parsed?.sessions) ? parsed.sessions : []) {
      if (session?.id) sessions.set(session.id, session);
    }
  } catch {
    sessions = new Map();
  }
}

function saveSessions() {
  fs.mkdirSync(path.dirname(STORE_FILE), { recursive: true });
  const temporary = `${STORE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify({ sessions: [...sessions.values()] }, null, 2)}\n`, "utf8");
  fs.renameSync(temporary, STORE_FILE);
}

async function inspectSelf() {
  if (selfInfoCache) return selfInfoCache;
  const info = await docker().getContainer(os.hostname()).inspect();
  const mounts = new Map((info.Mounts || []).map((mount) => [mount.Destination, mount]));
  const networks = Object.keys(info.NetworkSettings?.Networks || {});
  selfInfoCache = {
    dataMount: mounts.get("/app/data") || null,
    network: config.playgroundNetwork || config.scanNetwork || networks[0] || "bridge",
  };
  return selfInfoCache;
}

export function playgroundEnabled() {
  return Boolean(config.playgroundImage);
}

// External Playground sessions do not create a container. They lease the
// shared Android runner, which already owns the host ADB connection.
function sharedRunnerTarget() {
  const base = String(config.androidRunnerUrl || "").trim().replace(/\/+$/, "");
  if (!base) {
    throw Object.assign(new Error("The shared Android runner is not configured. Set ANDROID_RUNNER_URL before using an external Playground device."), { status: 503 });
  }
  return { base, token: String(config.androidRunnerToken || "") };
}

function publicSession(session) {
  if (!session) return null;
  return {
    id: session.id,
    name: session.name,
    status: session.status || "unknown",
    owner_id: session.owner_id || null,
    org_id: session.org_id || null,
    created_at: session.created_at || null,
    updated_at: session.updated_at || null,
    expires_at: session.expires_at || null,
    apk_filename: session.apk_filename || null,
    package_name: session.package_name || null,
    detail: session.detail || null,
    ready: Boolean(session.ready),
    booting: Boolean(session.booting),
    mode: session.mode || "emulator",
    api_level: session.api_level || config.androidApiLevel || 34,
    rooted: Boolean(session.rooted),
    stats: session.stats || null,
    container_running: session.container_running ?? null,
    adb_host_port: session.adb_host_port || null,
    external_adb_server: session.external_adb_server || null,
    external_serial: session.external_serial || null,
    adb_command: session.adb_host_port ? `adb connect 127.0.0.1:${session.adb_host_port}` : null,
    scrcpy_command: session.adb_host_port ? `scrcpy -s 127.0.0.1:${session.adb_host_port}` : null,
    scan: session.scan || null,
  };
}

async function refreshAdbPort(session) {
  try {
    const info = await docker().getContainer(session.container_name).inspect();
    const binding = info?.NetworkSettings?.Ports?.["5556/tcp"]?.[0];
    const port = binding?.HostPort ? Number(binding.HostPort) : null;
    if (port) touch(session, { adb_host_port: port });
  } catch {
    // The port is best-effort; the next start refreshes it.
  }
}

export function canAccessSession(session, user) {
  if (!session || !user) return false;
  if (user.role === "admin") return true;
  // Playground devices are personal, disposable emulators. Org membership is
  // not enough: only the owner or a platform administrator may control one.
  return Boolean(session.owner_id && session.owner_id === user.id);
}

function touch(session, patch = {}) {
  if (!session?.id) return session;
  Object.assign(session, patch, { updated_at: new Date().toISOString() });
  sessions.set(session.id, session);
  saveSessions();
  return session;
}

const ACTIVITY_LIMIT = 400;

function sanitizeActivityEntry(raw = {}) {
  const entry = raw && typeof raw === "object" ? raw : {};
  const text = (value, limit = 16000) => String(value ?? "").slice(0, limit);
  let meta = null;
  try {
    const serialized = JSON.stringify(entry.meta ?? null);
    if (serialized && serialized.length <= 4000) meta = JSON.parse(serialized);
    else if (serialized && serialized !== "null") meta = { truncated: true };
  } catch {
    meta = null;
  }
  const exitCode = Number(entry.exit_code);
  const duration = Number(entry.duration_ms);
  return {
    id: text(entry.id, 80) || crypto.randomUUID(),
    ts: text(entry.ts, 40) || new Date().toISOString(),
    kind: text(entry.kind || "command", 24),
    label: text(entry.label, 200),
    command: text(entry.command, 20000),
    stdout: text(entry.stdout),
    stderr: text(entry.stderr),
    exit_code: entry.exit_code !== null && entry.exit_code !== undefined && entry.exit_code !== "" && Number.isFinite(exitCode) ? exitCode : null,
    duration_ms: entry.duration_ms !== null && entry.duration_ms !== undefined && entry.duration_ms !== "" && Number.isFinite(duration) ? duration : null,
    status: text(entry.status || "", 40),
    log_path: text(entry.log_path || "", 500),
    meta,
  };
}

export function appendPlaygroundActivity(session, entries = []) {
  const list = Array.isArray(entries) ? entries : [entries];
  const current = Array.isArray(session.activity) ? session.activity : [];
  const next = [...current, ...list.filter(Boolean).slice(0, 50).map(sanitizeActivityEntry)].slice(-ACTIVITY_LIMIT);
  touch(session, { activity: next });
  return next;
}

export function clearPlaygroundActivity(session) {
  touch(session, { activity: [] });
  return [];
}

async function runnerRequest(session, pathname, { method = "GET", body = null, binary = false, timeoutMs = 30000 } = {}) {
  const base = session.runner_base || `http://${session.container_name}:8080`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${base}${pathname}`, {
      method,
      headers: {
        ...(session.token ? { Authorization: `Bearer ${session.token}` } : {}),
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    if (!response.ok) {
      const text = await response.text().catch(() => "");
      let message = `Playground runner returned ${response.status}.`;
      try { message = JSON.parse(text).error || message; } catch { /* ignore */ }
      throw Object.assign(new Error(message), { status: response.status });
    }
    if (binary) {
      return {
        buffer: Buffer.from(await response.arrayBuffer()),
        contentType: response.headers.get("content-type") || "image/png",
      };
    }
    return response.json().catch(() => ({}));
  } finally {
    clearTimeout(timer);
  }
}

async function waitForRunner(session, attempts = 20) {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      await runnerRequest(session, "/health", { timeoutMs: 2000 });
      return true;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
  return false;
}

async function containerRunning(name) {
  try {
    const info = await docker().getContainer(name).inspect();
    return Boolean(info?.State?.Running);
  } catch {
    return false;
  }
}

export async function listPlaygroundSessions(user) {
  loadSessions();
  const visible = [...sessions.values()]
    .filter((session) => canAccessSession(session, user))
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  return Promise.all(visible.map(async (session) => {
    try {
      return await playgroundStatus(session);
    } catch {
      return publicSession(session);
    }
  }));
}

async function createPlaygroundContainer(session, { start = false } = {}) {
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(String(session?.id || ""))) {
    throw new Error("Invalid playground session id.");
  }
  const self = await inspectSelf();
  if (!self.network) {
    throw new Error("The API cannot determine the Docker network for playground containers.");
  }
  if (!self.dataMount?.Source) {
    throw new Error("The API cannot find the host path for its /app/data volume.");
  }
  const scopedData = playgroundDataDir(session.id);
  const resources = getGlobalSettings().resources || {};
  const idleStopMs = Math.max(1, Number(resources.playground_idle_minutes) || Math.round(config.playgroundIdleStopMs / 60000)) * 60000;
  const playgroundMemory = Math.max(1, Number(resources.playground_memory_mb) || Math.round(config.playgroundMemoryBytes / (1024 * 1024))) * 1024 * 1024;
  const playgroundCpus = Math.max(0.25, Number(resources.playground_cpus) || config.playgroundCpus);
  const emulatorCores = Math.max(1, Number(resources.android_emulator_cores) || 2);
  const emulatorMemoryMb = Math.max(1024, Number(resources.android_emulator_memory_mb) || 2048);
  // The API writes through its /app/data volume mount. Docker bind mounts use
  // host paths, so pass the host-side source path to createContainer.
  const hostScopedData = path.join(self.dataMount.Source, "playground", session.id, "data");
  fs.mkdirSync(path.join(scopedData, "playground", session.id), { recursive: true });
  fs.mkdirSync(path.join(scopedData, "pulls", session.id), { recursive: true });
  fs.mkdirSync(path.join(scopedData, "reviews", session.id), { recursive: true });
  try {
    const container = await docker().createContainer({
      Image: config.playgroundImage,
      name: session.container_name,
      Env: [
        `ANDROID_DEVICE_MODE=${session.mode}`,
        `ANDROID_API_LEVEL=${session.api_level}`,
        `ANDROID_AVD_NAME=${session.mode === "playstore" ? `review_api_${session.api_level}_playstore` : `review_api_${session.api_level}`}`,
        `ANDROID_PLAYSTORE_AVD=review_api_${session.api_level}_playstore`,
        `ANDROID_RUNNER_TOKEN=${session.token}`,
        `ANDROID_IDLE_STOP_MS=${idleStopMs}`,
        `ANDROID_PLAYSTORE_IDLE_STOP_MS=${idleStopMs}`,
        `ANDROID_EMULATOR_CORES=${emulatorCores}`,
        `ANDROID_EMULATOR_MEMORY_MB=${emulatorMemoryMb}`,
        "ANDROID_SCREENSHOTS=false",
        "ANDROID_PLAYGROUND=1",
        `ANDROID_ALLOW_UNRESTRICTED_EXEC=${config.androidAllowUnrestrictedExec ? "1" : "0"}`,
      ],
      Labels: {
        "helioscan.managed": "true",
        "helioscan.playground": "true",
        "helioscan.playground_id": session.id,
        "helioscan.owner_id": session.owner_id || "",
        "helioscan.org_id": session.org_id || "",
      },
      ExposedPorts: { "5556/tcp": {} },
      HostConfig: {
        PortBindings: { "5556/tcp": [{ HostIp: process.env.ANDROID_ADB_BIND || "127.0.0.1", HostPort: "0" }] },
        Binds: [`${hostScopedData}:/data:rw`, `${session.volume_name}:/root/.android`],
        Devices: [{ PathOnHost: "/dev/kvm", PathInContainer: "/dev/kvm", CgroupPermissions: "rwm" }],
        Memory: Math.round(playgroundMemory),
        NanoCpus: Math.round(playgroundCpus * 1e9),
        ShmSize: 1024 * 1024 * 1024,
        NetworkMode: self.network,
        AutoRemove: false,
        SecurityOpt: ["no-new-privileges"],
      },
    });
    session.container_id = container.id;
    if (start) {
      await container.start();
      await refreshAdbPort(session);
    }
    return container;
  } catch (error) {
    try { await docker().getContainer(session.container_name).remove({ force: true }); } catch { /* ignore */ }
    throw new Error(`Could not start the playground container: ${error?.message || error}`);
  }
}

export async function createPlaygroundSession({ user, name = "", apiLevel = 34, mode = "emulator", start = false, externalAdbServer = "", externalSerial = "" }) {
  loadSessions();
  if (!playgroundEnabled()) throw Object.assign(new Error("Android Playground is not configured."), { status: 503 });
  const resolvedMode = mode === "external" ? "external" : mode === "playstore" ? "playstore" : "emulator";
  const settings = getGlobalSettings();
  const externalAdbValue = resolvedMode === "external"
    ? String(externalAdbServer || settings.external_adb_server || "").trim()
    : "";
  const externalSerialValue = resolvedMode === "external"
    ? String(externalSerial || settings.external_serial || "").trim()
    : "";
  if (externalAdbValue && !/^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+):\d{1,5}$/.test(externalAdbValue)) {
    throw Object.assign(new Error("External ADB server must be a host and port, for example host.docker.internal:5037."), { status: 400 });
  }
  if (externalSerialValue && !/^[A-Za-z0-9._:-]+$/.test(externalSerialValue)) {
    throw Object.assign(new Error("External device serial contains invalid characters."), { status: 400 });
  }
  const shared = resolvedMode === "external" ? sharedRunnerTarget() : null;
  const resources = settings.resources || {};
  const active = [...sessions.values()].filter((session) => !["deleted", "failed"].includes(session.status));
  const maxDevices = Number(resources.playground_max_devices) || Number(settings.playground_max_devices) || config.playgroundMaxDevices;
  if (active.length >= maxDevices) {
    throw Object.assign(new Error(`The Android device quota is ${maxDevices}. Stop or delete one first.`), { status: 409 });
  }
  const perUserQuota = Number(resources.playground_per_user_quota) || Number(settings.playground_per_user_quota) || config.playgroundPerUserQuota;
  if (perUserQuota > 0) {
    const own = active.filter((session) => session.owner_id === user.id).length;
    if (own >= perUserQuota) {
      throw Object.assign(new Error(`Your Android device quota is ${perUserQuota}. Stop or delete one first.`), { status: 409 });
    }
  }
  const id = crypto.randomUUID();
  const short = id.slice(0, 8);
  const playgroundPrefix = config.playgroundNamePrefix || "helio-scan-playground";
  const containerName = resolvedMode === "external" ? null : `${playgroundPrefix}-${short}`;
  const volumeName = resolvedMode === "external" ? null : `${playgroundPrefix}-${short}-avd`;
  const token = resolvedMode === "external" ? shared.token : crypto.randomBytes(24).toString("hex");
  const now = new Date();
  const session = {
    id,
    name: String(name || "").trim().slice(0, 80) || `Playground ${short}`,
    owner_id: user.id,
    org_id: user.org_id || null,
    container_name: containerName,
    volume_name: volumeName,
    token,
    status: "stopped",
    created_at: now.toISOString(),
    updated_at: now.toISOString(),
    expires_at: new Date(now.getTime() + Math.max(5, Number(resources.playground_ttl_minutes) || Math.round(config.playgroundTtlMs / 60000)) * 60000).toISOString(),
    apk_filename: null,
    package_name: null,
    detail: "Stopped. Start it from the Android menu.",
    ready: false,
    booting: false,
    mode: resolvedMode,
    api_level: resolvedMode === "playstore" ? 34 : SUPPORTED_API_LEVELS.includes(Number(apiLevel)) ? Number(apiLevel) : 34,
    rooted: false,
    stats: null,
    container_running: false,
    ...(resolvedMode === "external" ? {
      runner_base: shared.base,
      external_adb_server: externalAdbValue || null,
      external_serial: externalSerialValue || null,
      detail: "External device session. Start it to connect and lease the device.",
    } : {}),
  };

  if (resolvedMode === "external") {
    sessions.set(session.id, session);
    saveSessions();
    if (!start) return publicSession(session);
    try {
      return await startPlaygroundSession(session);
    } catch (error) {
      touch(session, { status: "stopped", detail: String(error?.message || error) });
      throw error;
    }
  }

  try {
    await docker().createVolume({ Name: volumeName, Labels: { "helioscan.playground": "true", "helioscan.playground_id": id } });
  } catch {
    // The volume may already exist after a retry.
  }

  try {
    await createPlaygroundContainer(session, { start });
  } catch (error) {
    try { await docker().getVolume(volumeName).remove(); } catch { /* ignore */ }
    throw error;
  }

  sessions.set(session.id, session);
  saveSessions();
  if (!start) {
    touch(session, { status: "stopped", detail: "Stopped. Start it from the Android menu." });
    return publicSession(session);
  }
  if (!(await waitForRunner(session))) {
    touch(session, { status: "starting", detail: "Waiting for the runner API to start." });
    return publicSession(session);
  }
  try {
    await runnerRequest(session, "/device/start", { method: "POST", body: { review_id: session.id }, timeoutMs: 10000 });
    touch(session, { status: "booting", booting: true, detail: "Booting the emulator." });
  } catch (error) {
    touch(session, { status: "starting", detail: String(error?.message || error) });
  }
  return publicSession(session);
}

export async function recreatePlaygroundSession(session) {
  if (!session) throw Object.assign(new Error("Playground session not found."), { status: 404 });
  if (session.mode === "external") return startPlaygroundSession(session);
  await removeTerminalContainersForNetworkOwner(session.container_name);
  await removeTerminalContainersForScope("playground", session.id);
  try { await docker().getContainer(session.container_name).remove({ force: true }); } catch { /* ignore */ }
  session.container_id = null;
  await createPlaygroundContainer(session, { start: true });
  touch(session, { status: "starting", detail: "Recreated the runner container with the corrected data mount." });
  if (!(await waitForRunner(session))) {
    touch(session, { status: "starting", detail: "Waiting for the runner API to start." });
    return publicSession(session);
  }
  try {
    const health = await runnerRequest(session, "/device/start", { method: "POST", body: { review_id: session.id }, timeoutMs: 10000 });
    touch(session, {
      status: health.ready ? "ready" : "booting",
      ready: Boolean(health.ready),
      booting: Boolean(health.booting),
      mode: health.mode || session.mode || "emulator",
      api_level: health.api_level || session.api_level || 34,
      rooted: Boolean(health.rooted),
      container_running: true,
      detail: health.detail || null,
    });
  } catch (error) {
    touch(session, { status: "starting", detail: String(error?.message || error) });
  }
  return publicSession(session);
}

export function getPlaygroundSession(id) {
  loadSessions();
  return sessions.get(String(id || "")) || null;
}

export async function playgroundStatus(session) {
  if (!session) return null;
  if (session.mode === "external") {
    try {
      const health = await runnerRequest(session, "/health", { timeoutMs: 5000 });
      const leased = String(health.device_review_id || "") === String(session.id);
      const deviceReady = leased && Boolean(health.ready);
      const stats = {
        active_runs: Number(health.active_runs) || 0,
        uptime_seconds: health.uptime_seconds ?? null,
        load: health.load || null,
        memory: health.memory || null,
        proxy: health.proxy || null,
        frida_ready: Boolean(health.frida_ready),
        mitm_running: Boolean(health.mitm_running),
        mitm: health.mitm || null,
      };
      touch(session, {
        status: deviceReady ? "ready" : leased ? (health.booting ? "booting" : "idle") : "stopped",
        ready: deviceReady,
        booting: Boolean(leased && health.booting),
        mode: "external",
        api_level: health.api_level || session.api_level || null,
        rooted: Boolean(health.rooted),
        container_running: true,
        suite_active: Boolean(health.suite_active),
        stats,
        detail: leased
          ? (health.detail || "External device is leased to this playground.")
          : (health.ready
            ? "External device is connected but leased to another review or playground."
            : (health.detail || "External device is not leased to this playground.")),
      });
      return { ...publicSession(session), health };
    } catch (error) {
      return publicSession(touch(session, {
        status: "stopped",
        ready: false,
        booting: false,
        container_running: false,
        stats: null,
        detail: `External runner unreachable: ${String(error?.message || error).slice(0, 300)}`,
      }));
    }
  }
  if (!(await containerRunning(session.container_name))) {
    return touch(session, {
      status: "stopped",
      ready: false,
      booting: false,
      container_running: false,
      stats: null,
      detail: "Stopped. Start it from the Android menu.",
    });
  }
  // The dynamic host port changes when the container is recreated. Refresh it
  // on every status poll so the UI never shows a stale adb connect command.
  await refreshAdbPort(session);
  try {
    const health = await runnerRequest(session, "/health", { timeoutMs: 5000 });
    const stats = {
      active_runs: Number(health.active_runs) || 0,
      uptime_seconds: health.uptime_seconds ?? null,
      load: health.load || null,
      memory: health.memory || null,
      proxy: health.proxy || null,
      frida_ready: Boolean(health.frida_ready),
      mitm_running: Boolean(health.mitm_running),
      mitm: health.mitm || null,
      adb_bridge: health.viewer?.scrcpy || null,
    };
    touch(session, {
      status: health.ready ? "ready" : health.booting ? "booting" : "idle",
      ready: Boolean(health.ready),
      booting: Boolean(health.booting),
      mode: health.mode || session.mode || "emulator",
      api_level: health.api_level || session.api_level || 34,
      rooted: Boolean(health.rooted),
      container_running: true,
      suite_active: Boolean(health.suite_active),
      stats,
      detail: health.detail || null,
    });
    return { ...publicSession(session), health };
  } catch (error) {
    return touch(session, {
      status: "starting",
      ready: false,
      booting: true,
      container_running: true,
      detail: "Waiting for the runner API to start.",
    });
  }
}

export async function startPlaygroundSession(session) {
  if (session.mode === "external") {
    await runnerRequest(session, "/external/config", {
      method: "POST",
      body: { adb_server: session.external_adb_server || "", serial: session.external_serial || "" },
      timeoutMs: 15000,
    });
    const health = await runnerRequest(session, "/device/start", {
      method: "POST",
      body: { review_id: session.id, lease: true, mode: "external" },
      timeoutMs: 120000,
    });
    touch(session, {
      status: health.ready ? "ready" : health.booting ? "booting" : "idle",
      ready: Boolean(health.ready),
      booting: Boolean(health.booting),
      mode: "external",
      api_level: health.api_level || session.api_level || null,
      rooted: Boolean(health.rooted),
      container_running: true,
      stats: health,
      detail: health.detail || null,
    });
    return publicSession(session);
  }
  const container = docker().getContainer(session.container_name);
  const info = await container.inspect().catch(() => null);
  if (!info?.State?.Running) {
    await container.start();
    await refreshAdbPort(session);
    touch(session, { status: "starting", detail: "Starting the runner container." });
    if (!(await waitForRunner(session))) {
      touch(session, { status: "starting", detail: "Waiting for the runner API to start." });
      return publicSession(session);
    }
  }
  const health = await runnerRequest(session, "/device/start", { method: "POST", body: { review_id: session.id }, timeoutMs: 10000 });
  touch(session, {
    status: health.ready ? "ready" : "booting",
    ready: Boolean(health.ready),
    booting: Boolean(health.booting),
    mode: health.mode || session.mode || "emulator",
    api_level: health.api_level || session.api_level || 34,
    rooted: Boolean(health.rooted),
    container_running: true,
    detail: health.detail || null,
  });
  return publicSession(session);
}

export async function stopPlaygroundSession(session) {
  await removeTerminalContainersForScope("playground", session.id);
  await runnerRequest(session, "/device/stop", { method: "POST", body: { review_id: session.id }, timeoutMs: 30000 }).catch(() => null);
  if (session.mode !== "external") {
    try { await docker().getContainer(session.container_name).stop({ t: 10 }); } catch { /* ignore */ }
  }
  touch(session, { status: "stopped", ready: false, booting: false, container_running: false, stats: null, detail: session.mode === "external" ? "External device released." : "Stopped." });
  return publicSession(session);
}

export async function restartPlaygroundSession(session) {
  if (session.mode === "external") {
    await stopPlaygroundSession(session).catch(() => null);
    return startPlaygroundSession(session);
  }
  // Recreate the container instead of restarting it. Docker cannot change a
  // container's environment in place, so a plain restart keeps stale settings
  // such as the unrestricted terminal flag or the data mount. The AVD lives on
  // a named volume and survives the container replacement.
  return recreatePlaygroundSession(session);
}

export async function deletePlaygroundSession(session) {
  await removeTerminalContainersForScope("playground", session.id);
  await removeTerminalContainersForNetworkOwner(session.container_name || "");
  if (session.mode === "external") {
    await runnerRequest(session, "/device/stop", { method: "POST", body: { review_id: session.id }, timeoutMs: 30000 }).catch(() => null);
  } else {
    try { await docker().getContainer(session.container_name).kill({ signal: "SIGTERM" }); } catch { /* ignore */ }
    try { await docker().getContainer(session.container_name).remove({ force: true }); } catch { /* ignore */ }
    try { await docker().getVolume(session.volume_name).remove(); } catch { /* ignore */ }
  }
  try { fs.rmSync(path.join(PLAYGROUND_DIR, session.id), { recursive: true, force: true }); } catch { /* ignore */ }
  sessions.delete(session.id);
  saveSessions();
}

export async function installPlaygroundApk(session, { buffer, filePath, filename }) {
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(String(session?.id || ""))) {
    throw new Error("Invalid playground session id.");
  }
  const target = path.join(playgroundDataDir(session.id), "playground", session.id, "app.apk");
  // Existing playground containers created before the per-session data mount
  // still read /data/playground/<id>/app.apk from the shared volume. Keep a
  // legacy copy in sync so an in-flight session never reinstalls the previous
  // APK.
  const legacyTarget = path.join(PLAYGROUND_DIR, session.id, "app.apk");
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.mkdirSync(path.dirname(legacyTarget), { recursive: true });
  if (buffer?.length) {
    if (buffer.length > MAX_APK_BYTES) throw new Error("The APK is too large (over 1 GB).");
    fs.writeFileSync(target, buffer);
    fs.copyFileSync(target, legacyTarget);
  } else if (filePath) {
    // filePath is a multer temporary upload. Discard any directory component
    // and rebuild the path inside the OS temp root so an internal caller
    // cannot turn this helper into an arbitrary-file copy.
    const safeSource = path.join(path.resolve(os.tmpdir()), path.basename(String(filePath)));
    if (!fs.existsSync(safeSource)) throw new Error("Invalid APK source path.");
    const stat = fs.statSync(safeSource);
    if (stat.size > MAX_APK_BYTES) throw new Error("The APK is too large (over 1 GB).");
    fs.copyFileSync(safeSource, target);
    fs.copyFileSync(target, legacyTarget);
  } else {
    throw new Error("Upload an APK file.");
  }
  const result = await runnerRequest(session, "/device/install", {
    method: "POST",
    body: {
      review_id: session.id,
      apk_path: `playground/${session.id}/app.apk`,
      filename: String(filename || "app.apk"),
      package_name: null,
    },
    timeoutMs: 240000,
  });
  let detectedPackage = result?.packageName || null;
  if (!detectedPackage) {
    try {
      const apk = await analyzeApk({ filePath: target, timeoutMs: config.apkTimeoutMs });
      detectedPackage = apk.package || null;
    } catch {
      // Package detection is best-effort; the install itself already succeeded.
    }
  }
  touch(session, {
    apk_filename: String(filename || "app.apk"),
    package_name: detectedPackage || null,
  });
  return { ...result, packageName: detectedPackage || result?.packageName || null };
}

function playgroundFindings(session, modules) {
  try {
    const applied = applyAndroidScanResults({
      document: { findings: [] },
      modules: Array.isArray(modules) ? modules : [],
      target: `android://playground/${session.id}`,
      review: { ...session, apk: { package: session.package_name } },
    });
    return Array.isArray(applied.findings) ? applied.findings : [];
  } catch {
    return [];
  }
}

function progressModules(modules) {
  return (Array.isArray(modules) ? modules : []).map((module) => ({
    id: module.id,
    label: module.label,
    kind: module.kind,
    safety: module.safety,
    status: module.status || "queued",
    reason: module.reason || null,
  }));
}

export async function playgroundScan(session, { modules = [], allowStateChanging = false } = {}) {
  if (!session?.package_name) {
    throw Object.assign(new Error("Install an APK on this Playground device first."), { status: 409 });
  }
  if (session.scan?.status === "running") {
    return playgroundScanStatus(session);
  }
  const currentRun = await runnerRequest(session, `/suite/status?review_id=${encodeURIComponent(session.id)}`, { timeoutMs: 5000 }).catch(() => null);
  if (currentRun?.status === "running") {
    return playgroundScanStatus(session);
  }
  const apkPath = path.join(playgroundDataDir(session.id), "playground", session.id, "app.apk");
  if (!fs.existsSync(apkPath)) {
    throw Object.assign(new Error("The Playground APK is not available. Install it again."), { status: 409 });
  }
  const apk = await analyzeApk({ filePath: apkPath, timeoutMs: config.apkTimeoutMs });
  const packageName = apk.package || session.package_name;
  const plan = buildAndroidSuite({
    context: {
      apk,
      project: session.name || session.apk_filename || "Playground",
      stack: "Android (APK)",
    },
    requested: Array.isArray(modules) ? modules : [],
    findings: [],
    hasCredentials: false,
    allowStateChanging: Boolean(allowStateChanging),
  });
  const plannedModules = progressModules(plan.modules);
  const startedAt = new Date().toISOString();
  touch(session, {
    package_name: packageName,
    suite_active: true,
    scan: {
      status: "running",
      started_at: startedAt,
      completed_at: null,
      total: plannedModules.length,
      completed: 0,
      current: null,
      modules: plannedModules.map((module) => ({ ...module, status: "queued" })),
      findings: [],
      error: null,
    },
  });
  runnerRequest(session, "/suite", {
    method: "POST",
    body: {
      review_id: session.id,
      apk_path: `playground/${session.id}/app.apk`,
      filename: session.apk_filename || "app.apk",
      package_name: packageName,
      launcher_activity: plan.launcherActivity || null,
      modules: plan.modules,
      allow_state_changing: Boolean(allowStateChanging),
      api_level: session.api_level,
      device_mode: session.mode || "emulator",
      use_installed_app: false,
      // Playground uploads are installed on external devices too. Review
      // scans keep the installed-app path when they explicitly choose it.
      install_external: session.mode === "external",
      reset_gate: true,
    },
    timeoutMs: 20 * 60 * 1000,
  }).then((result) => {
    const findings = playgroundFindings(session, result?.modules || []);
    touch(session, {
      suite_active: false,
      scan: {
        ...(session.scan || {}),
        status: result?.status || "completed",
        completed_at: new Date().toISOString(),
        completed: Array.isArray(result?.modules) ? result.modules.length : 0,
        current: null,
        modules: progressModules(result?.modules || []),
        findings,
        result: result || null,
        error: null,
      },
    });
  }).catch((error) => {
    touch(session, {
      suite_active: false,
      scan: {
        ...(session.scan || {}),
        status: "failed",
        completed_at: new Date().toISOString(),
        current: null,
        error: String(error?.message || error),
      },
    });
  });
  return {
    status: "running",
    modules: plannedModules,
    triage: plan.triage,
  };
}

export async function playgroundScanStatus(session) {
  let progress = null;
  try {
    progress = await runnerRequest(session, `/suite/status?review_id=${encodeURIComponent(session.id)}`, { timeoutMs: 10000 });
  } catch {
    progress = null;
  }
  if (progress && progress.status && progress.status !== "idle") {
    if (progress.status === "running") {
      return { ...progress, findings: [] };
    }
    const result = progress.result || {};
    const findings = playgroundFindings(session, result.modules || []);
    return { ...progress, findings };
  }
  if (session.scan) {
    return { ...session.scan, findings: session.scan.findings || [] };
  }
  return { status: "idle", modules: [], findings: [] };
}

export async function playgroundScanCancel(session) {
  return runnerRequest(session, "/suite/cancel", {
    method: "POST",
    body: { review_id: session.id },
    timeoutMs: 30000,
  });
}

export async function playgroundScreenshot(session) {
  return runnerRequest(session, `/device/screenshot?review_id=${encodeURIComponent(session.id)}`, { binary: true, timeoutMs: 30000 });
}

export async function playgroundInput(session, payload) {
  return runnerRequest(session, "/device/input", {
    method: "POST",
    body: { ...payload, review_id: session.id },
    timeoutMs: 30000,
  });
}

export async function playgroundAdb(session, command) {
  return runnerRequest(session, "/device/adb", {
    method: "POST",
    body: { review_id: session.id, command: boundTerminalCommand(command), manual: true },
    timeoutMs: 60000,
  });
}

function boundTerminalCommand(command) {
  let text = String(command || "").trim();
  if (/\badb\s+(?:shell\s+)?logcat\b/i.test(text) && !/\s(?:-d|--dump|-t|--tail)\b/i.test(text)) {
    text = text.replace(/\badb\s+(shell\s+)?logcat\b/i, (match, shell) => `adb ${shell || ""}logcat -d -t 500`);
  }
  return text;
}

export async function playgroundExec(session, command) {
  return runnerRequest(session, "/device/exec", {
    method: "POST",
    body: { review_id: session.id, command: boundTerminalCommand(command) },
    timeoutMs: 150000,
  });
}

export async function playgroundPull(session, devicePath) {
  return runnerRequest(session, "/device/pull", {
    method: "POST",
    body: { review_id: session.id, path: devicePath },
    timeoutMs: 200000,
  });
}

export async function playgroundTools(session) {
  return runnerRequest(session, "/device/tools", { timeoutMs: 30000 });
}

export async function playgroundProxy(session, action, proxy = "") {
  return runnerRequest(session, "/device/proxy", {
    method: "POST",
    body: { review_id: session.id, action, proxy },
    timeoutMs: 120000,
  });
}

export async function playgroundCa(session) {
  return runnerRequest(session, "/device/ca", {
    method: "POST",
    body: { review_id: session.id },
    timeoutMs: 120000,
  });
}

export async function playgroundCaUpload(session, { filename = "", data = "" } = {}) {
  return runnerRequest(session, "/device/ca/upload", {
    method: "POST",
    body: { review_id: session.id, filename, data },
    timeoutMs: 120000,
  });
}

export async function playgroundAdoptPackage(session, packageName) {
  const name = String(packageName || "").trim();
  if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(name)) {
    throw Object.assign(new Error("A valid package name is required."), { status: 400 });
  }
  const result = await playgroundExec(session, `adb shell pm path ${name}`);
  if (result?.exit_code !== 0 || !/package:/.test(String(result?.stdout || ""))) {
    throw Object.assign(new Error(`${name} is not installed on the device.`), { status: 409 });
  }
  touch(session, { package_name: name });
  return { package_name: name };
}

export async function playgroundComponents(session, packageName) {
  return runnerRequest(session, `/device/components?review_id=${encodeURIComponent(session.id)}&package=${encodeURIComponent(packageName)}`, { timeoutMs: 150000 });
}

export async function playgroundComponent(session, payload) {
  return runnerRequest(session, "/device/component", {
    method: "POST",
    body: { review_id: session.id, ...payload },
    timeoutMs: 60000,
  });
}

export async function playgroundFuzzComponents(session, payload) {
  return runnerRequest(session, "/device/fuzz-components", {
    method: "POST",
    body: { review_id: session.id, ...payload },
    timeoutMs: 600000,
  });
}

export async function playgroundUnpin(session, packageName, duration = 300) {
  return runnerRequest(session, "/device/unpin", {
    method: "POST",
    body: { review_id: session.id, package: packageName, duration },
    timeoutMs: 240000,
  });
}

export async function playgroundUnpinStop(session, packageName) {
  return runnerRequest(session, "/device/unpin/stop", {
    method: "POST",
    body: { review_id: session.id, package: packageName },
    timeoutMs: 30000,
  });
}

export async function playgroundUnpinLog(session, log) {
  return runnerRequest(session, `/device/unpin/log?log=${encodeURIComponent(log)}`, { timeoutMs: 30000 });
}

export async function playgroundFrida(session, action) {
  return runnerRequest(session, "/device/frida", {
    method: "POST",
    body: { review_id: session.id, action },
    timeoutMs: 180000,
  });
}

export async function playgroundFridaScripts(session) {
  return runnerRequest(session, `/device/frida/scripts?review_id=${encodeURIComponent(session.id)}`, { timeoutMs: 30000 });
}

export async function playgroundFridaUpload(session, { filename = "", content = "" } = {}) {
  return runnerRequest(session, "/device/frida/upload", {
    method: "POST",
    body: { review_id: session.id, filename, content },
    timeoutMs: 60000,
  });
}

export async function playgroundFridaChain(session, { packageName = "", scripts = [], duration = 300 } = {}) {
  return runnerRequest(session, "/device/frida/chain", {
    method: "POST",
    body: { review_id: session.id, package: packageName, scripts, duration },
    timeoutMs: 240000,
  });
}

export async function playgroundFridaStop(session, packageName) {
  return runnerRequest(session, "/device/frida/stop", {
    method: "POST",
    body: { review_id: session.id, package: packageName },
    timeoutMs: 30000,
  });
}

export async function playgroundUninstall(session, packageName) {
  const result = await runnerRequest(session, "/device/uninstall", {
    method: "POST",
    body: { review_id: session.id, package: packageName },
    timeoutMs: 150000,
  });
  if (result?.ok) {
    touch(session, { apk_filename: null, package_name: null });
  }
  return result;
}

export async function playgroundRoot(session) {
  const result = await runnerRequest(session, "/device/root", { method: "POST", body: { review_id: session.id }, timeoutMs: 60000 });
  touch(session, { rooted: Boolean(result?.rooted) });
  return result;
}

export async function playgroundUnroot(session) {
  const result = await runnerRequest(session, "/device/unroot", { method: "POST", body: { review_id: session.id }, timeoutMs: 60000 });
  touch(session, { rooted: false });
  return result;
}

export async function cleanupPlaygrounds() {
  loadSessions();
  const now = Date.now();
  for (const session of [...sessions.values()]) {
    const expired = session.expires_at && Date.parse(session.expires_at) <= now;
    const running = session.mode === "external" ? true : await containerRunning(session.container_name);
    if (expired || (!running && session.status === "starting")) {
      await deletePlaygroundSession(session).catch(() => null);
      continue;
    }
    if (!running && session.status !== "stopped") {
      touch(session, { status: "stopped", ready: false, booting: false, detail: "The playground container is stopped." });
      continue;
    }
    if (running && session.status !== "starting" && !session.suite_active) {
      const last = Date.parse(session.updated_at || session.created_at || 0);
      const resources = getGlobalSettings().resources || {};
      const idleMs = Math.max(1, Number(resources.playground_idle_minutes) || Math.round(config.playgroundIdleStopMs / 60000)) * 60000;
      if (last && now - last > idleMs) {
        await stopPlaygroundSession(session).catch(() => null);
      }
    }
  }
}

export async function reconcilePlaygroundContainers() {
  loadSessions();
  try {
    const containers = await docker().listContainers({
      all: true,
      filters: { label: ["helioscan.playground=true"] },
    });
    const known = new Set([...sessions.values()].map((session) => session.container_name));
    for (const container of containers) {
      const name = (container.Names || [])[0]?.replace(/^\//, "");
      if (name && !known.has(name)) {
        const scopeId = container.Labels?.["helioscan.playground_id"];
        if (scopeId) await removeTerminalContainersForScope("playground", scopeId);
        await removeTerminalContainersForNetworkOwner(name);
        try { await docker().getContainer(container.Id).remove({ force: true }); } catch { /* ignore */ }
      }
    }
  } catch {
    // Docker may not be available yet; the next cleanup pass retries.
  }
}
