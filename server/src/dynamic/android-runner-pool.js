import crypto from "node:crypto";
import os from "node:os";
import Docker from "dockerode";
import { config } from "../config.js";
import { getResourceSettings } from "../settings.js";
import { store } from "../store.js";
import { deviceSessionIsLive } from "./android-scan-adopt.js";
import { removeTerminalContainersForNetworkOwner, removeTerminalContainersForScope } from "../terminal-containers.js";

const RUNNERS = new Map();
const RUNNER_LOCKS = new Map();
const GOLDEN_BUILDS = new Map();
let dockerClient = null;
let selfCache = null;

function docker() {
  if (!dockerClient) dockerClient = new Docker({ socketPath: config.dockerSocket });
  return dockerClient;
}

function cleanReviewId(value) {
  return String(value || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64);
}

function shortId(reviewId) {
  return crypto.createHash("sha1").update(String(reviewId)).digest("hex").slice(0, 10);
}

function runnerPrefix() {
  return config.androidRunnerNamePrefix || "helio-scan-android";
}

function containerName(reviewId) {
  return `${runnerPrefix()}-${cleanReviewId(reviewId).slice(0, 8)}-${shortId(reviewId)}`;
}

function volumeName(reviewId) {
  return `${containerName(reviewId)}-avd`;
}

const WARM_SLOTS = new Map();
let warmPoolPromise = null;

function goldenVolumeName(apiLevel, mode = "emulator") {
  return `${config.androidGoldenVolumePrefix}-${mode === "playstore" ? "playstore-" : ""}api${Number(apiLevel) || 34}`;
}

function warmContainerName(index) {
  return `${runnerPrefix()}-warm-${Number(index) || 1}`;
}

function warmVolumeName(index) {
  return `${warmContainerName(index)}-avd`;
}

async function volumeExists(name) {
  try {
    await docker().getVolume(name).inspect();
    return true;
  } catch {
    return false;
  }
}

function parseMemory(value) {
  const text = String(value || "").trim().toLowerCase();
  const match = text.match(/^(\d+(?:\.\d+)?)\s*([kmgt]?)$/);
  if (!match) return 4 * 1024 * 1024 * 1024;
  const amount = Number(match[1]);
  const unit = { k: 1024, m: 1024 ** 2, g: 1024 ** 3, t: 1024 ** 4 }[match[2]] || 1;
  return Math.round(amount * unit);
}

async function inspectSelf() {
  if (selfCache) return selfCache;
  const info = await docker().getContainer(os.hostname()).inspect();
  const mounts = new Map((info.Mounts || []).map((mount) => [mount.Destination, mount]));
  const networks = Object.keys(info.NetworkSettings?.Networks || {});
  selfCache = {
    dataMount: mounts.get("/app/data") || null,
    network: config.playgroundNetwork || config.scanNetwork || networks.find((name) => /playground/.test(name)) || networks[0] || "bridge",
  };
  return selfCache;
}

function envFromInspect(info) {
  const env = {};
  for (const line of info?.Config?.Env || []) {
    const index = line.indexOf("=");
    if (index > 0) env[line.slice(0, index)] = line.slice(index + 1);
  }
  return env;
}

async function currentRunnerImageId() {
  const image = await docker().getImage(config.playgroundImage).inspect();
  return image?.Id || null;
}

async function usesCurrentRunnerImage(info) {
  if (!info) return false;
  try {
    const current = await currentRunnerImageId();
    return !current || info.Image === current;
  } catch {
    return true;
  }
}

async function containerInfo(name) {
  try {
    const info = await docker().getContainer(name).inspect();
    return info;
  } catch {
    return null;
  }
}

function containerHasAdbPort(info) {
  return Boolean(info?.NetworkSettings?.Ports?.["5556/tcp"]?.[0]?.HostPort);
}

async function hostAdbPort(name) {
  const info = await containerInfo(name);
  const binding = info?.NetworkSettings?.Ports?.["5556/tcp"]?.[0];
  return binding?.HostPort ? Number(binding.HostPort) : null;
}

async function removeContainer(name) {
  try {
    await removeTerminalContainersForNetworkOwner(name);
    const container = docker().getContainer(name);
    try { await container.stop({ t: 1 }); } catch { /* ignore */ }
    await container.remove({ force: true });
  } catch { /* ignore */ }
}

async function removeVolume(name, { force = false } = {}) {
  if (!name) return;
  // Golden volumes are shared baselines. Keeping them alive is what makes
  // subsequent warm-slot and scan starts fast; only a failed prewarm may
  // explicitly delete one.
  if (!force && String(name).startsWith(`${config.androidGoldenVolumePrefix}-`)) return;
  try { await docker().getVolume(name).remove(); } catch { /* ignore */ }
}

async function waitForHealth(runner) {
  // A new review volume may need to copy a multi-gigabyte AVD seed before the
  // runner can answer health. Four minutes was shorter than that copy on many
  // hosts, so the container was removed just as it was about to become ready.
  for (let attempt = 0; attempt < 900; attempt += 1) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2000);
      const response = await fetch(`http://${runner.containerName}:8080/health`, {
        headers: runner.token ? { Authorization: `Bearer ${runner.token}` } : {},
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (response.ok) return true;
    } catch { /* not ready yet */ }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  return false;
}

async function runnerHealth(runner) {
  try {
    const response = await fetch(`http://${runner.containerName}:8080/health`, {
      headers: runner.token ? { Authorization: `Bearer ${runner.token}` } : {},
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) return null;
    return await response.json().catch(() => null);
  } catch {
    return null;
  }
}

async function waitForReady(runner, timeoutMs = 180000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const health = await runnerHealth(runner);
    if (health?.ready) return health;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  return null;
}

async function isRunnerPaused(name) {
  const info = await containerInfo(name).catch(() => null);
  return Boolean(info?.State?.Paused);
}

async function pauseRunnerContainer(name) {
  try {
    const container = docker().getContainer(name);
    const info = await container.inspect();
    if (!info?.State?.Running || info.State.Paused) return false;
    await container.pause();
    return true;
  } catch {
    return false;
  }
}

async function unpauseRunnerContainer(name) {
  try {
    const container = docker().getContainer(name);
    const info = await container.inspect();
    if (!info?.State?.Paused) return true;
    await container.unpause();
    return true;
  } catch {
    return false;
  }
}

// A warm slot stays booted between verifications. Start it without leasing
// it, then freeze the container: zero CPU while idle, instant resume on claim.
async function bootWarmRunner(runner) {
  const response = await fetch(`http://${runner.containerName}:8080/device/start`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(runner.token ? { Authorization: `Bearer ${runner.token}` } : {}),
    },
    body: JSON.stringify({ lease: false }),
    signal: AbortSignal.timeout(60000),
  });
  if (!response.ok && response.status !== 202) {
    throw new Error(`Warm runner start returned HTTP ${response.status}.`);
  }
  const health = await waitForReady(runner, 600000);
  if (!health) throw new Error("Warm runner did not become ready.");
  return health;
}

async function releaseRunnerLease(runner) {
  try {
    await fetch(`http://${runner.containerName}:8080/device/release`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(runner.token ? { Authorization: `Bearer ${runner.token}` } : {}),
      },
      body: "{}",
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    // Best effort: the next reset clears the lease anyway.
  }
}

async function warmRunner(runner) {
  const response = await fetch(`http://${runner.containerName}:8080/prewarm`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(runner.token ? { Authorization: `Bearer ${runner.token}` } : {}),
    },
    body: JSON.stringify({
      mode: runner.mode,
      snapshot: config.androidSnapshotName,
      clean: false,
    }),
    signal: AbortSignal.timeout(360000),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok || body.ok === false) {
    throw new Error(body.error || `Warm runner returned HTTP ${response.status}.`);
  }
  return body.health || (await runnerHealth(runner));
}

async function createRunnerContainer({ name, volume, reviewId = null, mode, apiLevel, warm = false, goldenShared = false }) {
  const self = await inspectSelf();
  // Docker rejects NanoCpus above the daemon's available CPU count. Never
  // assume the VM size from outside; clamp to what the daemon reports.
  const dockerInfo = await docker().info().catch(() => null);
  const hostCpus = Math.max(1, Number(dockerInfo?.NCPU) || 1);
  const hostMem = Number(dockerInfo?.MemTotal) || 0;
  const resources = getResourceSettings();
  const emulatorCores = Math.max(1, Math.min(Number(resources.android_emulator_cores) || 4, hostCpus, 8));
  // 2GB is the proven stable guest size for this image. Larger guests did
  // not complete a cold boot; speed comes from the validated snapshot.
  const requestedGuestMb = Math.max(1024, Math.min(4096, Number(resources.android_emulator_memory_mb) || 2048));
  const requestedContainer = Math.max(Number(resources.android_mem_mb) * 1024 * 1024, 4 * 1024 ** 3);
  const containerMemory = hostMem > 0 ? Math.min(requestedContainer, Math.floor(hostMem * 0.75)) : requestedContainer;
  const runnerCpus = Math.min(hostCpus, Math.max(0.25, Number(resources.android_cpus) || 2));
  const idleStopMs = Math.max(1, Number(resources.android_runner_idle_minutes) || 30) * 60000;
  const token = crypto.randomBytes(24).toString("hex");
  const resolvedMode = mode === "playstore" ? "playstore" : "emulator";
  const resolvedApi = Number(apiLevel) || config.androidApiLevel || 34;
  const golden = goldenVolumeName(resolvedApi, resolvedMode);
  // Golden AVDs are rebuilt and validated from a cold boot; the entrypoint
  // copies only the requested AVD, including snapshots/default_boot, so review
  // runners boot from the snapshot instead of a ~150s cold boot.
  const hasGolden = goldenShared ? false : await volumeExists(golden);
  const labels = {
    "helioscan.managed": "true",
    "helioscan.android_runner": "true",
    "helioscan.android_volume": volume,
    "helioscan.android_mode": resolvedMode,
    "helioscan.android_api_level": String(resolvedApi),
    ...(goldenShared ? { "helioscan.android_golden_shared": "true" } : {}),
    ...(reviewId ? { "helioscan.review_id": String(reviewId) } : { "helioscan.android_warm": "true" }),
  };
  try {
    await docker().createVolume({ Name: volume, Labels: labels });
  } catch { /* exists */ }
  if (!self.dataMount?.Source) throw new Error("The API cannot find the host path for its review data volume.");
  const binds = [
    `${self.dataMount.Source}:/data:rw`,
    `${volume}:/root/.android`,
    ...(hasGolden ? [`${golden}:/opt/android-golden:ro`] : []),
  ];
  const avdName = resolvedMode === "playstore"
    ? `review_api_${resolvedApi}_playstore`
    : `review_api_${resolvedApi}`;
  const createOptions = {
    Image: config.playgroundImage,
    name,
    Env: [
      `ANDROID_DEVICE_MODE=${resolvedMode}`,
      `ANDROID_API_LEVEL=${resolvedApi}`,
      `ANDROID_SYSTEM_IMAGE=system-images;android-${resolvedApi};google_apis;x86_64`,
      `ANDROID_API_LEVEL_32=${config.androidApiLevel32 || 30}`,
      `ANDROID_SYSTEM_IMAGE_32=system-images;android-${config.androidApiLevel32 || 30};google_apis;x86`,
      `ANDROID_AVD_NAME=${avdName}`,
      `ANDROID_PLAYSTORE_AVD=review_api_${config.androidPlaystoreApiLevel}_playstore`,
      `ANDROID_PLAYSTORE_API_LEVEL=${config.androidPlaystoreApiLevel}`,
      `ANDROID_RUNNER_TOKEN=${token}`,
      `ANDROID_IDLE_STOP_MS=${idleStopMs}`,
      `ANDROID_PLAYSTORE_IDLE_STOP_MS=${idleStopMs}`,
      `ANDROID_SNAPSHOT_NAME=${config.androidSnapshotName}`,
      `ANDROID_SNAPSHOT_EXCLUDE_API_LEVELS=${config.androidSnapshotExcludeApiLevels}`,
      `ANDROID_SNAPSHOT_BOOT_TIMEOUT_MS=${config.androidSnapshotBootTimeoutMs}`,
      "ANDROID_SNAPSHOT_ENABLED=true",
      `ANDROID_EMULATOR_CORES=${emulatorCores}`,
      `ANDROID_EMULATOR_MEMORY_MB=${requestedGuestMb}`,
      `ANDROID_GPU_MODE=${process.env.ANDROID_GPU_MODE || "swiftshader_indirect"}`,
      `ANDROID_DISABLE_GOOGLE_APPS=${process.env.ANDROID_DISABLE_GOOGLE_APPS || "0"}`,
      "ANDROID_SCREENSHOTS=false",
      `ANDROID_ALLOW_UNRESTRICTED_EXEC=${String(process.env.ANDROID_ALLOW_UNRESTRICTED_EXEC || "false").toLowerCase() === "true" ? "1" : "0"}`,
      "ANDROID_RUN_TIMEOUT_MS=240000",
      // A cold boot on this host varies from ~3 to ~5 minutes. The old 240s
      // cap made a slow boot look like a failure and restarted the emulator
      // in a loop. The golden snapshot path is much faster; this only covers
      // the cold-boot fallback.
      "ANDROID_BOOT_TIMEOUT_MS=1200000",
      "ANDROID_GOLDEN_ONLY=1",
    ],
    Labels: labels,
    ExposedPorts: { "5556/tcp": {} },
    HostConfig: {
      PortBindings: { "5556/tcp": [{ HostIp: process.env.ANDROID_ADB_BIND || "127.0.0.1", HostPort: "0" }] },
      Binds: binds,
      Devices: [{ PathOnHost: "/dev/kvm", PathInContainer: "/dev/kvm", CgroupPermissions: "rwm" }],
      Memory: containerMemory,
      NanoCpus: Math.round(runnerCpus * 1e9),
      ShmSize: Math.min(2 * 1024 * 1024 * 1024, Math.floor(containerMemory / 4)),
      NetworkMode: String(resources.scan_network || self.network),
      AutoRemove: false,
      SecurityOpt: ["no-new-privileges"],
    },
  };
  // Two starts can race (for example the panel's Start button and the scan
  // controller). Docker then reports 409 "name already in use" while the
  // other request is still creating the container. Reuse a matching
  // container, or clear it and retry once, instead of surfacing that race.
  let container = null;
  for (let attempt = 0; attempt < 2 && !container; attempt += 1) {
    try {
      container = await docker().createContainer(createOptions);
    } catch (error) {
      const conflict = Number(error?.statusCode) === 409 || /already in use|Conflict/i.test(String(error?.message || ""));
      if (!conflict || attempt > 0) throw error;
      const existing = await containerInfo(name);
      if (!existing) {
        await new Promise((resolve) => setTimeout(resolve, 250));
        continue;
      }
      const env = envFromInspect(existing);
      const existingMode = env.ANDROID_DEVICE_MODE || resolvedMode;
      const existingApi = Number(env.ANDROID_API_LEVEL) || resolvedApi;
      if (existingMode === resolvedMode && existingApi === resolvedApi) {
        if (!existing.State?.Running) await docker().getContainer(name).start().catch(() => null);
        const runner = {
          reviewId: reviewId ? String(reviewId) : null,
          containerName: name,
          volumeName: volume,
          token: env.ANDROID_RUNNER_TOKEN || token,
          mode: resolvedMode,
          apiLevel: resolvedApi,
          warm,
          golden: hasGolden,
          goldenShared,
        };
        if (await waitForHealth(runner)) {
          runner.adbHostPort = await hostAdbPort(name);
          return runner;
        }
      }
      if (!(await retireRunnerContainer(name, existing))) {
        const kept = {
          reviewId: reviewId ? String(reviewId) : null,
          containerName: name,
          volumeName: volume,
          token: env.ANDROID_RUNNER_TOKEN || token,
          mode: existingMode,
          apiLevel: existingApi,
          warm,
          golden: hasGolden,
          goldenShared,
        };
        kept.adbHostPort = await hostAdbPort(name);
        return kept;
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  if (!container) throw new Error(`Could not create the Android runner ${name}.`);
  await container.start();
  const extraNetwork = String(resources.scan_network || config.scanNetwork || "helio-scan_default");
  if (extraNetwork && extraNetwork !== self.network) {
    await docker().getNetwork(extraNetwork).connect({ Container: name }).catch(() => null);
  }
  const runner = {
    reviewId: reviewId ? String(reviewId) : null,
    containerName: name,
    volumeName: volume,
    token,
    mode: resolvedMode,
    apiLevel: resolvedApi,
    warm,
    golden: hasGolden,
    goldenShared,
  };
  if (!(await waitForHealth(runner))) {
    await removeContainer(name);
    if (!warm) await removeVolume(volume);
    throw new Error("The dedicated Android runner did not become ready in time.");
  }
  runner.adbHostPort = await hostAdbPort(name);
  return runner;
}

async function createRunner(reviewId, { mode, apiLevel }) {
  return createRunnerContainer({
    name: containerName(reviewId),
    volume: volumeName(reviewId),
    reviewId,
    mode,
    apiLevel,
  });
}

async function createWarmSlot(index, { mode, apiLevel }) {
  // Warm slots run directly on the shared golden volume. The volume already
  // contains the AVD and snapshot, so there is no multi-gigabyte copy before
  // the emulator starts. The slot is reset to the snapshot after each scan.
  const runner = await createRunnerContainer({
    name: warmContainerName(index),
    volume: goldenVolumeName(apiLevel, mode),
    reviewId: null,
    mode,
    apiLevel,
    warm: true,
    goldenShared: true,
  });
  try {
    await bootWarmRunner(runner);
    return runner;
  } catch (error) {
    await removeContainer(runner.containerName);
    await removeVolume(runner.volumeName);
    throw error;
  }
}

async function goldenSnapshotReady(volume, avdName, snapshotName) {
  const name = `${runnerPrefix()}-golden-probe-${crypto.randomBytes(4).toString("hex")}`;
  try {
    const container = await docker().createContainer({
      Image: config.playgroundImage,
      name,
      Entrypoint: ["/bin/sh", "-c", `test -f /root/.android/avd/${avdName}.avd/snapshots/${snapshotName}/ram.bin`],
      HostConfig: {
        Binds: [`${volume}:/root/.android:ro`],
        NetworkMode: "none",
        AutoRemove: false,
        SecurityOpt: ["no-new-privileges"],
      },
    });
    await container.start();
    const result = await container.wait();
    return Number(result?.StatusCode) === 0;
  } catch {
    return false;
  } finally {
    await removeContainer(name);
  }
}

async function prewarmGoldenAvdUnlocked({ apiLevel, mode = "emulator" } = {}) {
  const resolvedMode = mode === "playstore" ? "playstore" : "emulator";
  const resolvedApi = Number(apiLevel) || config.androidApiLevel || 34;
  const volume = goldenVolumeName(resolvedApi, resolvedMode);
  const avdName = resolvedMode === "playstore"
    ? `review_api_${resolvedApi}_playstore`
    : `review_api_${resolvedApi}`;
  // A golden volume is not automatically good: the emulator/system image can
  // change, a previous prewarm can be killed, or the snapshot can be missing.
  // Force a rebuild after an image update with ANDROID_GOLDEN_PREWARM_FORCE=true.
  const force = /^(1|true|yes)$/i.test(String(process.env.ANDROID_GOLDEN_PREWARM_FORCE || ""));
  if (!force
    && await volumeExists(volume)
    && await goldenSnapshotReady(volume, avdName, config.androidSnapshotName)) {
    return { apiLevel: resolvedApi, mode: resolvedMode, volume, status: "exists" };
  }
  const name = `${runnerPrefix()}-golden-${resolvedMode === "playstore" ? "playstore-" : ""}api${resolvedApi}`;
  const token = crypto.randomBytes(24).toString("hex");
  const self = await inspectSelf();
  const dockerInfo = await docker().info().catch(() => null);
  const hostCpus = Math.max(1, Number(dockerInfo?.NCPU) || 1);
  const hostMem = Number(dockerInfo?.MemTotal) || 0;
  const resources = getResourceSettings();
  const emulatorCores = Math.max(1, Math.min(Number(resources.android_emulator_cores) || 4, hostCpus, 8));
  // 2GB is the proven stable guest size for this image. Larger guests did
  // not complete a cold boot; speed comes from the validated snapshot.
  const requestedGuestMb = Math.max(1024, Math.min(4096, Number(resources.android_emulator_memory_mb) || 2048));
  const requestedContainer = Math.max(Number(resources.android_mem_mb) * 1024 * 1024, 4 * 1024 ** 3);
  const containerMemory = hostMem > 0 ? Math.min(requestedContainer, Math.floor(hostMem * 0.75)) : requestedContainer;
  const runnerCpus = Math.min(hostCpus, Math.max(0.25, Number(resources.android_cpus) || 2));
  await removeContainer(name);
  await docker().createVolume({
    Name: volume,
    Labels: {
      "helioscan.android_golden": "true",
      "helioscan.android_mode": resolvedMode,
      "helioscan.android_api_level": String(resolvedApi),
    },
  });
  let container = null;
  try {
    container = await docker().createContainer({
      Image: config.playgroundImage,
      name,
      Env: [
        `ANDROID_DEVICE_MODE=${resolvedMode}`,
        `ANDROID_API_LEVEL=${resolvedApi}`,
        `ANDROID_SYSTEM_IMAGE=system-images;android-${resolvedApi};google_apis;x86_64`,
        `ANDROID_API_LEVEL_32=${config.androidApiLevel32 || 30}`,
        `ANDROID_SYSTEM_IMAGE_32=system-images;android-${config.androidApiLevel32 || 30};google_apis;x86`,
        `ANDROID_AVD_NAME=${avdName}`,
        `ANDROID_PLAYSTORE_AVD=review_api_${config.androidPlaystoreApiLevel}_playstore`,
        `ANDROID_PLAYSTORE_API_LEVEL=${config.androidPlaystoreApiLevel}`,
        `ANDROID_RUNNER_TOKEN=${token}`,
        `ANDROID_SNAPSHOT_NAME=${config.androidSnapshotName}`,
        `ANDROID_SNAPSHOT_EXCLUDE_API_LEVELS=${config.androidSnapshotExcludeApiLevels}`,
        `ANDROID_SNAPSHOT_BOOT_TIMEOUT_MS=${config.androidSnapshotBootTimeoutMs}`,
        "ANDROID_SNAPSHOT_ENABLED=true",
        "ANDROID_PREWARM=true",
        "ANDROID_GOLDEN_ONLY=1",
        `ANDROID_EMULATOR_CORES=${emulatorCores}`,
        `ANDROID_EMULATOR_MEMORY_MB=${requestedGuestMb}`,
        `ANDROID_GPU_MODE=${process.env.ANDROID_GPU_MODE || "swiftshader_indirect"}`,
        `ANDROID_DISABLE_GOOGLE_APPS=${process.env.ANDROID_DISABLE_GOOGLE_APPS || "0"}`,
        "ANDROID_SCREENSHOTS=false",
        `ANDROID_ALLOW_UNRESTRICTED_EXEC=${String(process.env.ANDROID_ALLOW_UNRESTRICTED_EXEC || "false").toLowerCase() === "true" ? "1" : "0"}`,
        "ANDROID_RUN_TIMEOUT_MS=1200000",
        "ANDROID_BOOT_TIMEOUT_MS=300000",
      ],
      Labels: {
        "helioscan.managed": "true",
        "helioscan.android_golden": "true",
        "helioscan.android_mode": resolvedMode,
        "helioscan.android_api_level": String(resolvedApi),
      },
      HostConfig: {
        Binds: [`${volume}:/root/.android`],
        Devices: [{ PathOnHost: "/dev/kvm", PathInContainer: "/dev/kvm", CgroupPermissions: "rwm" }],
        Memory: containerMemory,
        NanoCpus: Math.round(runnerCpus * 1e9),
        ShmSize: Math.min(2 * 1024 * 1024 * 1024, Math.floor(containerMemory / 4)),
        NetworkMode: self.network,
        AutoRemove: false,
        SecurityOpt: ["no-new-privileges"],
      },
    });
    await container.start();
    const runner = { reviewId: null, containerName: name, volumeName: volume, token, mode: resolvedMode, apiLevel: resolvedApi };
    if (!(await waitForHealth(runner))) throw new Error("Golden AVD runner did not become ready.");
    const response = await fetch(`http://${name}:8080/prewarm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify({ mode: resolvedMode, snapshot: config.androidSnapshotName }),
      signal: AbortSignal.timeout(300000),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || body.ok === false) throw new Error(body.error || `Prewarm returned HTTP ${response.status}.`);
    return { apiLevel: resolvedApi, mode: resolvedMode, volume, status: "created", snapshot: config.androidSnapshotName };
  } catch (error) {
    await removeVolume(volume, { force: true });
    throw error;
  } finally {
    await removeContainer(name);
  }
}

async function prewarmGoldenAvd(options = {}) {
  const resolvedMode = options.mode === "playstore" ? "playstore" : "emulator";
  const resolvedApi = Number(options.apiLevel) || config.androidApiLevel || 34;
  const volume = goldenVolumeName(resolvedApi, resolvedMode);
  const pending = GOLDEN_BUILDS.get(volume);
  if (pending) return pending;
  const task = prewarmGoldenAvdUnlocked(options).finally(() => {
    if (GOLDEN_BUILDS.get(volume) === task) GOLDEN_BUILDS.delete(volume);
  });
  GOLDEN_BUILDS.set(volume, task);
  return task;
}

export async function prewarmAndroidGoldenAvds() {
  const results = [];
  const levels = [...new Set(config.androidGoldenApiLevels || [])];
  // Emulator 33.1.24 can save these snapshots but cannot restore them. Skip
  // them so a prewarm run does not burn ten minutes per unsupported API.
  const excluded = new Set(String(config.androidSnapshotExcludeApiLevels || "")
    .split(",")
    .map((item) => Number(item.trim()))
    .filter((item) => Number.isInteger(item) && item > 0));
  for (const apiLevel of levels) {
    if (excluded.has(Number(apiLevel))) {
      results.push({ apiLevel, mode: "emulator", status: "excluded" });
      continue;
    }
    try {
      results.push(await prewarmGoldenAvd({ apiLevel, mode: "emulator" }));
    } catch (error) {
      results.push({ apiLevel, mode: "emulator", status: "failed", error: String(error?.message || error) });
    }
  }
  if (config.androidGoldenPlaystore) {
    try {
      results.push(await prewarmGoldenAvd({ apiLevel: config.androidApiLevel, mode: "playstore" }));
    } catch (error) {
      results.push({ apiLevel: config.androidApiLevel, mode: "playstore", status: "failed", error: String(error?.message || error) });
    }
  }
  return results;
}

function leaseIsStale(reviewId) {
  const id = cleanReviewId(reviewId);
  if (!id) return true;
  const review = store.get(id);
  if (!review) return true;
  // Static reviews stay completed while the Android scan or dynamic
  // verification is still queued, running, or paused. That session owns the
  // device until it is stopped or cancelled.
  return !deviceSessionIsLive(review);
}

function healthHasActiveWork(health) {
  return Boolean(health?.suite_active) || Number(health?.active_runs) > 0;
}

function runnerRecord(reviewId, name, info) {
  const env = envFromInspect(info);
  return {
    reviewId: reviewId ? cleanReviewId(reviewId) : null,
    containerName: name,
    volumeName: info?.Config?.Labels?.["helioscan.android_volume"] || (reviewId ? volumeName(reviewId) : null),
    token: env.ANDROID_RUNNER_TOKEN || "",
    mode: env.ANDROID_DEVICE_MODE || "emulator",
    apiLevel: Number(env.ANDROID_API_LEVEL) || config.androidApiLevel || 34,
    warm: info?.Config?.Labels?.["helioscan.android_warm"] === "true",
  };
}

async function runnerBusyFromInfo(name, info) {
  if (!info) return false;
  const health = await runnerHealth(runnerRecord(info?.Config?.Labels?.["helioscan.review_id"], name, info));
  return healthHasActiveWork(health);
}

// Image recycle and removal wait until the suite on this container finishes.
// Deleting a runner mid-module is what makes the next claim cold-boot.
async function retireRunnerContainer(name, info, { volume = null } = {}) {
  if (await runnerBusyFromInfo(name, info)) {
    console.log(`[android-runners] keeping ${name}; suite still active`);
    return false;
  }
  await removeContainer(name);
  if (volume) await removeVolume(volume);
  return true;
}

function deviceIsBusy(health) {
  return Boolean(health?.suite_active)
    || Number(health?.active_runs) > 0
    || Number(health?.stream_clients) > 0;
}

function leaseCanBeReleased(health) {
  return Boolean(health?.device_review_id)
    && !deviceIsBusy(health)
    && leaseIsStale(health.device_review_id);
}

function warmIndexFromName(name) {
  const escaped = runnerPrefix().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = String(name || "").match(new RegExp(`^${escaped}-warm-(\\d+)$`));
  return match ? Number(match[1]) : null;
}

export async function ensureWarmPool({ mode = config.androidDeviceMode, apiLevel = config.androidApiLevel } = {}) {
  const resources = getResourceSettings();
  const configuredWarm = Number(resources.android_warm_pool_size) || 0;
  const configuredPool = Math.max(1, Number(resources.android_runner_pool_size) || 3);
  console.log(`[warm] ensure mode=${mode} api=${apiLevel} configured=${configuredWarm}`);
  // A shared golden volume can back only one running emulator at a time.
  const wanted = Math.max(0, Math.min(configuredWarm, 1));
  // Play Store devices carry a signed-in Play account and manually installed
  // app. Warm slots are reset after every scan, which destroys that state, so
  // Play Store runners must be dedicated and persistent per review.
  if (!wanted || mode === "external" || mode === "playstore") return [];
  if (warmPoolPromise) return warmPoolPromise;
  const resolvedMode = mode === "playstore" ? "playstore" : "emulator";
  const resolvedApi = Number(apiLevel) || config.androidApiLevel || 34;
  const existingSameProfile = [...WARM_SLOTS.values()].find((runner) => (
    runner.mode === resolvedMode && Number(runner.apiLevel) === resolvedApi
  ));
  if (existingSameProfile) {
    const health = await runnerHealth(existingSameProfile).catch(() => null);
    if (leaseCanBeReleased(health)) {
      await releaseRunnerLease(existingSameProfile);
      existingSameProfile.reviewId = null;
    }
    return [...WARM_SLOTS.values()];
  }
  warmPoolPromise = (async () => {
    const golden = await prewarmGoldenAvd({ apiLevel, mode }).catch(() => null);
    // Never point a warm slot at a golden volume that failed to produce a
    // loadable snapshot. The slot would cold boot forever and starve scans.
    if (!golden) return [];
    const slots = [];
    const containers = await docker().listContainers({
      all: true,
      filters: { label: ["helioscan.android_runner=true"] },
    }).catch(() => []);
    const managed = [];
    for (const container of containers) {
      const name = String(container.Names?.[0] || "").replace(/^\//, "") || container.Id;
      const info = await containerInfo(name);
      if (!info || !(await usesCurrentRunnerImage(info)) || !containerHasAdbPort(info)) {
        if (info && !(await retireRunnerContainer(name, info))) continue;
        if (!info) await removeContainer(name);
        continue;
      }
      managed.push(info);
      if (info.Config?.Labels?.["helioscan.android_warm"] !== "true") continue;
      const index = warmIndexFromName(name);
      if (!index) continue;
      const known = WARM_SLOTS.get(index);
      if (known?.reviewId) {
        slots.push(known);
        continue;
      }
      const env = envFromInspect(info);
      const warmMode = env.ANDROID_DEVICE_MODE || mode;
      const warmApi = Number(env.ANDROID_API_LEVEL) || apiLevel;
      // Warm slots are scoped to the requested device profile. A Play Store
      // slot must never occupy an AOSP warm slot (or vice versa), otherwise
      // the pool reports a warm runner that can never be claimed.
      if (warmMode !== mode || warmApi !== apiLevel) {
        await retireRunnerContainer(name, info, { volume: info.Config?.Labels?.["helioscan.android_volume"] || warmVolumeName(index) });
        continue;
      }
      if (info.State?.Paused) await unpauseRunnerContainer(name);
      const runner = {
        reviewId: null,
        paused: false,
        containerName: name,
        volumeName: info.Config?.Labels?.["helioscan.android_volume"] || warmVolumeName(index),
        token: env.ANDROID_RUNNER_TOKEN || "",
        mode: warmMode,
        apiLevel: warmApi,
        adbHostPort: await hostAdbPort(name),
        warm: true,
      };
      if (!info.State?.Running) await docker().getContainer(name).start().catch(() => null);
      if (!(await waitForHealth(runner))) continue;
      const health = await runnerHealth(runner);
      if (leaseCanBeReleased(health)) {
        // The device is idle but still remembers a completed review. Clear the
        // stale lease so the slot can be claimed again.
        await releaseRunnerLease(runner);
        runner.reviewId = null;
      } else if (health?.device_review_id) {
        runner.reviewId = health.device_review_id;
      } else {
        runner.reviewId = null;
      }
      if (!health?.ready && !runner.reviewId) {
        try {
          await bootWarmRunner(runner);
        } catch {
          continue;
        }
      }
      WARM_SLOTS.set(index, runner);
      slots.push(runner);
    }

    // Keep a free prebooted slot in reserve. A claimed warm slot is replaced
    // as soon as pool capacity allows, so the next project gets a fast start.
    // Extra idle warm slots can appear when a claimed slot is released after a
    // replacement was already created; prune those back to the configured size.
    const poolSize = configuredPool;
    let totalManaged = managed.length;
    const idleEntries = [...WARM_SLOTS.entries()].filter(([, runner]) => !runner.reviewId);
    if (idleEntries.length > wanted) {
      const extras = idleEntries.sort((a, b) => b[0] - a[0]).slice(0, idleEntries.length - wanted);
      for (const [index, runner] of extras) {
        await removeContainer(runner.containerName);
        await removeVolume(runner.volumeName);
        WARM_SLOTS.delete(index);
        const slotIndex = slots.findIndex((item) => item.containerName === runner.containerName);
        if (slotIndex >= 0) slots.splice(slotIndex, 1);
        totalManaged = Math.max(0, totalManaged - 1);
      }
    }
    let idleWarm = [...WARM_SLOTS.values()].filter((runner) => !runner.reviewId).length;
    // Warm slots share one golden volume, so only one may run at a time.
    const warmContainers = managed.filter((info) => info.Config?.Labels?.["helioscan.android_warm"] === "true").length;
    let createdWarm = 0;
    let nextIndex = Math.max(0, ...WARM_SLOTS.keys(), ...managed.map((info) => warmIndexFromName(String(info.Name || "").replace(/^\//, "")) || 0)) + 1;
    while (idleWarm < wanted && warmContainers + createdWarm === 0 && totalManaged < poolSize) {
      try {
        const runner = await createWarmSlot(nextIndex, { mode, apiLevel });
        console.log(`[warm] registered ${runner.containerName} index=${nextIndex}`);
        WARM_SLOTS.set(nextIndex, runner);
        slots.push(runner);
        idleWarm += 1;
        totalManaged += 1;
        createdWarm += 1;
        nextIndex += 1;
      } catch {
        break;
      }
    }
    return slots;
  })().finally(() => { warmPoolPromise = null; });
  return warmPoolPromise;
}

async function claimWarmRunner(reviewId, { mode, apiLevel }) {
  const wanted = Math.max(0, Math.min(Number(getResourceSettings().android_warm_pool_size) || 0, 1));
  const wantedMode = mode === "playstore" ? "playstore" : "emulator";
  if (!wanted || wantedMode === "playstore") {
    if (!wanted) console.log(`[warm] pool disabled; using a dedicated runner review=${reviewId}`);
    return null;
  }
  console.log(`[warm] claim review=${reviewId} mode=${mode} api=${apiLevel} slots=${WARM_SLOTS.size}`);
  const wantedApi = Number(apiLevel) || config.androidApiLevel || 34;
  // A warm slot is an optimization, never a gate. Trigger replenishment in
  // the background and claim only a slot that is already ready. Waiting on a
  // booting or wedged warm slot used to block the stop/start path for minutes
  // and leave reviews stuck at "waiting_for_device".
  void ensureWarmPool({ mode: wantedMode, apiLevel: wantedApi }).catch(() => []);
  const readyNow = await tryClaimWarmRunner(reviewId, wantedMode, wantedApi);
  if (readyNow) return readyNow;
  console.log(`[warm] no ready warm slot review=${reviewId}; creating dedicated runner`);
  return null;
}

async function tryClaimWarmRunner(reviewId, wantedMode, wantedApi) {
  for (const [index, runner] of WARM_SLOTS) {
    const requestedId = cleanReviewId(reviewId);
    if (runner.reviewId && runner.reviewId !== requestedId) {
      const current = await runnerHealth(runner);
      if (leaseCanBeReleased(current)) {
        // A completed review left its lease on an idle device. Release it
        // instead of creating a dedicated runner beside a ready warm slot.
        await releaseRunnerLease(runner);
        runner.reviewId = null;
      } else {
        continue;
      }
    }
    if (runner.mode !== wantedMode || runner.apiLevel !== wantedApi) {
      console.log(`[warm] skip ${runner.containerName}: profile ${runner.mode}/${runner.apiLevel} != ${wantedMode}/${wantedApi}`);
      continue;
    }
    const info = await containerInfo(runner.containerName);
    if (!info?.State?.Running) { console.log(`[warm] skip ${runner.containerName}: not running`); continue; }
    if (!(await usesCurrentRunnerImage(info))) {
      console.log(`[warm] skip ${runner.containerName}: stale image`);
      if (await retireRunnerContainer(runner.containerName, info)) WARM_SLOTS.delete(index);
      continue;
    }
    if (info.State.Paused) {
      if (!(await unpauseRunnerContainer(runner.containerName))) continue;
      if (!(await waitForReady(runner, 15000))) continue;
      runner.paused = false;
    } else {
      const health = await runnerHealth(runner);
      if (!health?.ready) continue;
    }
    runner.reviewId = requestedId;
    RUNNERS.set(runner.reviewId, runner);
    WARM_SLOTS.set(index, runner);
    // Replenish the free warm reserve in the background so the next project
    // does not pay the emulator boot cost.
    void ensureWarmPool({ mode: wantedMode, apiLevel: wantedApi }).catch(() => []);
    return runner;
  }
  return null;
}

export async function healWarmPool() {
  const containers = await docker().listContainers({
    all: true,
    filters: { label: ["helioscan.android_runner=true", "helioscan.android_warm=true"] },
  }).catch(() => []);
  let removed = 0;
  for (const container of containers) {
    const name = String(container.Names?.[0] || "").replace(/^\//, "") || container.Id;
    const info = await containerInfo(name);
    if (!info) continue;
    const env = envFromInspect(info);
    const runner = {
      containerName: name,
      token: env.ANDROID_RUNNER_TOKEN || "",
      mode: env.ANDROID_DEVICE_MODE || "emulator",
      apiLevel: Number(env.ANDROID_API_LEVEL) || config.androidApiLevel,
    };
    const health = await runnerHealth(runner).catch(() => null);
    if (healthHasActiveWork(health)) continue;
    const started = Date.parse(info.State?.StartedAt || 0);
    const uptime = Number.isFinite(started) ? (Date.now() - started) / 1000 : 0;
    const stuck = !health
      || (!health.ready && health.booting === true && uptime > 600)
      || (!health.ready && health.booting !== true && uptime > 180);
    if (!stuck) continue;
    console.log(`[warm] self-heal removing ${name}: ${health?.detail || "no health response"} uptime=${Math.round(uptime)}s`);
    await removeContainer(name);
    removed += 1;
    for (const [index, slot] of WARM_SLOTS.entries()) {
      if (slot.containerName === name) WARM_SLOTS.delete(index);
    }
  }
  if (removed) {
    void ensureWarmPool({ mode: config.androidDeviceMode, apiLevel: config.androidApiLevel }).catch(() => null);
  }
  return removed;
}

export async function ensureReviewRunner(options = {}) {
  const id = cleanReviewId(options?.reviewId);
  if (!id) throw new Error("A review id is required for the Android runner.");
  const pending = RUNNER_LOCKS.get(id);
  if (pending) return pending;
  const task = ensureReviewRunnerUnlocked({ ...options, reviewId: id }).finally(() => {
    if (RUNNER_LOCKS.get(id) === task) RUNNER_LOCKS.delete(id);
  });
  RUNNER_LOCKS.set(id, task);
  return task;
}

async function ensureReviewRunnerUnlocked({ reviewId, mode = config.androidDeviceMode, apiLevel = config.androidApiLevel } = {}) {
  const id = cleanReviewId(reviewId);
  if (!id) throw new Error("A review id is required for the Android runner.");
  if (mode === "external") return null;
  await rebuildRunnerMap().catch(() => null);
  const wantedMode = mode === "playstore" ? "playstore" : "emulator";
  const wantedApi = Number(apiLevel) || config.androidApiLevel || 34;
  const cached = RUNNERS.get(id);
  if (cached) {
    const info = await containerInfo(cached.containerName);
    if (info && (cached.mode !== wantedMode || cached.apiLevel !== wantedApi)) {
      if (await retireRunnerContainer(cached.containerName, info, { volume: cached.warm ? null : cached.volumeName })) {
        RUNNERS.delete(id);
      } else {
        return cached;
      }
    } else if (info && !(await usesCurrentRunnerImage(info))) {
      if (await retireRunnerContainer(cached.containerName, info)) {
        RUNNERS.delete(id);
      } else {
        const env = envFromInspect(info);
        if (env.ANDROID_RUNNER_TOKEN) cached.token = env.ANDROID_RUNNER_TOKEN;
        return cached;
      }
    } else if (info?.State?.Running) {
      // A recreated container gets a new runner token. Refresh it before
      // treating the cached runner as usable.
      const env = envFromInspect(info);
      if (env.ANDROID_RUNNER_TOKEN) cached.token = env.ANDROID_RUNNER_TOKEN;
      if (await waitForHealth(cached)) return cached;
    } else if (info) {
      await docker().getContainer(cached.containerName).start().catch(() => null);
      const env = envFromInspect(info);
      if (env.ANDROID_RUNNER_TOKEN) cached.token = env.ANDROID_RUNNER_TOKEN;
      if (await waitForHealth(cached)) return cached;
    }
    RUNNERS.delete(id);
  }
  const name = containerName(id);
  let existing = await containerInfo(name);
  if (existing) {
    const env = envFromInspect(existing);
    const existingMode = env.ANDROID_DEVICE_MODE || mode;
    const existingApi = Number(env.ANDROID_API_LEVEL) || apiLevel;
    if (existingMode !== wantedMode || existingApi !== wantedApi) {
      const volume = existing.Config?.Labels?.["helioscan.android_volume"] || volumeName(id);
      if (await retireRunnerContainer(name, existing, { volume })) {
        existing = null;
      } else {
        const runner = runnerRecord(id, name, existing);
        runner.adbHostPort = await hostAdbPort(name);
        RUNNERS.set(id, runner);
        return runner;
      }
    }
  }
  if (existing && (!(await usesCurrentRunnerImage(existing)) || !containerHasAdbPort(existing))) {
    if (await retireRunnerContainer(name, existing)) existing = null;
  }
  if (existing) {
    const env = envFromInspect(existing);
    const runner = {
      reviewId: id,
      containerName: name,
      volumeName: existing.Config?.Labels?.["helioscan.android_volume"] || volumeName(id),
      token: env.ANDROID_RUNNER_TOKEN || "",
      mode: env.ANDROID_DEVICE_MODE || mode,
      apiLevel: Number(env.ANDROID_API_LEVEL) || apiLevel,
      adbHostPort: await hostAdbPort(name),
    };
    if (!existing.State?.Running) await docker().getContainer(name).start().catch(() => null);
    if (await waitForHealth(runner)) {
      RUNNERS.set(id, runner);
      return runner;
    }
    if (await retireRunnerContainer(name, existing)) {
      existing = null;
    } else {
      RUNNERS.set(id, runner);
      return runner;
    }
  }
  const poolSize = Math.max(1, Number(getResourceSettings().android_runner_pool_size) || 3);
  const warm = await claimWarmRunner(id, { mode, apiLevel }).catch(() => null);
  if (warm) return warm;
  const existingRunners = await listReviewRunners();
  if (existingRunners.length >= poolSize) {
    const evictable = existingRunners.find((item) => item.review_id !== id && ["idle", "down"].includes(item.status));
    if (!evictable) {
      throw new Error(`The Android runner pool is full (${poolSize}). Stop or remove an idle runner first.`);
    }
    const evicted = await containerInfo(evictable.name);
    if (!(await retireRunnerContainer(evictable.name, evicted, { volume: evictable.volume }))) {
      throw new Error(`The Android runner pool is full (${poolSize}). Stop or remove an idle runner first.`);
    }
  }
  const runner = await createRunner(id, { mode, apiLevel });
  RUNNERS.set(id, runner);
  return runner;
}

export function cachedReviewRunner(reviewId) {
  if (!reviewId) return null;
  return RUNNERS.get(cleanReviewId(reviewId)) || null;
}

export async function reviewRunnerTarget(reviewId, { create = false, mode, apiLevel } = {}) {
  if (!reviewId) return null;
  // External devices are reached through the shared runner that owns the ADB
  // connection. Never resolve them to a review-specific (emulator) container,
  // even if one was created by an earlier scan of the same review.
  if (String(mode || "").trim() === "external") return null;
  // Start requests must go through ensureReviewRunner, which validates the
  // cached container's mode/API level and serializes concurrent starts.
  let runner = create ? null : (RUNNERS.get(cleanReviewId(reviewId)) || null);
  if (runner) {
    const info = await containerInfo(runner.containerName);
    const imageMismatch = Boolean(info) && (!(await usesCurrentRunnerImage(info)) || !containerHasAdbPort(info));
    if (imageMismatch && !(await retireRunnerContainer(runner.containerName, info))) {
      const env = envFromInspect(info);
      if (env.ANDROID_RUNNER_TOKEN) runner.token = env.ANDROID_RUNNER_TOKEN;
    } else if (imageMismatch || !info?.State?.Running) {
      RUNNERS.delete(cleanReviewId(reviewId));
      runner = null;
    } else {
      const env = envFromInspect(info);
      if (env.ANDROID_RUNNER_TOKEN) runner.token = env.ANDROID_RUNNER_TOKEN;
    }
  }
  if (!runner && create) runner = await ensureReviewRunner({ reviewId, mode, apiLevel });
  if (!runner && !(await containerInfo(containerName(reviewId)))) {
    // A review device may be a warm-pool slot. After an API restart the
    // in-memory RUNNERS map is empty, but a slot that is already registered
    // can be recovered. Do not create or boot the pool here: stop/status
    // calls must return immediately even when the warm pool is unhealthy.
    const warm = [...WARM_SLOTS.values()].find((item) => item.reviewId === cleanReviewId(reviewId));
    if (warm) {
      RUNNERS.set(cleanReviewId(reviewId), warm);
      runner = warm;
    }
  }
  if (!runner) {
    const existing = await containerInfo(containerName(reviewId));
    if (!existing) return null;
    const env = envFromInspect(existing);
    runner = {
      reviewId: cleanReviewId(reviewId),
      containerName: containerName(reviewId),
      volumeName: existing.Config?.Labels?.["helioscan.android_volume"] || volumeName(reviewId),
      token: env.ANDROID_RUNNER_TOKEN || "",
      mode: env.ANDROID_DEVICE_MODE || mode || "emulator",
      apiLevel: Number(env.ANDROID_API_LEVEL) || apiLevel || config.androidApiLevel,
      adbHostPort: await hostAdbPort(containerName(reviewId)),
    };
    RUNNERS.set(runner.reviewId, runner);
  }
  return { base: `http://${runner.containerName}:8080`, token: runner.token, runner };
}

async function resetRunner(runner) {
  if (!runner?.containerName) return false;
  const health = await runnerHealth(runner);
  if (healthHasActiveWork(health)) return false;
  try {
    const response = await fetch(`http://${runner.containerName}:8080/reset`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(runner.token ? { Authorization: `Bearer ${runner.token}` } : {}),
      },
      body: JSON.stringify({
        mode: runner.mode,
        snapshot: config.androidSnapshotName,
        restart: true,
      }),
      signal: AbortSignal.timeout(300000),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export async function rebuildRunnerMap() {
  const containers = await docker().listContainers({
    all: true,
    filters: { label: ["helioscan.android_runner=true"] },
  }).catch(() => []);
  for (const container of containers) {
    const labels = container.Labels || {};
    const reviewId = cleanReviewId(labels["helioscan.review_id"]);
    if (!reviewId || labels["helioscan.android_warm"] === "true" || RUNNERS.has(reviewId)) continue;
    const name = String(container.Names?.[0] || "").replace(/^\//, "") || container.Id;
    const info = await containerInfo(name);
    if (!info) continue;
    const runner = runnerRecord(reviewId, name, info);
    runner.adbHostPort = await hostAdbPort(name);
    RUNNERS.set(reviewId, runner);
  }
}

export async function releaseReviewRunner(reviewId) {
  const id = cleanReviewId(reviewId);
  if (!id) return false;
  if (!RUNNERS.get(id)) await rebuildRunnerMap().catch(() => null);
  let runner = RUNNERS.get(id);
  if (!runner) {
    const existing = await containerInfo(containerName(id));
    if (existing) {
      runner = runnerRecord(id, containerName(id), existing);
      runner.adbHostPort = await hostAdbPort(containerName(id));
      RUNNERS.set(id, runner);
    }
  }
  if (runner) {
    const health = await runnerHealth(runner);
    if (healthHasActiveWork(health)) return false;
  }
  if (!runner) {
    // The API may have restarted after the scan claimed a warm slot, losing
    // the in-memory RUNNERS entry while the device still holds the lease.
    const warm = [...WARM_SLOTS.values()].find((slot) => slot.reviewId === id);
    if (!warm) return false;
    await releaseRunnerLease(warm);
    warm.reviewId = null;
    const index = [...WARM_SLOTS.entries()].find(([, slot]) => slot.containerName === warm.containerName)?.[0] || null;
    if (index) WARM_SLOTS.set(index, warm);
    return true;
  }
  if (runner.warm) {
    const index = [...WARM_SLOTS.entries()].find(([, slot]) => slot.containerName === runner.containerName)?.[0] || null;
    // Do not restart the emulator between runs: release the lease and freeze
    // the booted slot. The next claim resumes it in about a second.
    await releaseRunnerLease(runner);
    runner.reviewId = null;
    runner.paused = false;
    RUNNERS.delete(id);
    if (index) WARM_SLOTS.set(index, runner);
    void ensureWarmPool({ mode: runner.mode, apiLevel: runner.apiLevel }).catch(() => []);
    return true;
  }
  // Preserve the existing behavior for review-specific runners: the device
  // stays available for manual follow-up until the review is deleted or the
  // operator removes it.
  RUNNERS.delete(id);
  void ensureWarmPool({ mode: runner.mode, apiLevel: runner.apiLevel }).catch(() => []);
  return true;
}

function runnerFromContainer(name, info) {
  const env = envFromInspect(info);
  return {
    containerName: name,
    token: env.ANDROID_RUNNER_TOKEN || "",
    mode: env.ANDROID_DEVICE_MODE || "emulator",
    apiLevel: Number(env.ANDROID_API_LEVEL) || config.androidApiLevel || 34,
    warm: info?.Config?.Labels?.["helioscan.android_warm"] === "true",
  };
}

export async function controlReviewRunner(name, action) {
  const containerName = String(name || "").trim();
  const escaped = runnerPrefix().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (!new RegExp(`^${escaped}-[A-Za-z0-9-]+$`).test(containerName)) {
    throw Object.assign(new Error("Invalid Android runner name."), { status: 400 });
  }
  const allowed = new Set(["start", "stop", "restart", "reset"]);
  if (!allowed.has(action)) throw Object.assign(new Error("Invalid Android runner action."), { status: 400 });
  const info = await containerInfo(containerName);
  if (!info) throw Object.assign(new Error("Android runner was not found."), { status: 404 });
  const runner = runnerFromContainer(containerName, info);
  const health = await runnerHealth(runner);
  if (["stop", "restart", "reset"].includes(action) && health && (Number(health.active_runs) > 0 || health.suite_active)) {
    throw Object.assign(new Error("The runner is in use. Stop the active scan or wait for it to finish."), { status: 409 });
  }
  if (action === "start") {
    if (info.State?.Running) return runnerHealth(runner);
    await docker().getContainer(containerName).start();
  } else if (action === "stop") {
    await removeTerminalContainersForNetworkOwner(containerName).catch(() => null);
    if (info.State?.Running) await docker().getContainer(containerName).stop({ t: 5 });
    return { ...health, ready: false, detail: "Runner stopped." };
  } else if (action === "restart") {
    await removeTerminalContainersForNetworkOwner(containerName).catch(() => null);
    await docker().getContainer(containerName).restart({ t: 5 });
  } else if (action === "reset") {
    // Resetting a stopped runner would boot an emulator just to reset it and
    // left the button spinning for minutes. Require a running runner.
    if (!info.State?.Running) throw Object.assign(new Error("Start the runner before resetting it."), { status: 409 });
    if (!(await waitForHealth(runner))) throw Object.assign(new Error("The runner did not become reachable."), { status: 503 });
    const response = await fetch(`http://${containerName}:8080/reset`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(runner.token ? { Authorization: `Bearer ${runner.token}` } : {}),
      },
      body: JSON.stringify({ snapshot: config.androidSnapshotName, restart: true, mode: runner.mode }),
      signal: AbortSignal.timeout(300000),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || body.ok === false) {
      throw Object.assign(new Error(body.error || `Runner reset returned HTTP ${response.status}.`), { status: 502 });
    }
    return body.health || (await runnerHealth(runner));
  }
  if (!(await waitForHealth(runner))) throw Object.assign(new Error("The runner did not become reachable."), { status: 503 });
  if (runner.warm && (action === "start" || action === "restart")) {
    await warmRunner(runner).catch(() => null);
  }
  return runnerHealth(runner);
}

export async function removeReviewRunner(reviewId) {
  const id = cleanReviewId(reviewId);
  if (!id) return false;
  await removeTerminalContainersForScope("review", id);
  if (RUNNERS.get(id)?.warm) return releaseReviewRunner(id);
  const runner = RUNNERS.get(id) || {
    containerName: containerName(id),
    volumeName: volumeName(id),
  };
  await removeContainer(runner.containerName);
  await removeVolume(runner.volumeName);
  RUNNERS.delete(id);
  return true;
}

export async function cleanupOrphanReviewRunners(store) {
  try {
    const containers = await docker().listContainers({ all: true, filters: { label: ["helioscan.android_runner=true"] } });
    for (const container of containers) {
      const reviewId = container.Labels?.["helioscan.review_id"];
      if (!reviewId) continue;
      if (store?.get(reviewId)) continue;
      await removeContainer(container.Names?.[0]?.replace(/^\//, "") || container.Id);
      const volume = container.Labels?.["helioscan.android_volume"];
      if (volume) await removeVolume(volume);
    }
    const volumes = await docker().listVolumes({ filters: { label: ["helioscan.android_runner=true"] } });
    for (const volume of volumes?.Volumes || []) {
      const reviewId = volume.Labels?.["helioscan.review_id"];
      if (!reviewId || store?.get(reviewId)) continue;
      await removeVolume(volume.Name);
    }
  } catch {
    // Docker may be unavailable in external-only deployments.
  }
}

export async function listReviewRunners(store = null) {
  try {
    const containers = await docker().listContainers({ all: true, filters: { label: ["helioscan.android_runner=true"] } });
    const rows = [];
    for (const container of containers) {
      const name = String(container.Names?.[0] || "").replace(/^\//, "") || container.Id;
      const labels = container.Labels || {};
      let ready = false;
      let booting = false;
      let healthKnown = false;
      let detail = "";
      const createdMs = container.Created ? container.Created * 1000 : 0;
      const ageMs = createdMs ? Date.now() - createdMs : null;
      if (container.State === "running") {
        try {
          const info = await containerInfo(name);
          const token = envFromInspect(info).ANDROID_RUNNER_TOKEN || "";
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 4000);
          const response = await fetch(`http://${name}:8080/health`, {
            headers: token ? { Authorization: `Bearer ${token}` } : {},
            signal: controller.signal,
          });
          clearTimeout(timer);
          if (response.ok) {
            const health = await response.json().catch(() => ({}));
            ready = Boolean(health.ready);
            booting = Boolean(health.booting);
            healthKnown = true;
            detail = health.detail || "";
          }
        } catch {
          // A runner that has just started cannot answer yet: the emulator is
          // still loading. Reporting "health unavailable" made a booting
          // runner look idle, so describe the boot instead.
          detail = "";
        }
      }
      if (container.State === "running" && !healthKnown && !ready) {
        if (ageMs == null || ageMs < 15 * 60 * 1000) {
          booting = true;
          detail = "Runner started; the Android emulator is still booting.";
        } else {
          detail = "Runner health is unavailable.";
        }
      }
      const review = labels["helioscan.review_id"] ? store?.get(labels["helioscan.review_id"]) : null;
      const paused = Boolean(container.State === "paused" || container.State?.Paused);
      const status = paused
        ? "idle"
        : container.State !== "running"
          ? "down"
          : ready
            ? "ready"
            : booting
              ? "booting"
              : "idle";
      if (paused && !detail) detail = "Warm runner is paused (no CPU). It resumes on the next verification.";
      rows.push({
        id: container.Id,
        name,
        status,
        ready,
        booting,
        detail,
        review_id: labels["helioscan.review_id"] || null,
        review_name: review?.app_name || review?.project || review?.filename || null,
        warm: labels["helioscan.android_warm"] === "true",
        mode: labels["helioscan.android_mode"] || null,
        playstore: labels["helioscan.android_mode"] === "playstore",
        api_level: labels["helioscan.android_api_level"] || null,
        volume: labels["helioscan.android_volume"] || null,
        image: container.Image || null,
        adb_host_port: container.NetworkSettings?.Ports?.["5556/tcp"]?.[0]?.HostPort
          ? Number(container.NetworkSettings.Ports["5556/tcp"][0].HostPort)
          : null,
        created_at: container.Created ? new Date(container.Created * 1000).toISOString() : null,
      });
    }
    return rows.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
  } catch {
    return [];
  }
}

// Review runners are disposable. After an API restart no dynamic job is
// running yet, so any non-warm runner container is an orphan from a previous
// process and would otherwise keep burning CPU and holding an AVD volume.
export async function removeOrphanedReviewRunners() {
  const containers = await docker().listContainers({
    all: true,
    filters: { label: ["helioscan.android_runner=true"] },
  }).catch(() => []);
  let removed = 0;
  for (const container of containers) {
    const labels = container.Labels || {};
    if (labels["helioscan.android_warm"] === "true") continue;
    if (labels["helioscan.android_golden"] === "true") continue;
    const name = String(container.Names?.[0] || "").replace(/^\//, "") || container.Id;
    // A review runner that is still running is not orphaned just because the
    // API restarted. Keep it so the next run reuses the booted device instead
    // of paying another cold boot. Its /device/start path health-checks and
    // reboots a dead guest.
    if (labels["helioscan.review_id"] && container.State === "running") continue;
    await removeContainer(name);
    // Keep the per-review AVD volume. It holds the warmed device image and
    // the snapshot page cache; deleting it on every API restart made the next
    // run pay a full golden copy plus a cold snapshot load again.
    removed += 1;
  }
  return removed;
}
