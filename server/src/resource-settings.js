import { config } from "./config.js";

const MB = 1024 * 1024;

export const RESOURCE_GROUPS = [
  {
    id: "scans",
    label: "Review scans",
    description: "Concurrency and container limits for source and APK review execution.",
  },
  {
    id: "dynamic",
    label: "Dynamic verification",
    description: "Queue concurrency and wall-clock limits for dynamic verification.",
  },
  {
    id: "android",
    label: "Android runners & emulators",
    description: "Per-review runner containers, warm pool, and emulator resources.",
  },
  {
    id: "playground",
    label: "Playground devices",
    description: "Maximum devices, per-user quota, and container limits for Playground emulators.",
  },
];

export const RESOURCE_FIELDS = [
  { key: "review_concurrency", label: "AI review concurrency", group: "scans", type: "number", integer: true, min: 1, max: 32, step: 1, unit: "jobs", hint: "Concurrent AI reviews per worker." },
  { key: "review_light_concurrency", label: "Light review concurrency", group: "scans", type: "number", integer: true, min: 1, max: 16, step: 1, unit: "jobs", hint: "Concurrent lightweight or deterministic reviews per worker." },
  { key: "scan_cpus", label: "Scan CPU", group: "scans", type: "number", min: 0.25, max: 64, step: 0.25, unit: "cores", hint: "Docker CPU allocation for source review containers." },
  { key: "scan_memory_mb", label: "Scan memory", group: "scans", type: "number", integer: true, min: 256, max: 65536, step: 256, unit: "MB", hint: "Docker memory limit for source review containers." },
  { key: "apk_scan_cpus", label: "APK scan CPU", group: "scans", type: "number", min: 0.25, max: 64, step: 0.25, unit: "cores", hint: "Docker CPU allocation for Android/APK scan containers." },
  { key: "apk_scan_memory_mb", label: "APK scan memory", group: "scans", type: "number", integer: true, min: 512, max: 131072, step: 256, unit: "MB", hint: "Docker memory limit for Android/APK scan containers." },
  { key: "scan_pids", label: "Scan PID limit", group: "scans", type: "number", integer: true, min: 64, max: 16384, step: 64, unit: "PIDs", hint: "Maximum processes allowed in a scan container." },
  { key: "scan_network", label: "Scan network", group: "scans", type: "text", min: 0, max: 100, unit: "", hint: "Optional Docker network name; blank uses the worker network." },
  { key: "dynamic_concurrency", label: "Dynamic concurrency", group: "dynamic", type: "number", integer: true, min: 1, max: 16, step: 1, unit: "jobs", hint: "Concurrent dynamic verification jobs." },
  { key: "dynamic_timeout_minutes", label: "Dynamic timeout", group: "dynamic", type: "number", integer: true, min: 1, max: 180, step: 1, unit: "minutes", hint: "Wall-clock timeout for a dynamic verification run." },
  { key: "android_runner_pool_size", label: "Android runner pool", group: "android", type: "number", integer: true, min: 1, max: 20, step: 1, unit: "runners", hint: "Maximum managed per-review Android runner containers." },
  { key: "android_warm_pool_size", label: "Warm pool size", group: "android", type: "number", integer: true, min: 0, max: 1, step: 1, unit: "runners", hint: "Prebooted Android runner slot kept ready (shared golden volume supports 1)." },
  { key: "android_cpus", label: "Android runner CPU", group: "android", type: "number", min: 0.25, max: 64, step: 0.25, unit: "cores", hint: "Docker CPU allocation for each per-review Android runner." },
  { key: "android_mem_mb", label: "Android runner memory", group: "android", type: "number", integer: true, min: 4096, max: 65536, step: 512, unit: "MB", hint: "Docker memory limit for each per-review Android runner." },
  { key: "android_emulator_cores", label: "Emulator CPU cores", group: "android", type: "number", integer: true, min: 1, max: 8, step: 1, unit: "cores", hint: "Guest vCPUs passed to the Android emulator (clamped to host CPUs)." },
  { key: "android_emulator_memory_mb", label: "Emulator guest memory", group: "android", type: "number", integer: true, min: 1024, max: 4096, step: 256, unit: "MB", hint: "Guest RAM for the Android emulator." },
  { key: "android_runner_idle_minutes", label: "Runner idle timeout", group: "android", type: "number", integer: true, min: 1, max: 720, step: 1, unit: "minutes", hint: "Idle time before unused Android runners are retired." },
  { key: "playground_max_devices", label: "Playground max devices", group: "playground", type: "number", integer: true, min: 1, max: 20, step: 1, unit: "devices", hint: "Maximum number of active Playground devices." },
  { key: "playground_per_user_quota", label: "Per-user device quota", group: "playground", type: "number", integer: true, min: 0, max: 20, step: 1, unit: "devices", hint: "0 means the global max applies without a per-user cap." },
  { key: "playground_cpus", label: "Playground CPU", group: "playground", type: "number", min: 0.25, max: 64, step: 0.25, unit: "cores", hint: "Docker CPU allocation for each Playground device." },
  { key: "playground_memory_mb", label: "Playground memory", group: "playground", type: "number", integer: true, min: 512, max: 65536, step: 256, unit: "MB", hint: "Docker memory limit for each Playground device." },
  { key: "playground_idle_minutes", label: "Playground idle stop", group: "playground", type: "number", integer: true, min: 1, max: 1440, step: 1, unit: "minutes", hint: "Idle time before an unused Playground device is stopped." },
  { key: "playground_ttl_minutes", label: "Playground TTL", group: "playground", type: "number", integer: true, min: 5, max: 10080, step: 5, unit: "minutes", hint: "Lifetime of a Playground session before expiry." },
];

const FIELD_BY_KEY = new Map(RESOURCE_FIELDS.map((field) => [field.key, field]));

function parseMemoryMb(value, fallbackBytes) {
  const text = String(value || "").trim().toLowerCase();
  const match = text.match(/^(\d+(?:\.\d+)?)\s*([kmgt]?)$/);
  if (!match) return Math.max(1, Math.round(Number(fallbackBytes || 0) / MB));
  const amount = Number(match[1]);
  const unit = { k: 1024, m: MB, g: 1024 ** 3, t: 1024 ** 4 }[match[2]] || 1;
  return Math.max(1, Math.round((amount * unit) / MB));
}

export function resourceDefaults() {
  return {
    review_concurrency: config.reviewConcurrency,
    review_light_concurrency: config.reviewLightConcurrency,
    scan_cpus: config.scanCpus,
    scan_memory_mb: Math.round(config.scanMemoryBytes / MB),
    apk_scan_cpus: config.apkScanCpus,
    apk_scan_memory_mb: Math.round(config.apkScanMemoryBytes / MB),
    scan_pids: config.scanPids,
    scan_network: config.scanNetwork || "",
    dynamic_concurrency: config.dynamicConcurrency,
    dynamic_timeout_minutes: Math.max(1, Math.round(config.dynamicTimeoutMs / 60000)),
    android_runner_pool_size: config.androidRunnerPoolSize,
    android_warm_pool_size: config.androidWarmPoolSize,
    android_cpus: config.androidCpus,
    android_mem_mb: parseMemoryMb(config.androidMemLimit, 7168 * MB),
    android_emulator_cores: config.androidEmulatorCores,
    android_emulator_memory_mb: config.androidEmulatorMemoryMb,
    android_runner_idle_minutes: Math.max(1, Math.round(config.androidRunnerIdleContainerMs / 60000)),
    playground_max_devices: config.playgroundMaxDevices,
    playground_per_user_quota: config.playgroundPerUserQuota,
    playground_cpus: config.playgroundCpus,
    playground_memory_mb: Math.round(config.playgroundMemoryBytes / MB),
    playground_idle_minutes: Math.max(1, Math.round(config.playgroundIdleStopMs / 60000)),
    playground_ttl_minutes: Math.max(1, Math.round(config.playgroundTtlMs / 60000)),
  };
}

const PRESET_VALUES = {
  low: {
    review_concurrency: 1,
    review_light_concurrency: 1,
    scan_cpus: 1,
    scan_memory_mb: 2048,
    apk_scan_cpus: 2,
    apk_scan_memory_mb: 3072,
    scan_pids: 256,
    dynamic_concurrency: 1,
    dynamic_timeout_minutes: 15,
    android_runner_pool_size: 1,
    android_warm_pool_size: 0,
    android_cpus: 1,
    android_mem_mb: 4096,
    android_emulator_cores: 1,
    android_emulator_memory_mb: 2048,
    android_runner_idle_minutes: 30,
    playground_max_devices: 2,
    playground_per_user_quota: 0,
    playground_cpus: 1,
    playground_memory_mb: 2048,
    playground_idle_minutes: 10,
    playground_ttl_minutes: 60,
  },
  balanced: {
    review_concurrency: 1,
    review_light_concurrency: 1,
    scan_cpus: 2,
    scan_memory_mb: 2048,
    apk_scan_cpus: 2,
    apk_scan_memory_mb: 4096,
    scan_pids: 512,
    dynamic_concurrency: 1,
    dynamic_timeout_minutes: 20,
    android_runner_pool_size: 1,
    android_warm_pool_size: 0,
    android_cpus: 2,
    android_mem_mb: 5120,
    android_emulator_cores: 2,
    android_emulator_memory_mb: 2048,
    android_runner_idle_minutes: 15,
    playground_max_devices: 1,
    playground_per_user_quota: 0,
    playground_cpus: 1,
    playground_memory_mb: 2048,
    playground_idle_minutes: 5,
    playground_ttl_minutes: 30,
  },
  high: {
    review_concurrency: 2,
    review_light_concurrency: 4,
    scan_cpus: 4,
    scan_memory_mb: 8192,
    apk_scan_cpus: 6,
    apk_scan_memory_mb: 10240,
    scan_pids: 1024,
    dynamic_concurrency: 2,
    dynamic_timeout_minutes: 30,
    android_runner_pool_size: 4,
    android_warm_pool_size: 1,
    android_cpus: 4,
    android_mem_mb: 12288,
    android_emulator_cores: 4,
    android_emulator_memory_mb: 2048,
    android_runner_idle_minutes: 60,
    playground_max_devices: 10,
    playground_per_user_quota: 2,
    playground_cpus: 4,
    playground_memory_mb: 4096,
    playground_idle_minutes: 15,
    playground_ttl_minutes: 240,
  },
};

export const RESOURCE_PRESETS = [
  { id: "low", label: "Low", description: "Conservative limits for small hosts or parallel non-HelioScan workloads." },
  { id: "balanced", label: "Balanced", description: "Default resource profile for a typical 16 GB single-host deployment." },
  { id: "high", label: "High", description: "More concurrent scans and larger containers for dedicated hosts." },
];

export function resourcePresetCatalog() {
  return RESOURCE_PRESETS.map((preset) => ({ ...preset, values: { ...PRESET_VALUES[preset.id] } }));
}

export function resourcePresetById(id) {
  const key = String(id || "").trim().toLowerCase();
  if (!key || key === "custom") return null;
  const preset = RESOURCE_PRESETS.find((item) => item.id === key);
  return preset ? { ...preset, values: { ...PRESET_VALUES[key] } } : null;
}

export function resourceFieldCatalog() {
  const defaults = resourceDefaults();
  return RESOURCE_FIELDS.map((field) => ({
    ...field,
    env_default: defaults[field.key],
  }));
}

function validateResourceValue(field, raw, strict) {
  if (field.type === "text") {
    const value = String(raw ?? "").trim().slice(0, field.max || 100);
    if (value && !/^[A-Za-z0-9_.-]+$/.test(value)) {
      if (strict) {
        throw Object.assign(new Error(`${field.label} may only contain letters, numbers, dots, dashes, and underscores.`), { status: 400 });
      }
      return undefined;
    }
    return value;
  }
  const value = Number(raw);
  if (!Number.isFinite(value)) {
    if (strict) throw Object.assign(new Error(`${field.label} must be a number.`), { status: 400 });
    return undefined;
  }
  const normalized = field.integer ? Math.round(value) : Math.round(value * 100) / 100;
  if (field.integer && Math.abs(value - normalized) > 1e-9) {
    if (strict) throw Object.assign(new Error(`${field.label} must be a whole number.`), { status: 400 });
    return undefined;
  }
  if (normalized < field.min || normalized > field.max) {
    if (strict) {
      throw Object.assign(new Error(`${field.label} must be between ${field.min} and ${field.max}${field.unit ? ` ${field.unit}` : ""}.`), { status: 400 });
    }
    return undefined;
  }
  return normalized;
}

export function sanitizeResourceOverrides(value, { strict = false } = {}) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    if (strict && value != null) throw Object.assign(new Error("Resource settings must be an object."), { status: 400 });
    return {};
  }
  const result = {};
  for (const field of RESOURCE_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(value, field.key)) continue;
    const raw = value[field.key];
    if (raw === null || raw === undefined || raw === "") continue;
    const normalized = validateResourceValue(field, raw, strict);
    if (normalized !== undefined) result[field.key] = normalized;
  }
  return result;
}

export function mergeResourceOverrides(current = {}, patch = {}, { strict = true } = {}) {
  const next = sanitizeResourceOverrides(current, { strict: false });
  if (patch == null) return next;
  if (typeof patch !== "object" || Array.isArray(patch)) {
    if (strict) throw Object.assign(new Error("Resource settings must be an object."), { status: 400 });
    return next;
  }
  for (const field of RESOURCE_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(patch, field.key)) continue;
    const raw = patch[field.key];
    if (raw === null || raw === undefined || raw === "") {
      delete next[field.key];
      continue;
    }
    const normalized = validateResourceValue(field, raw, strict);
    if (normalized !== undefined) next[field.key] = normalized;
  }
  return next;
}

export function clampResourceOverridesToHost(values = {}, host = null) {
  if (!values || typeof values !== "object" || Array.isArray(values) || !host) return values;
  const out = { ...values };
  const maxCpus = Number(host.cpus);
  if (Number.isFinite(maxCpus) && maxCpus > 0) {
    for (const key of ["scan_cpus", "apk_scan_cpus", "android_cpus", "playground_cpus"]) {
      if (!Object.prototype.hasOwnProperty.call(out, key)) continue;
      const value = Number(out[key]);
      if (Number.isFinite(value) && value > maxCpus) out[key] = Math.round(maxCpus * 100) / 100;
    }
  }
  const maxMemory = Number(host.memory_mb);
  if (Number.isFinite(maxMemory) && maxMemory > 0) {
    const cap = Math.max(256, Math.floor(maxMemory * 0.75));
    for (const key of ["scan_memory_mb", "apk_scan_memory_mb", "android_mem_mb", "playground_memory_mb"]) {
      if (!Object.prototype.hasOwnProperty.call(out, key)) continue;
      const value = Number(out[key]);
      if (Number.isFinite(value) && value > cap) out[key] = cap;
    }
  }
  return out;
}

export function effectiveResources(overrides = {}) {
  const defaults = resourceDefaults();
  const cleaned = sanitizeResourceOverrides(overrides, { strict: false });
  const effective = { ...defaults };
  for (const [key, value] of Object.entries(cleaned)) effective[key] = value;
  return effective;
}

export function resourceSources(overrides = {}) {
  const cleaned = sanitizeResourceOverrides(overrides, { strict: false });
  return Object.fromEntries(RESOURCE_FIELDS.map((field) => [
    field.key,
    Object.prototype.hasOwnProperty.call(cleaned, field.key) ? "override" : "env",
  ]));
}

export { MB as RESOURCE_MB };
