export const ANDROID_SCAN_CONFIG_PREFIX = "helioscan.androidScanConfig";

export function androidScanConfigStorageKey(reviewId) {
  return `${ANDROID_SCAN_CONFIG_PREFIX}:${String(reviewId || "")}`;
}

export function normalizeAndroidScanConfig(raw, options = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const {
    validModuleIds = [],
    validDeviceModes = [],
    validApiLevels = [],
  } = options || {};
  const modules = new Set(Array.isArray(validModuleIds) ? validModuleIds : []);
  const devices = new Set(Array.isArray(validDeviceModes) ? validDeviceModes : []);
  const apiLevels = new Set((Array.isArray(validApiLevels) ? validApiLevels : []).map(Number));
  const result = {};
  if (Array.isArray(raw.modules)) {
    const known = modules.size ? modules : new Set(raw.modules);
    result.modules = [...new Set(raw.modules.filter((id) => typeof id === "string" && known.has(id)))];
  }
  if (typeof raw.allow_state_changing === "boolean") {
    result.allow_state_changing = raw.allow_state_changing;
  }
  if (typeof raw.deep_ui_discovery === "boolean") {
    result.deep_ui_discovery = raw.deep_ui_discovery;
  }
  if (devices.size ? devices.has(raw.device_mode) : ["emulator", "playstore", "external"].includes(raw.device_mode)) {
    result.device_mode = raw.device_mode;
  }
  const apiLevel = Number(raw.api_level);
  if (apiLevels.size ? apiLevels.has(apiLevel) : Number.isFinite(apiLevel) && apiLevel > 0) {
    result.api_level = apiLevel;
  }
  if (Array.isArray(raw.credential_account_ids)) {
    result.credential_account_ids = [...new Set(
      raw.credential_account_ids.filter((id) => typeof id === "string" && /^[A-Za-z0-9_-]{1,80}$/.test(id)),
    )].slice(0, 2);
  }
  return Object.keys(result).length ? result : null;
}

export function readAndroidScanConfig(reviewId, options = {}, storage = globalThis.localStorage) {
  if (!reviewId || !storage) return null;
  try {
    const raw = JSON.parse(storage.getItem(androidScanConfigStorageKey(reviewId)) || "null");
    return normalizeAndroidScanConfig(raw, options);
  } catch {
    return null;
  }
}

export function writeAndroidScanConfig(reviewId, patch, options = {}, storage = globalThis.localStorage) {
  if (!reviewId || !storage) return null;
  try {
    const previous = readAndroidScanConfig(reviewId, options, storage) || {};
    const merged = normalizeAndroidScanConfig({
      ...previous,
      ...(patch && typeof patch === "object" ? patch : {}),
    }, options);
    if (!merged) return null;
    const stored = { ...merged, updated_at: new Date().toISOString() };
    storage.setItem(androidScanConfigStorageKey(reviewId), JSON.stringify(stored));
    return stored;
  } catch {
    return null;
  }
}
