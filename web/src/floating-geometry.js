/**
 * Pure helpers for floating device window geometry persistence.
 */

export function floatingDeviceDefaultSize(viewport = typeof window !== "undefined" ? window : { innerWidth: 1280, innerHeight: 800 }) {
  const width = Math.min(1680, Math.max(360, viewport.innerWidth - 120));
  const height = Math.min(940, Math.max(320, viewport.innerHeight - 120));
  return { width, height };
}

export function floatingDeviceDefaultPosition(index = 0, { minimized = false } = {}, viewport = typeof window !== "undefined" ? window : { innerWidth: 1280, innerHeight: 800 }) {
  const { width, height } = minimized ? { width: 360, height: 38 } : floatingDeviceDefaultSize(viewport);
  return {
    x: Math.max(12, Math.round((viewport.innerWidth - width) / 2) + index * 24),
    y: Math.max(12, Math.round((viewport.innerHeight - height) / 2) + index * 32),
  };
}

export function clampFloatingGeometry(raw, index = 0, viewport = typeof window !== "undefined" ? window : { innerWidth: 1280, innerHeight: 800 }) {
  const defaults = {
    ...floatingDeviceDefaultPosition(index, { minimized: false }, viewport),
    ...floatingDeviceDefaultSize(viewport),
    minimized: false,
    maximized: false,
    userMoved: false,
  };
  if (!raw || typeof raw !== "object") return defaults;

  const width = Number.isFinite(Number(raw.width))
    ? Math.min(1920, Math.max(360, Math.round(Number(raw.width))))
    : defaults.width;
  const height = Number.isFinite(Number(raw.height))
    ? Math.min(1040, Math.max(300, Math.round(Number(raw.height))))
    : defaults.height;
  const x = Number.isFinite(Number(raw.x))
    ? Math.max(0, Math.min(viewport.innerWidth - 240, Math.round(Number(raw.x))))
    : defaults.x;
  const y = Number.isFinite(Number(raw.y))
    ? Math.max(0, Math.min(viewport.innerHeight - 48, Math.round(Number(raw.y))))
    : defaults.y;

  return {
    x,
    y,
    width,
    height,
    minimized: Boolean(raw.minimized),
    maximized: Boolean(raw.maximized),
    userMoved: Boolean(raw.userMoved),
  };
}

export function readFloatingGeometry(storageId, index = 0, storage = typeof localStorage !== "undefined" ? localStorage : null, viewport = typeof window !== "undefined" ? window : { innerWidth: 1280, innerHeight: 800 }) {
  if (!storageId || !storage) {
    return clampFloatingGeometry(null, index, viewport);
  }
  try {
    const raw = JSON.parse(storage.getItem(storageId) || "null");
    return clampFloatingGeometry(raw, index, viewport);
  } catch {
    return clampFloatingGeometry(null, index, viewport);
  }
}

export function cycleThemePreference(current) {
  return current === "light" ? "dark" : "light";
}
