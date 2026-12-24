export function resourceInitialValues(settings = {}) {
  const fields = Array.isArray(settings.resource_fields) ? settings.resource_fields : [];
  const values = {};
  for (const field of fields) {
    const source = settings.resources?.[field.key];
    values[field.key] = source !== undefined && source !== null ? source : field.env_default ?? "";
  }
  return values;
}

export function applyResourcePreset(settings = {}, presetId = "", current = {}) {
  const preset = (Array.isArray(settings.resource_presets) ? settings.resource_presets : [])
    .find((item) => item.id === presetId);
  if (!preset) return { ...current };
  const next = { ...current };
  const fields = Array.isArray(settings.resource_fields) ? settings.resource_fields : [];
  for (const field of fields) {
    if (Object.prototype.hasOwnProperty.call(preset.values || {}, field.key)) {
      next[field.key] = preset.values[field.key];
    } else if (!Object.prototype.hasOwnProperty.call(next, field.key)) {
      next[field.key] = field.env_default ?? "";
    }
  }
  return next;
}

export function validateResourceForm(fields = [], values = {}) {
  const errors = {};
  for (const field of fields) {
    const raw = values[field.key];
    if (field.type === "text") {
      const text = String(raw ?? "").trim();
      if (text && !/^[A-Za-z0-9_.-]+$/.test(text)) {
        errors[field.key] = `${field.label} may only contain letters, numbers, dots, dashes, and underscores.`;
      }
      continue;
    }
    if (raw === "" || raw === null || raw === undefined) {
      errors[field.key] = `${field.label} is required.`;
      continue;
    }
    const value = Number(raw);
    if (!Number.isFinite(value)) {
      errors[field.key] = `${field.label} must be a number.`;
      continue;
    }
    if (field.integer && !Number.isInteger(value)) {
      errors[field.key] = `${field.label} must be a whole number.`;
      continue;
    }
    if (value < field.min || value > field.max) {
      errors[field.key] = `${field.label} must be between ${field.min} and ${field.max}${field.unit ? ` ${field.unit}` : ""}.`;
    }
  }
  return errors;
}

export function resourceSavePayload(fields = [], values = {}, presetId = "") {
  if (!presetId) {
    return { resources: null, resource_preset: null };
  }
  const resources = {};
  for (const field of fields) {
    const raw = values[field.key];
    if (field.type === "text") {
      const text = String(raw ?? "").trim();
      if (text) resources[field.key] = text;
    } else {
      const value = Number(raw);
      if (Number.isFinite(value)) resources[field.key] = value;
    }
  }
  return {
    resources,
    resource_preset: ["low", "balanced", "high"].includes(presetId) ? presetId : "custom",
  };
}

export function resourceFieldSource(field, values = {}, settings = {}) {
  const configured = settings.resource_sources?.[field.key] === "override";
  const current = values?.[field.key];
  const envDefault = field.env_default;
  const changed = current !== undefined && String(current) !== String(envDefault ?? "");
  return configured || changed ? "override" : "env";
}
