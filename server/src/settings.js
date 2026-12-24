import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { databaseEnabled, initDatabase, readStateSync, writeStateSync } from "./db/index.js";
import { clearLlmSecret, readLlmSecret, writeLlmSecret } from "./llm-secret.js";
import { DEFAULT_SCAN_SPEED, scanSpeedCatalog } from "./scan-speed.js";
import { isInternalHost } from "./net/private-host.js";
import { brokerBootstrap, brokerEnabled } from "./broker-client.js";
import {
  effectiveResources,
  mergeResourceOverrides,
  resourceDefaults,
  resourcePresetById,
  resourceSources,
  sanitizeResourceOverrides,
} from "./resource-settings.js";

const SETTINGS_FILE = path.join(config.dataDir, "settings.json");
const REVIEW_MODES = new Set(["opencode", "deterministic"]);
const LLM_PROVIDERS = new Set(["opencode", "xai", "openai", "ollama", "none"]);
const MODEL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,199}$/;
const COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;
const LOGO_PATTERN = /^(?:https?:\/\/\S+|\/[A-Za-z0-9][A-Za-z0-9._/-]*|data:image\/(?:png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+)$/i;
const MAX_LOGO_LENGTH = 400000;
const DEFAULT_BRANDING = {
  brand_name: "Helio Scan",
  tagline: "AI Powered Mobile Analysis",
  logo_url: "/logo.png",
  primary_color: "#0b6bcb",
  accent_color: "#1f8a4c",
};

if (databaseEnabled()) initDatabase();

function cleanText(value, max) {
  return String(value ?? "").trim().slice(0, max);
}

function cleanColor(value, fallback) {
  const candidate = String(value || "").trim();
  return COLOR_PATTERN.test(candidate) ? candidate.toLowerCase() : fallback;
}

function cleanLogo(value) {
  const candidate = String(value || "").trim();
  if (!candidate || candidate.length > MAX_LOGO_LENGTH) return "";
  return LOGO_PATTERN.test(candidate) ? candidate : "";
}

function brandingFrom(stored) {
  return {
    brand_name: cleanText(stored.brand_name, 60) || DEFAULT_BRANDING.brand_name,
    tagline: stored.tagline == null ? DEFAULT_BRANDING.tagline : cleanText(stored.tagline, 120),
    logo_url: stored.logo_url == null ? DEFAULT_BRANDING.logo_url : cleanLogo(stored.logo_url),
    primary_color: cleanColor(stored.primary_color, DEFAULT_BRANDING.primary_color),
    accent_color: cleanColor(stored.accent_color, DEFAULT_BRANDING.accent_color),
  };
}

function readStored() {
  if (databaseEnabled()) {
    const stored = readStateSync("settings");
    return stored && typeof stored === "object" && !Array.isArray(stored) ? stored : {};
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

const CONFIG_PROVIDERS = ["opencode", "xai", "openai", "ollama"];

function emptyProviderConfig() {
  return {
    opencode: { model: "" },
    xai: { model: "", base_url: "" },
    openai: { model: "", base_url: "" },
    ollama: { model: "", base_url: "" },
  };
}

function sanitizeProviderConfig(value, stored = {}) {
  const next = emptyProviderConfig();
  const source = value && typeof value === "object" ? value : null;
  if (source) {
    for (const provider of CONFIG_PROVIDERS) {
      const item = source[provider] && typeof source[provider] === "object" ? source[provider] : {};
      next[provider].model = cleanText(item.model, 200);
      if (provider !== "opencode") next[provider].base_url = cleanText(item.base_url, 300);
    }
    return next;
  }
  const legacy = LLM_PROVIDERS.has(stored.llm_provider) ? stored.llm_provider : "";
  if (legacy === "opencode") next.opencode.model = cleanText(stored.default_model, 200);
  if (legacy === "xai" || legacy === "openai" || legacy === "ollama") {
    next[legacy].model = cleanText(stored.llm_model, 200);
    next[legacy].base_url = cleanText(stored.llm_base_url, 300);
  }
  return next;
}

function checkedBaseUrl(value, provider) {
  const text = cleanText(value, 300);
  if (!text) return "";
  if (!/^https?:\/\//i.test(text)) {
    throw Object.assign(new Error("Base URL must start with http:// or https://."), { status: 400 });
  }
  let parsed;
  try { parsed = new URL(text); } catch {
    throw Object.assign(new Error("Base URL is not a valid URL."), { status: 400 });
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  if (provider === "ollama") {
    if (["metadata.google.internal", "metadata", "instance-data", "169.254.169.254", "100.100.100.200"].includes(host)) {
      throw Object.assign(new Error("Ollama base URL cannot point at a cloud metadata or link-local host."), { status: 400 });
    }
    return text;
  }
  if (isInternalHost(host)) {
    throw Object.assign(new Error("Base URL cannot point at a private, loopback, link-local, or internal host for this provider."), { status: 400 });
  }
  return text;
}

const MODEL_OWNER_PREFIXES = [
  ["opencode-go/", "opencode"],
  ["opencode/", "opencode"],
  ["xai/", "xai"],
  ["openai/", "openai"],
  ["ollama/", "ollama"],
];

export function providerModelAllowed(provider, id) {
  const value = String(id || "").trim().toLowerCase();
  if (!value) return false;
  const owner = MODEL_OWNER_PREFIXES.find(([prefix]) => value.startsWith(prefix))?.[1] || null;
  if (provider === "opencode") return value.includes("/") && (!owner || owner === "opencode");
  return !owner || owner === provider;
}

function sanitizeProviderModels(value) {
  const providers = ["opencode", "xai", "openai", "ollama"];
  const result = {};
  for (const provider of providers) {
    const list = Array.isArray(value?.[provider]) ? value[provider] : [];
    const seen = new Set();
    result[provider] = list.slice(0, 500).map((item) => {
      const id = cleanText(typeof item === "string" ? item : item?.id, 200);
      if (!id || seen.has(id) || !providerModelAllowed(provider, id)) return null;
      seen.add(id);
      const name = cleanText(typeof item === "string" ? item : item?.name, 200) || id;
      return { id, name, provider };
    }).filter(Boolean);
  }
  return result;
}

function sanitize(stored) {
  const model = typeof stored.default_model === "string" ? stored.default_model.trim() : "";
  const mode = typeof stored.default_review_mode === "string" ? stored.default_review_mode : "";
  const hasStoredResourceOverrides = stored.resource_overrides != null;
  let resourceOverrides = sanitizeResourceOverrides(
    hasStoredResourceOverrides ? stored.resource_overrides : stored.resources,
    { strict: false },
  );
  if (!hasStoredResourceOverrides && !Object.prototype.hasOwnProperty.call(resourceOverrides, "playground_max_devices")) {
    const legacyQuota = Number(stored.playground_max_devices);
    if (Number.isInteger(legacyQuota) && legacyQuota >= 1 && legacyQuota <= 20 && legacyQuota !== config.playgroundMaxDevices) {
      resourceOverrides = { ...resourceOverrides, playground_max_devices: legacyQuota };
    }
  }
  const resources = effectiveResources(resourceOverrides);
  const storedPreset = typeof stored.resource_preset === "string" ? stored.resource_preset.trim().toLowerCase() : "";
  const resourcePreset = storedPreset && storedPreset !== "custom"
    ? (resourcePresetById(storedPreset) ? storedPreset : null)
    : storedPreset === "custom" ? "custom" : (Object.keys(resourceOverrides).length ? "custom" : null);
  return {
    default_model: model && MODEL_PATTERN.test(model) ? model : "",
    default_review_mode: REVIEW_MODES.has(mode) ? mode : "",
    llm_provider: LLM_PROVIDERS.has(stored.llm_provider) ? stored.llm_provider : "",
    llm_model: cleanText(stored.llm_model, 120),
    llm_base_url: cleanText(stored.llm_base_url, 300),
    provider_models: sanitizeProviderModels(stored.provider_models),
    provider_config: sanitizeProviderConfig(stored.provider_config, stored),
    ollama_agent_loop: typeof stored.ollama_agent_loop === "boolean" ? stored.ollama_agent_loop : null,
    agent_max_steps: Number.isInteger(Number(stored.agent_max_steps))
      ? Math.min(100, Math.max(0, Number(stored.agent_max_steps)))
      : null,
    ollama_timeout_seconds: Number.isInteger(Number(stored.ollama_timeout_seconds)) && Number(stored.ollama_timeout_seconds) >= 30
      ? Math.min(3600, Number(stored.ollama_timeout_seconds))
      : null,
    playground_max_devices: resources.playground_max_devices,
    playground_per_user_quota: resources.playground_per_user_quota,
    resources,
    resource_overrides: resourceOverrides,
    resource_defaults: resourceDefaults(),
    resource_sources: resourceSources(resourceOverrides),
    resource_preset: resourcePreset,
    external_adb_server: cleanText(stored.external_adb_server, 200),
    external_serial: cleanText(stored.external_serial, 200),
    ...brandingFrom(stored),
    updated_at: typeof stored.updated_at === "string" ? stored.updated_at : null,
    updated_by: typeof stored.updated_by === "string" ? stored.updated_by : null,
  };
}

function inferProviderForModel(provider, model, providerModels) {
  if (provider || !model) return provider;
  for (const [name, list] of Object.entries(providerModels || {})) {
    if (name === "opencode") continue;
    if (Array.isArray(list) && list.some((entry) => entry.id === model)) return name;
  }
  return provider;
}

export function getGlobalSettings() {
  if (brokerEnabled()) {
    const snapshot = brokerBootstrap()?.settings;
    return snapshot && typeof snapshot === "object" ? { ...snapshot } : {};
  }
  const stored = sanitize(readStored());
  // Older saves could store a provider-specific model while leaving the
  // provider on "from .env", which made the UI fall back to the OpenCode model.
  const llmProvider = inferProviderForModel(stored.llm_provider, stored.llm_model, stored.provider_models);
  // The platform default used by a new review must be the same provider/model
  // pair the global review defaults will execute. effective_model only
  // describes the OpenCode slot; it must not leak into a non-OpenCode
  // provider's "inherit platform default" label.
  const platformProvider = String(llmProvider || config.llmProvider || "opencode").toLowerCase();
  const platformProviderModels = Array.isArray(stored.provider_models?.[platformProvider])
    ? stored.provider_models[platformProvider]
    : [];
  const platformProviderFallback = platformProvider === "xai"
    ? config.xaiModel
    : platformProvider === "openai"
      ? config.openaiModel
      : platformProvider === "ollama"
        ? config.ollamaModel
        : config.opencodeModel;
  const platformModel = platformProvider === "opencode"
    ? (stored.default_model || config.opencodeModel || "")
    : (stored.llm_model || platformProviderModels[0]?.id || platformProviderFallback || "");
  return {
    ...stored,
    llm_provider: llmProvider,
    platform_default_provider: platformProvider,
    platform_default_model: platformModel,
    effective_model: stored.default_model || config.opencodeModel || "",
    effective_review_mode: stored.default_review_mode || config.reviewMode,
    env_model: config.opencodeModel || "",
    env_review_mode: config.reviewMode,
    llm_api_key_set: Boolean(readLlmSecret(llmProvider || config.llmProvider) || config.xaiApiKey || config.openaiApiKey),
    llm_keys: {
      opencode: providerKeyStatus("opencode"),
      xai: providerKeyStatus("xai"),
      openai: providerKeyStatus("openai"),
      ollama: { stored: false, environment: false, configured: false },
    },
    env_llm_provider: config.llmProvider,
    xai_model: config.xaiModel,
    openai_model: config.openaiModel,
    ollama_model: config.ollamaModel,
    env_ollama_agent_loop: config.ollamaAgentLoop,
    effective_ollama_agent_loop: typeof stored.ollama_agent_loop === "boolean" ? stored.ollama_agent_loop : config.ollamaAgentLoop,
    env_agent_max_steps: config.agentMaxSteps,
    effective_agent_max_steps: Number.isInteger(stored.agent_max_steps) ? stored.agent_max_steps : config.agentMaxSteps,
    env_ollama_timeout_seconds: Math.round(config.ollamaTimeoutMs / 1000),
    effective_ollama_timeout_seconds: Number.isInteger(stored.ollama_timeout_seconds)
      ? stored.ollama_timeout_seconds
      : Math.round(config.ollamaTimeoutMs / 1000),
    agent: config.opencodeAgent,
    allowed_review_modes: [...REVIEW_MODES],
    default_scan_speed: DEFAULT_SCAN_SPEED,
    scan_speeds: scanSpeedCatalog(),
    playground_max_devices_env: config.playgroundMaxDevices,
  };
}

export function resolveModel() {
  return getGlobalSettings().effective_model || "";
}

export function getResourceSettings() {
  return getGlobalSettings().resources;
}

export function resolveReviewMode() {
  return getGlobalSettings().effective_review_mode || "deterministic";
}

export function resolveOllamaAgentLoop() {
  const settings = getGlobalSettings();
  return typeof settings.ollama_agent_loop === "boolean" ? settings.ollama_agent_loop : config.ollamaAgentLoop;
}

export function resolveAgentMaxSteps() {
  const settings = getGlobalSettings();
  return Number.isInteger(storedStep(settings.agent_max_steps)) ? settings.agent_max_steps : config.agentMaxSteps;
}

// Return an operator override only when it is explicitly non-zero. Zero means
// "use the scan-depth default", not "unlimited".
export function resolveAgentMaxStepsOverride() {
  const settings = getGlobalSettings();
  const stored = storedStep(settings.agent_max_steps);
  if (Number.isInteger(stored) && stored > 0) return stored;
  const env = Number(config.agentMaxSteps);
  return Number.isInteger(env) && env > 0 ? env : null;
}

export function resolveOllamaTimeoutMs() {
  const settings = getGlobalSettings();
  return Number.isInteger(settings.ollama_timeout_seconds)
    ? settings.ollama_timeout_seconds * 1000
    : config.ollamaTimeoutMs;
}

function storedStep(value) {
  return Number.isInteger(value) ? value : null;
}

function providerKeyStatus(provider) {
  const stored = Boolean(readLlmSecret(provider));
  const environment = provider === "opencode"
    ? Boolean(String(process.env.OPENCODE_API_KEY || "").trim())
    : provider === "xai"
      ? Boolean(config.xaiApiKey)
      : provider === "openai"
        ? Boolean(config.openaiApiKey)
        : false;
  return { stored, environment, configured: stored || environment };
}

export function getPublicBranding() {
  return brandingFrom(readStored());
}

export function updateGlobalSettings(patch = {}, actorId = null) {
  const next = sanitize(readStored());

  if (Object.prototype.hasOwnProperty.call(patch, "default_model")) {
    const value = String(patch.default_model ?? "").trim();
    if (value && !MODEL_PATTERN.test(value)) {
      throw Object.assign(new Error("Model must look like provider/model, for example opencode-go/deepseek-v4.1-flash."), { status: 400 });
    }
    next.default_model = value;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "playground_max_devices")) {
    const value = Number(patch.playground_max_devices);
    if (!Number.isInteger(value) || value < 1 || value > 20) {
      throw Object.assign(new Error("Android device quota must be a whole number from 1 to 20."), { status: 400 });
    }
    next.playground_max_devices = value;
    next.resource_overrides = { ...(next.resource_overrides || {}), playground_max_devices: value };
    if (!next.resource_preset) next.resource_preset = "custom";
  }

  if (Object.prototype.hasOwnProperty.call(patch, "resources")) {
    if (patch.resources === null) {
      next.resource_overrides = {};
    } else {
      next.resource_overrides = mergeResourceOverrides({}, patch.resources, { strict: true });
    }
    next.resource_preset = Object.prototype.hasOwnProperty.call(patch, "resource_preset") ? next.resource_preset : "custom";
  }
  if (Object.prototype.hasOwnProperty.call(patch, "resource_preset")) {
    const raw = patch.resource_preset == null ? "" : String(patch.resource_preset).trim().toLowerCase();
    if (!raw) {
      next.resource_preset = null;
      if (!Object.prototype.hasOwnProperty.call(patch, "resources")) next.resource_overrides = {};
    } else if (raw === "custom") {
      next.resource_preset = "custom";
    } else {
      const preset = resourcePresetById(raw);
      if (!preset) {
        throw Object.assign(new Error(`Unknown resource preset "${raw}". Choose low, balanced, high, or custom.`), { status: 400 });
      }
      next.resource_preset = preset.id;
      if (!Object.prototype.hasOwnProperty.call(patch, "resources")) {
        next.resource_overrides = { ...preset.values };
      }
    }
  }
  next.resource_overrides = sanitizeResourceOverrides(next.resource_overrides || {}, { strict: false });
  next.resources = effectiveResources(next.resource_overrides);
  next.resource_defaults = resourceDefaults();
  next.resource_sources = resourceSources(next.resource_overrides);
  next.playground_max_devices = next.resources.playground_max_devices;
  next.playground_per_user_quota = next.resources.playground_per_user_quota;
  if (!next.resource_preset && Object.keys(next.resource_overrides).length) next.resource_preset = "custom";

  if (Object.prototype.hasOwnProperty.call(patch, "external_adb_server")) {
    let value = cleanText(patch.external_adb_server, 200);
    if (value && !value.includes(":")) value = `${value}:5037`;
    if (value) {
      const match = value.match(/^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+):(\d{1,5})$/);
      const port = match ? Number(match[1]) : 0;
      if (!match || port < 1 || port > 65535) {
        throw Object.assign(new Error("Host ADB address must be a host and port, for example host.docker.internal:5037."), { status: 400 });
      }
    }
    next.external_adb_server = value;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "external_serial")) {
    const value = cleanText(patch.external_serial, 200);
    if (value && !/^[A-Za-z0-9._:-]+$/.test(value)) {
      throw Object.assign(new Error("External device serial contains invalid characters."), { status: 400 });
    }
    next.external_serial = value;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "ollama_agent_loop")) {
    if (typeof patch.ollama_agent_loop !== "boolean") {
      throw Object.assign(new Error("Ollama agent tool loop must be true or false."), { status: 400 });
    }
    next.ollama_agent_loop = patch.ollama_agent_loop;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "agent_max_steps")) {
    const value = Number(patch.agent_max_steps);
    if (!Number.isInteger(value) || value < 0 || value > 100) {
      throw Object.assign(new Error("Agent step cap must be a whole number from 0 to 100."), { status: 400 });
    }
    next.agent_max_steps = value;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "ollama_timeout_seconds")) {
    const value = Number(patch.ollama_timeout_seconds);
    if (!Number.isInteger(value) || value < 30 || value > 3600) {
      throw Object.assign(new Error("Ollama request timeout must be a whole number of seconds from 30 to 3600."), { status: 400 });
    }
    next.ollama_timeout_seconds = value;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "default_review_mode")) {
    const value = String(patch.default_review_mode || "").trim();
    if (value && !REVIEW_MODES.has(value)) {
      throw Object.assign(new Error(`Review mode must be one of: ${[...REVIEW_MODES].join(", ")}.`), { status: 400 });
    }
    next.default_review_mode = value;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "brand_name")) {
    const value = cleanText(patch.brand_name, 60);
    if (!value) throw Object.assign(new Error("Brand name is required."), { status: 400 });
    next.brand_name = value;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "tagline")) {
    next.tagline = cleanText(patch.tagline, 120);
  }

  if (Object.prototype.hasOwnProperty.call(patch, "logo_url")) {
    const value = String(patch.logo_url || "").trim();
    if (value && !LOGO_PATTERN.test(value)) {
      throw Object.assign(new Error("Logo must be an https URL, a local image path, or a PNG, JPEG, WebP, or GIF data URL."), { status: 400 });
    }
    if (value.length > MAX_LOGO_LENGTH) {
      throw Object.assign(new Error("Logo must be 300 KB or smaller."), { status: 400 });
    }
    next.logo_url = value;
  }

  for (const key of ["primary_color", "accent_color"]) {
    if (!Object.prototype.hasOwnProperty.call(patch, key)) continue;
    const value = String(patch[key] || "").trim();
    if (!COLOR_PATTERN.test(value)) {
      throw Object.assign(new Error(`${key === "primary_color" ? "Primary" : "Accent"} color must be a six-digit hex color.`), { status: 400 });
    }
    next[key] = value.toLowerCase();
  }

  if (Object.prototype.hasOwnProperty.call(patch, "llm_provider")) {
    const value = String(patch.llm_provider || "").trim().toLowerCase();
    if (value && !LLM_PROVIDERS.has(value)) {
      throw Object.assign(new Error("LLM provider must be opencode, xai, openai, ollama, or none."), { status: 400 });
    }
    next.llm_provider = value;
  }
  if (Object.prototype.hasOwnProperty.call(patch, "llm_model")) {
    next.llm_model = cleanText(patch.llm_model, 120);
  }
  if (Object.prototype.hasOwnProperty.call(patch, "provider_models")) {
    next.provider_models = sanitizeProviderModels(patch.provider_models);
  }
  if (patch.provider_config && typeof patch.provider_config === "object") {
    const current = sanitizeProviderConfig(next.provider_config, next);
    for (const provider of CONFIG_PROVIDERS) {
      const incoming = patch.provider_config[provider];
      if (!incoming || typeof incoming !== "object") continue;
      if (Object.prototype.hasOwnProperty.call(incoming, "model")) {
        const model = cleanText(incoming.model, 200);
        if (provider === "opencode" && model && !MODEL_PATTERN.test(model)) {
          throw Object.assign(new Error("Model must look like provider/model, for example opencode/deepseek-v4.1-flash."), { status: 400 });
        }
        if (provider !== "opencode" && model) {
          const allowed = Array.isArray(next.provider_models?.[provider]) ? next.provider_models[provider] : [];
          if (allowed.length && !allowed.some((item) => item.id === model)) {
            const sample = allowed.slice(0, 6).map((item) => item.id).join(", ");
            throw Object.assign(new Error(`Model "${model}" is not available for ${provider}. Available models: ${sample}.`), { status: 400 });
          }
        }
        current[provider].model = model;
      }
      if (provider !== "opencode" && Object.prototype.hasOwnProperty.call(incoming, "base_url")) {
        current[provider].base_url = checkedBaseUrl(incoming.base_url, provider);
      }
    }
    next.provider_config = current;
    const slot = current[next.llm_provider];
    if (slot && Object.prototype.hasOwnProperty.call(patch.provider_config, next.llm_provider)) {
      if (next.llm_provider === "opencode") next.default_model = slot.model || next.default_model;
      if (next.llm_provider === "xai" || next.llm_provider === "openai" || next.llm_provider === "ollama") {
        next.llm_model = slot.model || "";
        if (slot.base_url) next.llm_base_url = slot.base_url;
      }
    }
  }
  next.llm_provider = inferProviderForModel(next.llm_provider, next.llm_model, next.provider_models);
  if (next.llm_provider && next.llm_provider !== "opencode" && next.llm_model) {
    const allowed = Array.isArray(next.provider_models?.[next.llm_provider]) ? next.provider_models[next.llm_provider] : [];
    // Never keep another provider's model under this provider. Reject the save
    // instead of blanking the model and silently inheriting the global one.
    if (allowed.length && !allowed.some((model) => model.id === next.llm_model)) {
      const sample = allowed.slice(0, 6).map((model) => model.id).join(", ");
      throw Object.assign(new Error(`Model "${next.llm_model}" is not available for ${next.llm_provider}. Available models: ${sample}.`), { status: 400 });
    }
  }
  if (Object.prototype.hasOwnProperty.call(patch, "llm_base_url")) {
    const provider = next.llm_provider || config.llmProvider;
    next.llm_base_url = checkedBaseUrl(patch.llm_base_url, provider);
    if (next.provider_config?.[provider] && provider !== "opencode" && provider !== "none") {
      next.provider_config[provider].base_url = next.llm_base_url;
    }
  }
  if (next.provider_config && next.llm_provider && next.provider_config[next.llm_provider] && !patch.provider_config) {
    const slot = next.provider_config[next.llm_provider];
    if (next.llm_provider === "opencode" && Object.prototype.hasOwnProperty.call(patch, "default_model")) slot.model = next.default_model;
    if ((next.llm_provider === "xai" || next.llm_provider === "openai" || next.llm_provider === "ollama") && Object.prototype.hasOwnProperty.call(patch, "llm_model")) {
      slot.model = next.llm_model;
    }
  }
  const requestedSecretProvider = String(patch.llm_api_key_provider || "").trim().toLowerCase();
  const secretProvider = requestedSecretProvider || next.llm_provider || config.llmProvider;
  if (patch.clear_llm_api_key === true || (typeof patch.llm_api_key === "string" && patch.llm_api_key.trim())) {
    if (!["opencode", "xai", "openai"].includes(secretProvider)) {
      throw Object.assign(new Error("API keys can be saved for OpenCode, xAI, or OpenAI."), { status: 400 });
    }
  }
  if (patch.clear_llm_api_key === true) {
    clearLlmSecret(secretProvider);
  } else if (typeof patch.llm_api_key === "string" && patch.llm_api_key.trim()) {
    writeLlmSecret(patch.llm_api_key.trim(), secretProvider);
  }

  next.updated_at = new Date().toISOString();
  next.updated_by = actorId;

  if (databaseEnabled()) {
    writeStateSync("settings", next);
    return getGlobalSettings();
  }
  fs.mkdirSync(path.dirname(SETTINGS_FILE), { recursive: true });
  const temp = `${SETTINGS_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(next, null, 2)}\n`, "utf8");
  fs.renameSync(temp, SETTINGS_FILE);
  return getGlobalSettings();
}
