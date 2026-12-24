import { config } from "./config.js";
import { getGlobalSettings, resolveModel } from "./settings.js";
import { readLlmSecret } from "./llm-secret.js";
import { assertSafeLlmBaseUrl } from "./net/safe-url.js";
import { brokerBootstrap, brokerEnabled, brokerLlmAvailable, brokerLlmBase, brokerToken } from "./broker-client.js";

export function isOpenCodeProvider(provider) {
  const value = String(provider || "").trim().toLowerCase();
  return value === "opencode" || value.startsWith("opencode-") || value.startsWith("opencode_");
}

function stripProviderPrefix(model, provider) {
  const value = String(model || "").trim();
  if (!value) return value;
  const prefix = provider === "xai" ? "xai/" : provider === "openai" ? "openai/" : provider === "ollama" ? "ollama/" : "";
  return prefix && value.toLowerCase().startsWith(prefix) ? value.slice(prefix.length) : value;
}

// A model selection is never replaced by another model. If the selected model
// is unavailable, belongs to another provider, or cannot be verified, the call
// fails with an actionable error instead of quietly running something else.
export class LlmConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "LlmConfigError";
    this.status = 400;
  }
}

const PROVIDER_MODEL_PREFIXES = [
  ["opencode-go/", "opencode"],
  ["opencode/", "opencode"],
  ["opencode_", "opencode"],
  ["xai/", "xai"],
  ["openai/", "openai"],
  ["ollama/", "ollama"],
];

function providerOfModel(model) {
  const value = String(model || "").trim().toLowerCase();
  for (const [prefix, provider] of PROVIDER_MODEL_PREFIXES) {
    if (value.startsWith(prefix)) return provider;
  }
  return null;
}

function modelIds(providerModels) {
  return (Array.isArray(providerModels) ? providerModels : [])
    .map((entry) => (typeof entry === "string" ? entry : entry?.id))
    .filter(Boolean);
}

export function assertModelForProvider(provider, model, providerModels = []) {
  const value = String(model || "").trim();
  if (!value) return "";
  const owner = providerOfModel(value);
  if (owner && owner !== provider) {
    throw new LlmConfigError(`Model "${value}" belongs to ${owner}, but this project uses ${provider}. Choose a ${provider} model or change the provider.`);
  }
  if (provider === "opencode") {
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(value)) {
      throw new LlmConfigError(`"${value}" is not a valid OpenCode model id. OpenCode models look like provider/model, for example opencode/deepseek-v4.1-flash.`);
    }
    // The authoritative list is the CLI's; opencode.js re-checks every run.
    return value;
  }
  const allowed = modelIds(providerModels);
  if (allowed.length && !allowed.includes(value) && !allowed.includes(stripProviderPrefix(value, provider))) {
    const sample = allowed.slice(0, 6).join(", ");
    throw new LlmConfigError(`Model "${value}" is not available for ${provider}. Available models: ${sample}. Refresh the model list and select one of them.`);
  }
  return value;
}

export function resolveLlmConfig(override = {}) {
  const broker = brokerEnabled() ? brokerBootstrap() : null;
  const settings = broker ? (broker.settings || {}) : getGlobalSettings();
  const globalProvider = String(settings.llm_provider || config.llmProvider || "opencode").toLowerCase();
  const provider = String(override.provider || globalProvider).toLowerCase();
  if (provider === "none") return null;

  const providerModels = Array.isArray(settings.provider_models?.[provider]) ? settings.provider_models[provider] : [];
  const slot = settings.provider_config?.[provider] || {};
  const requestedModel = assertModelForProvider(provider, override.model, providerModels);
  const providerDefault = String(slot.model || "").trim() || modelIds(providerModels)[0] || "";
  // Global defaults are inherited, not explicitly chosen for this run. If the
  // stored default is invalid for its provider (legacy or stale), ignore it
  // and use the provider's default model, but record a visible warning. An
  // explicit project/review selection above still fails hard.
  const globalDefaultRaw = provider === globalProvider
    ? (provider === "opencode" ? String(resolveModel() || "").trim() : String(settings.llm_model || "").trim())
    : "";
  let inheritedModel = "";
  let modelWarning = null;
  if (globalDefaultRaw && !requestedModel) {
    try {
      inheritedModel = assertModelForProvider(provider, globalDefaultRaw, providerModels);
    } catch {
      modelWarning = `The global default model "${globalDefaultRaw}" cannot be used with ${provider}; using ${providerDefault || "the provider default"}. Set a valid default model in Settings.`;
    }
  }
  const modelFor = (fallback) => stripProviderPrefix(
    requestedModel || String(slot.model || "").trim() || inheritedModel || providerDefault || fallback,
    provider,
  );
  const baseFor = (fallback) => String(slot.base_url || "").trim()
    || (provider === globalProvider ? settings.llm_base_url : "")
    || fallback;

  if (provider === "opencode") {
    return {
      provider: "opencode",
      providerKey: "opencode",
      label: "OpenCode",
      // Never inherit another provider's model id into an OpenCode run.
      model: requestedModel || String(slot.model || "").trim() || inheritedModel || config.opencodeModel || null,
      modelWarning,
      agent: config.opencodeAgent,
      baseUrl: null,
      apiKey: null,
    };
  }

  if (provider === "xai") {
    const apiKey = broker ? (brokerLlmAvailable("xai") ? brokerToken() : "") : (readLlmSecret("xai") || config.xaiApiKey);
    if (!apiKey) return null;
    const fallbackModel = broker ? (settings.xai_model || config.xaiModel) : config.xaiModel;
    return {
      provider: "openai",
      providerKey: "xai",
      label: "xAI Grok",
      model: modelFor(fallbackModel),
      modelWarning,
      baseUrl: broker ? brokerLlmBase("xai") : baseFor(config.xaiBaseUrl),
      apiKey,
    };
  }

  if (provider === "openai") {
    const apiKey = broker ? (brokerLlmAvailable("openai") ? brokerToken() : "") : (readLlmSecret("openai") || config.openaiApiKey);
    if (!apiKey) return null;
    const fallbackModel = broker ? (settings.openai_model || config.openaiModel) : config.openaiModel;
    return {
      provider: "openai",
      providerKey: "openai",
      label: "OpenAI-compatible",
      model: modelFor(fallbackModel),
      modelWarning,
      baseUrl: broker ? brokerLlmBase("openai") : baseFor(config.openaiBaseUrl),
      apiKey,
    };
  }

  if (provider === "ollama") {
    const fallbackModel = broker ? (settings.ollama_model || config.ollamaModel) : config.ollamaModel;
    const model = modelFor(fallbackModel);
    if (!model) return null;
    return {
      provider: "ollama",
      providerKey: "ollama",
      label: "Ollama",
      model,
      modelWarning,
      baseUrl: broker ? brokerLlmBase("ollama") : baseFor(config.ollamaUrl),
      apiKey: broker ? brokerToken() : null,
    };
  }

  return null;
}

// Every provider request (including Ollama through the review broker) must
// carry the configured API key / broker capability when one is present.
export function llmRequestHeaders(llm, extra = {}) {
  const headers = { "Content-Type": "application/json", ...(extra || {}) };
  if (llm?.apiKey) headers.Authorization = `Bearer ${llm.apiKey}`;
  return headers;
}

// Re-check the configured base URL immediately before each outbound call. The
// settings-time check alone leaves a DNS-rebinding window.
export async function assertLlmTargetSafe(llm) {
  if (!llm?.baseUrl) return;
  // In isolated review containers the base URL is the review-scoped broker;
  // the broker re-validates the real upstream immediately before forwarding.
  if (brokerEnabled()) return;
  await assertSafeLlmBaseUrl(llm.baseUrl, llm.provider === "ollama" ? "ollama" : "openai");
}
