export function normalizeAiProviderKey(value) {
  const raw = String(value || "").trim().toLowerCase();
  if (!raw) return "";
  if (raw === "xai" || raw === "xai grok") return "xai";
  if (raw === "openai" || raw === "openai-compatible") return "openai";
  if (raw === "opencode" || raw.startsWith("opencode")) return "opencode";
  if (raw === "ollama") return "ollama";
  if (raw === "none" || raw === "disabled") return "none";
  return raw;
}

const PROVIDER_LABELS = {
  opencode: "OpenCode",
  xai: "xAI Grok",
  openai: "OpenAI",
  ollama: "Ollama",
  none: "Disabled",
};

/**
 * Resolve the provider/model label a review should display.
 *
 * A review inherits the project/provider default when it does not pin its own
 * model. In that case the provider's first cached model is not necessarily the
 * configured default; the platform default model is authoritative.
 */
export function resolveReviewAiDisplay({ review = {}, settings = null, liveRun = false } = {}) {
  const providerSource = liveRun
    ? (review.ai_provider || review.project_ai_provider || "")
    : (review.review_provider || review.ai_provider || review.project_ai_provider || "");
  const modelSource = liveRun
    ? (review.ai_model || review.project_ai_model || "")
    : (review.review_model || review.ai_model || review.project_ai_model || "");
  const providerText = String(providerSource || settings?.llm_provider || settings?.env_llm_provider || "").trim();
  const providerKey = normalizeAiProviderKey(providerText);
  const providerDisplay = PROVIDER_LABELS[providerKey] || providerText;

  const rawModel = String(modelSource || "").trim();
  const modelProviderPrefix = /^([a-z0-9_-]+)\//i.exec(rawModel)?.[1]?.toLowerCase() || "";
  const modelMismatch = Boolean(modelProviderPrefix) && providerKey !== "opencode" && modelProviderPrefix !== providerKey;
  const configuredModel = modelMismatch ? "" : rawModel;
  const providerModelIds = new Set((settings?.provider_models?.[providerKey] || []).map((entry) => entry?.id).filter(Boolean));
  const modelFitsProvider = !configuredModel || providerKey === "opencode" || !providerModelIds.size || providerModelIds.has(configuredModel);

  const platformProviderKey = normalizeAiProviderKey(
    settings?.platform_default_provider || settings?.llm_provider || settings?.env_llm_provider || "",
  );
  const slotModel = String(settings?.provider_config?.[providerKey]?.model || "").trim();
  const providerFallbackModel = providerKey === "ollama"
    ? settings?.ollama_model
    : providerKey === "xai"
      ? settings?.xai_model
      : providerKey === "openai"
        ? settings?.openai_model
        : settings?.effective_model;
  const defaultModel = providerKey && providerKey === platformProviderKey
    ? (settings?.platform_default_model || slotModel || providerFallbackModel)
    : (slotModel || settings?.provider_models?.[providerKey]?.[0]?.id || providerFallbackModel);
  const modelLabel = (modelFitsProvider ? configuredModel : "")
    || defaultModel
    || (providerKey ? "Provider default" : "");
  return { providerKey, providerDisplay, modelLabel, modelMismatch };
}
