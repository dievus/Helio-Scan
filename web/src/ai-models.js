import { normalizeAiProviderKey } from "./ai-display.js";

const MODEL_OWNER_PREFIXES = [
  ["opencode-go/", "opencode"],
  ["opencode/", "opencode"],
  ["xai/", "xai"],
  ["openai/", "openai"],
  ["ollama/", "ollama"],
];

export function modelIdAllowedForProvider(provider, id) {
  const value = String(id || "").trim().toLowerCase();
  if (!value) return false;
  const owner = MODEL_OWNER_PREFIXES.find(([prefix]) => value.startsWith(prefix))?.[1] || null;
  if (provider === "opencode") return value.includes("/") && (!owner || owner === "opencode");
  return !owner || owner === provider;
}

function normalizeEntries(list, provider) {
  const entries = new Map();
  for (const item of Array.isArray(list) ? list : []) {
    const id = String(typeof item === "string" ? item : item?.id || "").trim();
    if (!id || !modelIdAllowedForProvider(provider, id)) continue;
    entries.set(id, { id, name: (typeof item === "object" && item?.name) || id, provider });
  }
  return [...entries.values()];
}

/**
 * Return only the models that belong to the selected AI provider.
 * OpenCode uses its CLI catalog (opencode/* and opencode-go/*); every other
 * provider only uses the model list discovered from that provider itself.
 */
export function modelsForProvider(settings, provider) {
  const key = normalizeAiProviderKey(provider);
  if (!key || key === "none") return [];
  const providerModels = settings?.provider_models?.[key];
  if (key === "opencode") {
    const merged = new Map();
    const directIds = new Set(["xai", "openai", "ollama"].flatMap((name) => (
      normalizeEntries(settings?.provider_models?.[name], name).map((model) => model.id)
    )));
    // The flat list carries the catalog's canonical provider tag. Only entries
    // tagged OpenCode or OpenCode Go belong in this selector.
    for (const model of Array.isArray(settings?.models) ? settings.models : []) {
      const id = String(model?.id || "").trim();
      const owner = String(model?.provider || "").toLowerCase();
      if (!id || directIds.has(id) || !["opencode", "opencode-go"].includes(owner)) continue;
      if (!modelIdAllowedForProvider("opencode", id)) continue;
      merged.set(id, { id, name: model.name || id, provider: "opencode" });
    }
    for (const model of normalizeEntries(providerModels, "opencode")) {
      if (!merged.has(model.id) && !directIds.has(model.id)) merged.set(model.id, model);
    }
    return [...merged.values()].sort((left, right) => left.id.localeCompare(right.id));
  }
  return normalizeEntries(providerModels, key);
}
