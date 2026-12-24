import express from "express";
import { findUserById, recordAudit, userCan } from "../accounts.js";
import { getGlobalSettings, providerModelAllowed, updateGlobalSettings } from "../settings.js";
import { clampResourceOverridesToHost, resourceFieldCatalog, resourcePresetCatalog, RESOURCE_GROUPS } from "../resource-settings.js";
import { dockerHostCapacity } from "../runners/docker.js";
import { readModelCatalog, requestModelRefresh } from "../model-catalog.js";
import { readLlmSecret } from "../llm-secret.js";
import { config } from "../config.js";
import { assertSafeLlmBaseUrl } from "../net/safe-url.js";

const PROVIDER_LABELS = {
  opencode: "OpenCode",
  xai: "xAI Grok",
  openai: "OpenAI / compatible",
  ollama: "Ollama",
  none: "Disabled",
};

function cleanBaseUrl(value) {
  let text = String(value || "").trim();
  while (text.endsWith("/")) text = text.slice(0, -1);
  return text;
}

function defaultBaseUrl(provider) {
  if (provider === "xai") return config.xaiBaseUrl;
  if (provider === "openai") return config.openaiBaseUrl;
  if (provider === "ollama") return config.ollamaUrl;
  return "";
}

export async function loadProviderModels({ provider, model, baseUrl, apiKey }) {
  const label = PROVIDER_LABELS[provider] || provider;
  if (provider === "none") {
    return { ok: true, provider, label, model, models: [], model_found: false, message: "AI is disabled; deterministic checks only." };
  }
  if (provider === "opencode") {
    const catalog = readModelCatalog();
    const models = (catalog.models || [])
      .filter((entry) => providerModelAllowed("opencode", entry.id))
      .map((entry) => ({ id: entry.id, name: entry.name || entry.id }));
    return {
      ok: true,
      provider,
      label,
      model,
      models,
      model_found: models.some((entry) => entry.id === model),
      message: "OpenCode models come from the worker catalog.",
    };
  }
  if (!baseUrl) return { ok: false, provider, label, model, error: `${label} base URL is not configured.` };
  try {
    await assertSafeLlmBaseUrl(baseUrl, provider);
  } catch (error) {
    return { ok: false, provider, label, model, error: String(error?.message || error) };
  }
  if (provider !== "ollama" && !apiKey) {
    return { ok: false, provider, label, model, error: "API key is not configured. Paste a key and save it first, or enter one in the API key field." };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    if (provider === "ollama") {
      const response = await fetch(`${baseUrl}/api/tags`, { signal: controller.signal, redirect: "manual" });
      if (response.status >= 300 && response.status < 400) throw new Error("Ollama base URL redirected; redirects are blocked.");
    if (!response.ok) throw new Error(`Ollama returned ${response.status}.`);
      const data = await response.json();
      const models = (data.models || []).map((entry) => ({ id: entry.name, name: entry.name })).filter((entry) => entry.id);
      return {
        ok: true,
        provider,
        label,
        model,
        models,
        model_found: models.some((entry) => entry.id === model),
        message: `${models.length} model${models.length === 1 ? "" : "s"} available.`,
      };
    }

    const response = await fetch(`${baseUrl}/models`, {
      headers: { Authorization: `Bearer ${apiKey}` },
      signal: controller.signal,
      redirect: "manual",
    });
    if (response.status >= 300 && response.status < 400) throw new Error("Provider base URL redirected; redirects are blocked.");
    if (!response.ok) {
      let detail = "";
      try {
        const body = await response.json();
        const raw = body?.error?.message || body?.error || body?.message || body?.detail || "";
        detail = typeof raw === "string" ? raw : "";
      } catch { /* provider did not return JSON */ }
      throw new Error(detail || `${label} rejected the request (HTTP ${response.status}).`);
    }
    const data = await response.json();
    const models = (data.data || data.models || [])
      .map((entry) => (typeof entry === "string"
        ? { id: entry, name: entry }
        : { id: entry.id || entry.name, name: entry.name || entry.id }))
      .filter((entry) => entry.id);
    return {
      ok: true,
      provider,
      label,
      model,
      models,
      model_found: models.some((entry) => entry.id === model),
      message: models.length
        ? `${models.length} model${models.length === 1 ? "" : "s"} available.`
        : "Connected, but the provider did not return a model list.",
    };
  } catch (error) {
    return {
      ok: false,
      provider,
      label,
      model,
      error: error?.name === "AbortError"
        ? `${label} did not respond within 15 seconds.`
        : String(error?.message || error),
    };
  } finally {
    clearTimeout(timer);
  }
}

export function normalizeProviderModels(catalogModels = [], providerModels = {}) {
  const result = {};
  for (const provider of ["opencode", "xai", "openai", "ollama"]) {
    const list = Array.isArray(providerModels?.[provider]) ? providerModels[provider] : [];
    const seen = new Set();
    result[provider] = list.map((model) => {
      const id = String(typeof model === "string" ? model : model?.id || "").trim();
      if (!id || seen.has(id) || !providerModelAllowed(provider, id)) return null;
      seen.add(id);
      return { id, name: (typeof model === "object" && model?.name) || id, provider };
    }).filter(Boolean);
  }
  const catalogOpenCode = (Array.isArray(catalogModels) ? catalogModels : [])
    .filter((model) => providerModelAllowed("opencode", model?.id))
    .map((model) => ({ id: model.id, name: model.name || model.id, provider: "opencode" }));
  if (catalogOpenCode.length) result.opencode = catalogOpenCode;
  const directIds = new Set(["xai", "openai", "ollama"].flatMap((provider) => result[provider].map((model) => model.id)));
  result.opencode = result.opencode.filter((model) => !directIds.has(model.id));
  return result;
}

export function mergeSettingsModels(catalogModels = [], providerModels = {}) {
  const merged = new Map();
  for (const model of Array.isArray(catalogModels) ? catalogModels : []) {
    const id = String(model?.id || "").trim();
    if (!id) continue;
    merged.set(id, {
      id,
      name: model.name || id,
      provider: model.provider || id.slice(0, id.indexOf("/")),
    });
  }
  for (const [provider, list] of Object.entries(providerModels || {})) {
    for (const model of Array.isArray(list) ? list : []) {
      const id = String(typeof model === "string" ? model : model?.id || "").trim();
      if (!id || !providerModelAllowed(provider, id)) continue;
      // The CLI catalog already carries canonical provider tags for OpenCode
      // models; do not overwrite them with the generic "opencode" bucket.
      if (provider === "opencode" && merged.has(id)) continue;
      merged.set(id, {
        id,
        name: (typeof model === "object" && model?.name) || id,
        provider,
      });
    }
  }
  return [...merged.values()];
}

export function createSettingsRoutes() {
  const router = express.Router();

  async function payload(user) {
    const settings = getGlobalSettings();
    const updatedBy = settings.updated_by ? findUserById(settings.updated_by) : null;
    const host = await dockerHostCapacity();
    const catalog = readModelCatalog();
    const providerModels = normalizeProviderModels(catalog.models, settings.provider_models || {});
    return {
      ...settings,
      provider_models: providerModels,
      can_edit: userCan(user, "settings"),
      updated_by_name: updatedBy?.name || null,
      models: mergeSettingsModels(catalog.models, providerModels),
      models_fetched_at: catalog.fetched_at,
      models_error: catalog.error,
      models_stale: catalog.stale,
      resource_presets: resourcePresetCatalog(),
      resource_groups: RESOURCE_GROUPS,
      resource_fields: resourceFieldCatalog(),
      resource_host: host,
    };
  }

  router.get("/", async (req, res) => {
    res.json({ settings: await payload(req.user) });
  });

  router.put("/", async (req, res) => {
    if (!userCan(req.user, "settings")) {
      return res.status(403).json({ error: "Only a platform administrator can change global settings." });
    }
    try {
      const body = req.body || {};
      if (body.llm_base_url) {
        const provider = String(body.llm_provider || getGlobalSettings().llm_provider || config.llmProvider || "").toLowerCase();
        await assertSafeLlmBaseUrl(body.llm_base_url, provider);
      }
      if (body.resources && typeof body.resources === "object" && !Array.isArray(body.resources)) {
        body.resources = clampResourceOverridesToHost(body.resources, await dockerHostCapacity());
      }
      const settings = updateGlobalSettings(body, req.user.id);
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "settings.update",
        targetType: "settings",
        targetId: "global",
        metadata: {
          default_model: settings.default_model || null,
          default_review_mode: settings.default_review_mode || null,
          effective_model: settings.effective_model || null,
          effective_review_mode: settings.effective_review_mode,
          resource_preset: settings.resource_preset || null,
          resources: settings.resource_overrides || {},
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ ok: true, settings: await payload(req.user) });
    } catch (error) {
      return res.status(error.status || 400).json({ error: error.message || "Could not update settings." });
    }
  });

  router.post("/llm/test", async (req, res) => {
    if (!userCan(req.user, "settings")) {
      return res.status(403).json({ error: "Only a platform administrator can test the AI provider." });
    }
    const stored = getGlobalSettings();
    const body = req.body || {};
    const provider = String(body.provider || stored.llm_provider || stored.env_llm_provider || "opencode").trim().toLowerCase();
    if (!PROVIDER_LABELS[provider]) {
      return res.json({ ok: false, provider, error: "Unknown AI provider." });
    }
    const fallbackModel = provider === "xai"
      ? stored.xai_model
      : provider === "openai"
        ? stored.openai_model
        : provider === "ollama"
          ? stored.ollama_model
          : stored.effective_model;
    const model = String(body.model || stored.llm_model || fallbackModel || "").trim();
    const baseUrl = cleanBaseUrl(body.base_url || stored.llm_base_url || defaultBaseUrl(provider));
    const envKey = provider === "xai" ? config.xaiApiKey : provider === "openai" ? config.openaiApiKey : "";
    const apiKey = String(body.api_key || readLlmSecret(provider) || envKey || "").trim();
    const result = await loadProviderModels({ provider, model, baseUrl, apiKey });
    if (result.ok && Array.isArray(result.models) && result.models.length) {
      const current = getGlobalSettings();
      const providerModels = { ...(current.provider_models || {}) };
      providerModels[provider] = result.models.map((entry) => ({
        id: entry.id,
        name: entry.name || entry.id,
      }));
      updateGlobalSettings({ provider_models: providerModels }, req.user.id);
    }
    return res.json(result);
  });

  router.post("/models/refresh", (req, res) => {
    if (!userCan(req.user, "settings")) {
      return res.status(403).json({ error: "Only a platform administrator can refresh the model list." });
    }
    try {
      requestModelRefresh();
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "settings.models.refresh",
        targetType: "settings",
        targetId: "models",
        metadata: null,
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.status(202).json({
        ok: true,
        message: "Model refresh requested. A worker will update the catalog.",
      });
    } catch (error) {
      return res.status(500).json({ error: `Could not request a model refresh: ${error?.message || error}` });
    }
  });

  return router;
}
