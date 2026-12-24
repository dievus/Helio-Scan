import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { databaseEnabled, initDatabase, readStateSync, writeStateSync } from "./db/index.js";

const CATALOG_FILE = path.join(config.dataDir, "pricing-catalog.json");
const CATALOG_KEY = "pricing_catalog";
const CATALOG_TTL_MS = Number(process.env.PRICING_CATALOG_TTL_MS || 12 * 60 * 60 * 1000);
const PRICING_URL = String(process.env.LLM_PRICING_URL || "https://openrouter.ai/api/v1/models").trim();

if (databaseEnabled()) initDatabase();

function number(value) {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

function pricingEntry(promptPerToken, completionPerToken, cacheReadPerToken = null) {
  const prompt = number(promptPerToken);
  const completion = number(completionPerToken);
  if (prompt == null || completion == null) return null;
  const cache = number(cacheReadPerToken);
  return {
    // The rest of the app stores prices in USD per million tokens.
    input: prompt * 1_000_000,
    output: completion * 1_000_000,
    cacheRead: (cache == null ? prompt : cache) * 1_000_000,
  };
}

function canonicalModelId(value) {
  return String(value || "").trim().toLowerCase();
}

function stripProvider(value) {
  const id = canonicalModelId(value);
  const slash = id.indexOf("/");
  return slash >= 0 ? id.slice(slash + 1) : id;
}

function providerAliases(provider) {
  const key = String(provider || "").trim().toLowerCase();
  if (key === "xai") return ["x-ai/", "xai/"];
  if (key === "openai") return ["openai/"];
  if (key === "anthropic") return ["anthropic/"];
  if (key === "google") return ["google/"];
  if (key === "deepseek") return ["deepseek/"];
  return key ? [`${key}/`] : [];
}

function buildCatalogIndex(rawModels) {
  const byId = new Map();
  const bySuffix = new Map();
  for (const [id, pricing] of Object.entries(rawModels || {})) {
    const key = canonicalModelId(id);
    if (!key || !pricing || !Number.isFinite(Number(pricing.input)) || !Number.isFinite(Number(pricing.output))) continue;
    const normalized = {
      input: Number(pricing.input),
      output: Number(pricing.output),
      cacheRead: Number.isFinite(Number(pricing.cacheRead)) ? Number(pricing.cacheRead) : Number(pricing.input),
    };
    byId.set(key, normalized);
    const suffix = stripProvider(key);
    if (suffix) {
      const list = bySuffix.get(suffix) || [];
      list.push(key);
      bySuffix.set(suffix, list);
    }
    const dated = key.replace(/-\d{8}$/i, "");
    if (dated !== key) {
      const datedSuffix = stripProvider(dated);
      if (datedSuffix) {
        const list = bySuffix.get(datedSuffix) || [];
        if (!list.includes(key)) list.push(key);
        bySuffix.set(datedSuffix, list);
      }
      if (!byId.has(dated)) byId.set(dated, normalized);
    }
  }
  return { byId, bySuffix };
}

function pickSuffixMatch(index, suffix, provider) {
  const candidates = index.bySuffix.get(canonicalModelId(suffix)) || [];
  if (!candidates.length) return null;
  const aliases = providerAliases(provider);
  const preferred = aliases.length
    ? candidates.find((id) => aliases.some((alias) => id.startsWith(alias)))
    : null;
  const chosen = preferred || candidates.find((id) => !id.startsWith("~")) || candidates[0];
  return index.byId.get(chosen) || null;
}

/**
 * Converts OpenRouter's per-token pricing response into the app's per-million
 * USD format. OpenRouter publishes prices for a broad set of hosted models;
 * we only use it as a pricing estimate when the provider itself did not return
 * a cost in the response.
 */
export function pricingFromOpenRouterPayload(payload) {
  const models = {};
  const entries = Array.isArray(payload?.data) ? payload.data : Array.isArray(payload?.models) ? payload.models : [];
  for (const entry of entries) {
    const id = canonicalModelId(entry?.id || entry?.name || "");
    if (!id) continue;
    const pricing = entry?.pricing && typeof entry.pricing === "object" ? entry.pricing : {};
    const normalized = pricingEntry(pricing.prompt, pricing.completion, pricing.input_cache_read);
    if (!normalized) continue;
    models[id] = normalized;
    const canonical = canonicalModelId(entry?.canonical_slug || "");
    if (canonical) models[canonical] = normalized;
  }
  return models;
}

export function lookupPricingInCatalog(rawModels, model, { provider = "" } = {}) {
  const index = buildCatalogIndex(rawModels);
  const query = canonicalModelId(model);
  if (!query) return null;
  if (index.byId.has(query)) return index.byId.get(query);
  const providerPrefix = providerAliases(provider).find((alias) => alias !== "/" && query.startsWith(alias));
  if (providerPrefix) {
    const stripped = query.slice(providerPrefix.length);
    if (index.byId.has(stripped)) return index.byId.get(stripped);
    const aliases = providerAliases(provider);
    for (const alias of aliases) {
      if (index.byId.has(`${alias}${stripped}`)) return index.byId.get(`${alias}${stripped}`);
      const suffixMatch = pickSuffixMatch(index, stripped, provider);
      if (suffixMatch) return suffixMatch;
    }
  }
  const suffix = stripProvider(query);
  const suffixMatch = pickSuffixMatch(index, suffix, provider);
  if (suffixMatch) return suffixMatch;
  return pickSuffixMatch(index, query, provider);
}

function readStoredCatalog() {
  try {
    const parsed = databaseEnabled()
      ? readStateSync(CATALOG_KEY)
      : JSON.parse(fs.readFileSync(CATALOG_FILE, "utf8"));
    if (!parsed || typeof parsed !== "object") return { models: {}, fetched_at: null };
    return {
      models: parsed.models && typeof parsed.models === "object" ? parsed.models : {},
      fetched_at: typeof parsed.fetched_at === "string" ? parsed.fetched_at : null,
    };
  } catch {
    return { models: {}, fetched_at: null };
  }
}

function writeStoredCatalog(payload) {
  if (databaseEnabled()) {
    writeStateSync(CATALOG_KEY, payload);
    return;
  }
  fs.mkdirSync(path.dirname(CATALOG_FILE), { recursive: true });
  const temp = `${CATALOG_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
  fs.renameSync(temp, CATALOG_FILE);
}

let memoryCatalog = null;
let refreshPromise = null;

function loadCatalog() {
  if (memoryCatalog) return memoryCatalog;
  const stored = readStoredCatalog();
  memoryCatalog = {
    models: stored.models || {},
    fetched_at: stored.fetched_at || null,
    index: buildCatalogIndex(stored.models || {}),
  };
  return memoryCatalog;
}

function catalogFresh(catalog) {
  const fetched = catalog?.fetched_at ? Date.parse(catalog.fetched_at) : NaN;
  return Number.isFinite(fetched) && (Date.now() - fetched) < CATALOG_TTL_MS;
}

export function lookupCatalogPricing(model, { provider = "" } = {}) {
  const catalog = loadCatalog();
  if (!Object.keys(catalog.models || {}).length) return null;
  return lookupPricingInCatalog(catalog.models, model, { provider });
}

export async function refreshPricingCatalog({ force = false, fetchImpl = fetch, url = PRICING_URL, timeoutMs = 10000 } = {}) {
  const current = loadCatalog();
  if (!force && catalogFresh(current)) {
    return { ok: true, cached: true, models: Object.keys(current.models || {}).length, fetched_at: current.fetched_at };
  }
  if (!force && process.env.NODE_TEST_CONTEXT) {
    return { ok: false, error: "Pricing catalog refresh skipped in unit tests.", models: Object.keys(current.models || {}).length, fetched_at: current.fetched_at };
  }
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    if (!url) return { ok: false, error: "Pricing catalog URL is not configured.", models: Object.keys(current.models || {}).length };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(url, {
        method: "GET",
        headers: { Accept: "application/json", "User-Agent": "HelioScan pricing catalog" },
        signal: controller.signal,
        redirect: "manual",
      });
      if (response.status >= 300 && response.status < 400) throw new Error("Pricing catalog URL redirected; redirects are blocked.");
      if (!response.ok) throw new Error(`Pricing catalog returned HTTP ${response.status}.`);
      const payload = await response.json();
      const models = pricingFromOpenRouterPayload(payload);
      const count = Object.keys(models).length;
      if (!count) throw new Error("Pricing catalog returned no usable model prices.");
      const next = { models, fetched_at: new Date().toISOString(), source: url };
      writeStoredCatalog(next);
      memoryCatalog = { ...next, index: buildCatalogIndex(models) };
      return { ok: true, cached: false, models: count, fetched_at: next.fetched_at };
    } catch (error) {
      return {
        ok: false,
        error: String(error?.message || error).slice(0, 300),
        models: Object.keys(current.models || {}).length,
        fetched_at: current.fetched_at,
      };
    } finally {
      clearTimeout(timer);
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

export function resetPricingCatalogMemoryForTests() {
  memoryCatalog = null;
  refreshPromise = null;
}

export function pricingCatalogMeta() {
  const catalog = loadCatalog();
  return { models: Object.keys(catalog.models || {}).length, fetched_at: catalog.fetched_at, fresh: catalogFresh(catalog) };
}
