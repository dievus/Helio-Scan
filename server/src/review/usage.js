// Published list prices in USD per million tokens. These are used only when
// the provider/CLI does not report a cost for a step, so the UI can show an
// estimated spend instead of a misleading $0.00. A broader pricing catalog from
// OpenRouter is fetched and cached by pricing-catalog.js; this table is the
// offline fallback for the providers and models this app supports directly.
import { lookupCatalogPricing } from "../pricing-catalog.js";

const MODEL_PRICING = {
  "opencode-go/deepseek-v4.1-flash": { input: 0.15, output: 0.60, cacheRead: 0.003 },
  "opencode-go/deepseek-v4-pro": { input: 0.66, output: 1.98, cacheRead: 0.022 },
  "opencode/deepseek-v4.1-flash-free": { input: 0, output: 0, cacheRead: 0 },
  "opencode/deepseek-v4.1-flash": { input: 0.05, output: 0.48, cacheRead: 0.018 },
  "deepseek-v4.1-flash": { input: 0.05, output: 0.48, cacheRead: 0.018 },
  "deepseek-v4-pro": { input: 0.66, output: 1.98, cacheRead: 0.022 },
  // xAI Grok models (per million input / output / cached-input tokens).
  "xai/grok-4.7": { input: 2, output: 6, cacheRead: 0.5 },
  "x-ai/grok-4.7": { input: 2, output: 6, cacheRead: 0.5 },
  "grok-4.7": { input: 2, output: 6, cacheRead: 0.5 },
  "xai/grok-4.6": { input: 2, output: 6, cacheRead: 0.5 },
  "x-ai/grok-4.6": { input: 2, output: 6, cacheRead: 0.5 },
  "grok-4.6": { input: 2, output: 6, cacheRead: 0.5 },
  "xai/grok-4.5": { input: 2, output: 6, cacheRead: 0.3 },
  "x-ai/grok-4.5": { input: 2, output: 6, cacheRead: 0.3 },
  "grok-4.5": { input: 2, output: 6, cacheRead: 0.3 },
  "xai/grok-4.3": { input: 1.25, output: 2.5, cacheRead: 0.2 },
  "x-ai/grok-4.3": { input: 1.25, output: 2.5, cacheRead: 0.2 },
  "grok-4.3": { input: 1.25, output: 2.5, cacheRead: 0.2 },
  "xai/grok-4.20": { input: 1.25, output: 2.5, cacheRead: 0.2 },
  "x-ai/grok-4.20": { input: 1.25, output: 2.5, cacheRead: 0.2 },
  "grok-4.20": { input: 1.25, output: 2.5, cacheRead: 0.2 },
  "xai/grok-4": { input: 3, output: 15, cacheRead: 0.75 },
  "x-ai/grok-4": { input: 3, output: 15, cacheRead: 0.75 },
  "grok-4": { input: 3, output: 15, cacheRead: 0.75 },
  "xai/grok-3": { input: 3, output: 15, cacheRead: 0.75 },
  "grok-3": { input: 3, output: 15, cacheRead: 0.75 },
  "grok-3-mini": { input: 0.3, output: 0.5, cacheRead: 0.075 },
  "grok-code-fast-1": { input: 0.2, output: 1.5, cacheRead: 0.02 },
  // OpenAI models (per million input / output / cached-input tokens).
  "openai/gpt-6.3-astra": { input: 8, output: 40, cacheRead: 0.4 },
  "gpt-6.3-astra": { input: 8, output: 40, cacheRead: 0.4 },
  "openai/gpt-6.2-astra": { input: 8, output: 40, cacheRead: 0.4 },
  "gpt-6.2-astra": { input: 8, output: 40, cacheRead: 0.4 },
  "openai/gpt-6-astra": { input: 10, output: 50, cacheRead: 1 },
  "gpt-6-astra": { input: 10, output: 50, cacheRead: 1 },
  "openai/gpt-6-luna": { input: 0.1, output: 0.5, cacheRead: 0.01 },
  "gpt-6-luna": { input: 0.1, output: 0.5, cacheRead: 0.01 },
  "openai/gpt-6-sol": { input: 2, output: 10, cacheRead: 0.2 },
  "gpt-6-sol": { input: 2, output: 10, cacheRead: 0.2 },
  "openai/gpt-6.1-sol": { input: 2, output: 10, cacheRead: 0.1 },
  "gpt-6.1-sol": { input: 2, output: 10, cacheRead: 0.1 },
  "openai/gpt-6.2-sol": { input: 2, output: 10, cacheRead: 0.1 },
  "gpt-6.2-sol": { input: 2, output: 10, cacheRead: 0.1 },
  "openai/gpt-6.1-terra": { input: 1, output: 5, cacheRead: 0.05 },
  "gpt-6.1-terra": { input: 1, output: 5, cacheRead: 0.05 },
  "openai/gpt-5.5": { input: 5, output: 30, cacheRead: 0.5 },
  "gpt-5.5": { input: 5, output: 30, cacheRead: 0.5 },
  "openai/gpt-5.5-pro": { input: 30, output: 180, cacheRead: 3 },
  "gpt-5.5-pro": { input: 30, output: 180, cacheRead: 3 },
  "openai/gpt-5.4": { input: 2.5, output: 15, cacheRead: 0.25 },
  "gpt-5.4": { input: 2.5, output: 15, cacheRead: 0.25 },
  "openai/gpt-5.4-mini": { input: 0.75, output: 4.5, cacheRead: 0.075 },
  "gpt-5.4-mini": { input: 0.75, output: 4.5, cacheRead: 0.075 },
  "openai/gpt-5.4-nano": { input: 0.2, output: 1.25, cacheRead: 0.02 },
  "gpt-5.4-nano": { input: 0.2, output: 1.25, cacheRead: 0.02 },
  "openai/gpt-5.3-codex": { input: 1.75, output: 14, cacheRead: 0.175 },
  "gpt-5.3-codex": { input: 1.75, output: 14, cacheRead: 0.175 },
  "openai/gpt-5.2": { input: 1.75, output: 14, cacheRead: 0.175 },
  "gpt-5.2": { input: 1.75, output: 14, cacheRead: 0.175 },
  "openai/gpt-5.1": { input: 1.25, output: 10, cacheRead: 0.125 },
  "gpt-5.1": { input: 1.25, output: 10, cacheRead: 0.125 },
  "openai/gpt-5": { input: 1.25, output: 10, cacheRead: 0.125 },
  "gpt-5": { input: 1.25, output: 10, cacheRead: 0.125 },
  "openai/gpt-5-mini": { input: 0.25, output: 2, cacheRead: 0.03 },
  "gpt-5-mini": { input: 0.25, output: 2, cacheRead: 0.03 },
  "openai/gpt-5-nano": { input: 0.05, output: 0.4, cacheRead: 0.01 },
  "gpt-5-nano": { input: 0.05, output: 0.4, cacheRead: 0.01 },
  "openai/gpt-4.1": { input: 2, output: 8, cacheRead: 0.5 },
  "gpt-4.1": { input: 2, output: 8, cacheRead: 0.5 },
  "openai/gpt-4.1-mini": { input: 0.4, output: 1.6, cacheRead: 0.1 },
  "gpt-4.1-mini": { input: 0.4, output: 1.6, cacheRead: 0.1 },
  "openai/gpt-4.1-nano": { input: 0.1, output: 0.4, cacheRead: 0.03 },
  "gpt-4.1-nano": { input: 0.1, output: 0.4, cacheRead: 0.03 },
  "openai/gpt-4o": { input: 2.5, output: 10, cacheRead: 1.25 },
  "gpt-4o": { input: 2.5, output: 10, cacheRead: 1.25 },
  "openai/gpt-4o-mini": { input: 0.15, output: 0.6, cacheRead: 0.075 },
  "gpt-4o-mini": { input: 0.15, output: 0.6, cacheRead: 0.075 },
  "openai/o1": { input: 15, output: 60, cacheRead: 7.5 },
  "o1": { input: 15, output: 60, cacheRead: 7.5 },
  "openai/o1-mini": { input: 1.1, output: 4.4, cacheRead: 0.55 },
  "o1-mini": { input: 1.1, output: 4.4, cacheRead: 0.55 },
  "openai/o3": { input: 2, output: 8, cacheRead: 0.5 },
  "o3": { input: 2, output: 8, cacheRead: 0.5 },
  "openai/o3-mini": { input: 1.1, output: 4.4, cacheRead: 0.55 },
  "o3-mini": { input: 1.1, output: 4.4, cacheRead: 0.55 },
  "openai/o4-mini": { input: 1.1, output: 4.4, cacheRead: 0.275 },
  "o4-mini": { input: 1.1, output: 4.4, cacheRead: 0.275 },
};

const MODEL_PRICE_PATTERNS = [
  [/grok-4\.(?:5|6|7)(?:$|[-:])/i, 2, 6, 0.5],
  [/grok-(?:4\.20|4\.3)(?:$|[-:])/i, 1.25, 2.5, 0.2],
  [/grok-code-fast/i, 0.2, 1.5, 0.02],
  [/grok-.*mini/i, 0.3, 0.5, 0.075],
  [/grok-[34](?:$|[-:])/i, 3, 15, 0.75],
  [/gpt-5\.5-pro|gpt-5\.4-pro|gpt-5\.2-pro/i, 30, 180, 3],
  [/gpt-5\.6-sol/i, 5, 30, 0.5],
  [/gpt-5\.6-terra|gpt-5\.6-cyber/i, 2, 12, 0.2],
  [/gpt-5\.6-luna|gpt-6-luna/i, 0.2, 1.2, 0.02],
  [/gpt-6\.3-astra|gpt-6\.2-astra/i, 8, 40, 0.4],
  [/gpt-6-astra/i, 10, 50, 1],
  [/gpt-6\.(?:1|2)-sol|gpt-6-sol/i, 2, 10, 0.2],
  [/gpt-6\.1-terra/i, 1, 5, 0.05],
  [/gpt-5\.4-nano/i, 0.2, 1.25, 0.02],
  [/gpt-5\.4-mini/i, 0.75, 4.5, 0.075],
  [/gpt-5\.4/i, 2.5, 15, 0.25],
  [/gpt-5\.3-codex|gpt-5\.2/i, 1.75, 14, 0.175],
  [/gpt-5\.1/i, 1.25, 10, 0.125],
  [/gpt-5-nano/i, 0.05, 0.4, 0.01],
  [/gpt-5-mini/i, 0.25, 2, 0.03],
  [/gpt-5/i, 1.25, 10, 0.125],
  [/gpt-4\.1-nano/i, 0.1, 0.4, 0.03],
  [/gpt-4\.1-mini/i, 0.4, 1.6, 0.1],
  [/gpt-4\.1/i, 2, 8, 0.5],
  [/gpt-4o-mini/i, 0.15, 0.6, 0.075],
  [/gpt-4o/i, 2.5, 10, 1.25],
  [/o1-mini|o3-mini|o4-mini/i, 1.1, 4.4, 0.55],
  [/o1/i, 15, 60, 7.5],
  [/o3|o4/i, 2, 8, 0.5],
  [/claude-haiku/i, 0.1, 0.5, 0.01],
  [/claude-sonnet/i, 2, 10, 0.2],
  [/claude-opus/i, 5, 25, 0.5],
  [/gemini-.*flash-lite/i, 0.3, 2.5, 0.03],
  [/gemini-.*flash/i, 1.5, 9, 0.15],
  [/deepseek-v4\.1-flash/i, 0.05, 0.48, 0.018],
  [/deepseek-v4-pro/i, 0.66, 1.98, 0.022],
];

export function isFreeModel(model) {
  return /(?:^|[/:_-])free(?:$|[/:_-])/i.test(String(model || ""));
}

export function isLocalProvider(provider) {
  return String(provider || "").trim().toLowerCase().startsWith("ollama");
}

function stripProviderPrefix(value) {
  const raw = String(value || "").trim().toLowerCase();
  const slash = raw.indexOf("/");
  return slash >= 0 ? raw.slice(slash + 1) : raw;
}

function providerAliases(provider) {
  const key = String(provider || "").trim().toLowerCase();
  if (key === "xai") return ["x-ai/", "xai/"];
  if (key === "openai") return ["openai/"];
  return key ? [`${key}/`] : [];
}

function staticPricing(model, provider = "") {
  const raw = String(model || "").trim().toLowerCase();
  if (!raw) return null;
  const stripped = stripProviderPrefix(raw);
  const candidates = [raw, stripped];
  for (const alias of providerAliases(provider)) {
    if (raw.startsWith(alias)) candidates.push(raw.slice(alias.length));
  }
  for (const key of new Set(candidates)) {
    if (MODEL_PRICING[key]) return MODEL_PRICING[key];
  }
  const aliases = providerAliases(provider);
  const matches = Object.entries(MODEL_PRICING).filter(([id]) => (
    id.endsWith(`/${stripped}`) || stripProviderPrefix(id) === stripped
  ));
  if (!matches.length) return null;
  const preferred = aliases.length ? matches.find(([id]) => aliases.some((alias) => id.startsWith(alias))) : null;
  const chosen = preferred || matches.find(([id]) => !id.startsWith("opencode-go/")) || matches[0];
  return chosen?.[1] || null;
}

export function pricingForModel(model, { provider = "" } = {}) {
  const key = String(model || "").trim();
  if (!key) return null;
  if (isFreeModel(key)) return { input: 0, output: 0, cacheRead: 0 };
  if (isLocalProvider(provider)) return { input: 0, output: 0, cacheRead: 0, local: true };
  const raw = key.toLowerCase();
  const stripped = stripProviderPrefix(raw);
  for (const candidate of new Set([raw, stripped])) {
    if (MODEL_PRICING[candidate]) return MODEL_PRICING[candidate];
  }
  const dynamic = lookupCatalogPricing(key, { provider });
  if (dynamic) return dynamic;
  const exact = staticPricing(key, provider);
  if (exact) return exact;
  const candidate = stripProviderPrefix(key);
  for (const [pattern, input, output, cacheRead] of MODEL_PRICE_PATTERNS) {
    if (pattern.test(candidate)) return { input, output, cacheRead };
  }
  // Ollama-style local tags without an explicit provider (for legacy records).
  if (/:[a-z0-9._-]+$/i.test(key) && !/:free$/i.test(key)) {
    return { input: 0, output: 0, cacheRead: 0, local: true };
  }
  return null;
}

export function estimateUsageCost({ model, promptTokens = 0, cachedTokens = 0, completionTokens = 0, provider = "" } = {}) {
  const pricing = pricingForModel(model, { provider });
  if (!pricing) return null;
  const prompt = number(promptTokens);
  const cached = Math.min(number(cachedTokens), prompt);
  const fresh = Math.max(0, prompt - cached);
  const completion = number(completionTokens);
  return (fresh * pricing.input + cached * pricing.cacheRead + completion * pricing.output) / 1_000_000;
}

export function reportedCostFromResponse(value) {
  if (!value || typeof value !== "object") return 0;
  const sources = [];
  if (value.usage && typeof value.usage === "object") sources.push(value.usage);
  if (value.usage?.cost_details && typeof value.usage.cost_details === "object") sources.push(value.usage.cost_details);
  if (value.cost_details && typeof value.cost_details === "object") sources.push(value.cost_details);
  sources.push(value);
  const keys = ["cost", "total_cost", "cost_usd", "totalCost", "cost_in_usd", "upstream_inference_cost", "provider_cost"];
  for (const source of sources) {
    for (const key of keys) {
      const parsed = number(source?.[key]);
      if (parsed != null && parsed > 0) return parsed;
    }
  }
  return 0;
}

export function emptyUsage() {
  return {
    calls: 0,
    prompt_tokens: 0,
    completion_tokens: 0,
    total_tokens: 0,
    cache_read_tokens: 0,
    cache_write_tokens: 0,
    unpriced_calls: 0,
    unpriced_tokens: 0,
    cost_usd: 0,
    cost_estimated: false,
    models: {},
  };
}

function number(value) {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

function modelBucket(usage, model) {
  const key = String(model || "unknown");
  if (!usage.models[key]) {
    usage.models[key] = {
      calls: 0,
      prompt_tokens: 0,
      completion_tokens: 0,
      total_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      unpriced_calls: 0,
      unpriced_tokens: 0,
      cost_usd: 0,
    };
  }
  return usage.models[key];
}

export function addUsage(usage, {
  model = null,
  provider = "",
  promptTokens = 0,
  completionTokens = 0,
  totalTokens = 0,
  cachedTokens = 0,
  cacheWriteTokens = 0,
  cost = 0,
  calls = 1,
} = {}) {
  const target = usage || emptyUsage();
  const prompt = number(promptTokens);
  const completion = number(completionTokens);
  const total = number(totalTokens) || prompt + completion;
  const reportedCost = number(cost);
  const local = isLocalProvider(provider);
  const pricing = reportedCost > 0 ? null : pricingForModel(model, { provider });
  const estimatedCost = reportedCost > 0
    ? null
    : local
      ? 0
      : pricing
        ? estimateUsageCost({ model, promptTokens: prompt, cachedTokens, completionTokens: completion, provider })
        : null;
  const costValue = reportedCost > 0 ? reportedCost : (estimatedCost == null ? 0 : estimatedCost);
  const unpriced = reportedCost <= 0 && !local && estimatedCost == null;
  if (!unpriced && reportedCost <= 0 && estimatedCost != null && estimatedCost > 0) target.cost_estimated = true;
  target.calls += number(calls);
  target.prompt_tokens += prompt;
  target.completion_tokens += completion;
  target.total_tokens += total;
  target.cache_read_tokens += number(cachedTokens);
  target.cache_write_tokens += number(cacheWriteTokens);
  if (unpriced) {
    target.unpriced_calls += number(calls);
    target.unpriced_tokens += total;
  }
  target.cost_usd += costValue;
  const bucket = modelBucket(target, model);
  bucket.calls += number(calls);
  bucket.prompt_tokens += prompt;
  bucket.completion_tokens += completion;
  bucket.total_tokens += total;
  bucket.cache_read_tokens += number(cachedTokens);
  bucket.cache_write_tokens += number(cacheWriteTokens);
  if (unpriced) {
    bucket.unpriced_calls += number(calls);
    bucket.unpriced_tokens += total;
  }
  bucket.cost_usd += costValue;
  return target;
}

export function mergeUsage(base, addition) {
  const target = emptyUsage();
  for (const source of [base, addition]) {
    if (!source || typeof source !== "object") continue;
    target.calls += number(source.calls);
    target.prompt_tokens += number(source.prompt_tokens);
    target.completion_tokens += number(source.completion_tokens);
    target.total_tokens += number(source.total_tokens);
    target.cache_read_tokens += number(source.cache_read_tokens);
    target.cache_write_tokens += number(source.cache_write_tokens);
    target.unpriced_calls += number(source.unpriced_calls);
    target.unpriced_tokens += number(source.unpriced_tokens);
    target.cost_usd += number(source.cost_usd);
    target.cost_estimated = target.cost_estimated || Boolean(source.cost_estimated);
    for (const [model, bucket] of Object.entries(source.models || {})) {
      const current = modelBucket(target, model);
      current.calls += number(bucket.calls);
      current.prompt_tokens += number(bucket.prompt_tokens);
      current.completion_tokens += number(bucket.completion_tokens);
      current.total_tokens += number(bucket.total_tokens);
      current.cache_read_tokens += number(bucket.cache_read_tokens);
      current.cache_write_tokens += number(bucket.cache_write_tokens);
      current.unpriced_calls += number(bucket.unpriced_calls);
      current.unpriced_tokens += number(bucket.unpriced_tokens);
      current.cost_usd += number(bucket.cost_usd);
    }
  }
  return target;
}

export function publicUsage(value) {
  if (!value || typeof value !== "object") return emptyUsage();
  return mergeUsage(emptyUsage(), value);
}

/**
 * Recomputes cost and unpriced totals for stored usage records that predate
 * pricing support (or came from a provider that returned no cost). Existing
 * positive reported costs are preserved.
 */
export function backfillUsagePricing(value, { provider = "" } = {}) {
  if (!value || typeof value !== "object") return emptyUsage();
  const next = mergeUsage(emptyUsage(), value);
  const models = next.models || {};
  const keys = Object.keys(models);
  if (!keys.length) return next;
  let totalCost = 0;
  let estimated = Boolean(value.cost_estimated);
  let unpricedCalls = 0;
  let unpricedTokens = 0;
  for (const key of keys) {
    const bucket = models[key];
    const existingCost = number(bucket.cost_usd);
    if (existingCost > 0) {
      totalCost += existingCost;
      continue;
    }
    const local = isLocalProvider(provider);
    const pricing = pricingForModel(key, { provider });
    if (local || pricing) {
      const estimate = local
        ? 0
        : estimateUsageCost({
          model: key,
          provider,
          promptTokens: bucket.prompt_tokens,
          cachedTokens: bucket.cache_read_tokens,
          completionTokens: bucket.completion_tokens,
        });
      bucket.cost_usd = estimate || 0;
      bucket.unpriced_calls = 0;
      bucket.unpriced_tokens = 0;
      totalCost += bucket.cost_usd;
      if (!local && estimate > 0) estimated = true;
    } else {
      bucket.cost_usd = 0;
      bucket.unpriced_calls = number(bucket.calls);
      bucket.unpriced_tokens = number(bucket.total_tokens) || (number(bucket.prompt_tokens) + number(bucket.completion_tokens));
      unpricedCalls += bucket.unpriced_calls;
      unpricedTokens += bucket.unpriced_tokens;
    }
  }
  next.cost_usd = totalCost;
  next.cost_estimated = estimated;
  next.unpriced_calls = unpricedCalls;
  next.unpriced_tokens = unpricedTokens;
  return next;
}


export function hasUnpricedUsage(usage) {
  if (!usage || typeof usage !== "object") return false;
  return number(usage.unpriced_tokens) > 0 || number(usage.unpriced_calls) > 0;
}

export function usageCostText(usage, { decimals = 4 } = {}) {
  const cost = number(usage?.cost_usd);
  const estimated = Boolean(usage?.cost_estimated) && cost > 0;
  const unpriced = hasUnpricedUsage(usage);
  const format = (value) => `$${value.toFixed(decimals)}`;
  if (unpriced) {
    if (cost > 0) return `${estimated ? "~" : ""}${format(cost)} + unpriced tokens`;
    return "unpriced";
  }
  return `${estimated ? "~" : ""}${format(cost)}`;
}
