import assert from "node:assert/strict";
import test from "node:test";

import {
  addUsage,
  backfillUsagePricing,
  emptyUsage,
  estimateUsageCost,
  hasUnpricedUsage,
  mergeUsage,
  pricingForModel,
  reportedCostFromResponse,
  usageCostText,
} from "../src/review/usage.js";
import {
  lookupPricingInCatalog,
  pricingFromOpenRouterPayload,
} from "../src/pricing-catalog.js";

test("direct xAI and OpenAI models get a non-zero estimated cost", () => {
  const grok = estimateUsageCost({
    model: "grok-4.7",
    provider: "xai",
    promptTokens: 1_000_000,
    completionTokens: 100_000,
  });
  assert.ok(grok > 0);
  const grokUsage = addUsage(emptyUsage(), {
    model: "xai/grok-4.7",
    provider: "xai",
    promptTokens: 1_000,
    completionTokens: 500,
  });
  assert.ok(grokUsage.cost_usd > 0);
  assert.equal(grokUsage.cost_estimated, true);
  assert.equal(grokUsage.unpriced_tokens, 0);
  assert.match(usageCostText(grokUsage), /^~\$/);

  const openai = addUsage(emptyUsage(), {
    model: "gpt-5",
    provider: "openai",
    promptTokens: 10_000,
    completionTokens: 2_000,
  });
  assert.ok(openai.cost_usd > 0);
  assert.equal(openai.unpriced_tokens, 0);
});

test("Ollama local models are priced at zero, not unpriced", () => {
  const usage = addUsage(emptyUsage(), {
    model: "qwen3.5-9b-abliterated:latest",
    provider: "ollama",
    promptTokens: 5000,
    completionTokens: 1000,
  });
  assert.equal(usage.cost_usd, 0);
  assert.equal(usage.unpriced_tokens, 0);
  assert.equal(hasUnpricedUsage(usage), false);
  assert.equal(usageCostText(usage), "$0.0000");
});

test("an unknown remote model is marked unpriced instead of misleading $0.00", () => {
  const usage = addUsage(emptyUsage(), {
    model: "mystery-remote-model-9000",
    provider: "openai",
    promptTokens: 1200,
    completionTokens: 300,
  });
  assert.equal(usage.cost_usd, 0);
  assert.equal(usage.unpriced_calls, 1);
  assert.equal(usage.unpriced_tokens, 1500);
  assert.equal(hasUnpricedUsage(usage), true);
  assert.equal(usageCostText(usage), "unpriced");
  const merged = mergeUsage(emptyUsage(), usage);
  assert.equal(merged.unpriced_tokens, 1500);
});

test("provider-reported cost is preferred over estimation", () => {
  const reported = reportedCostFromResponse({
    usage: { prompt_tokens: 100, completion_tokens: 20, cost: 0.00042 },
  });
  assert.equal(reported, 0.00042);
  const usage = addUsage(emptyUsage(), {
    model: "gpt-5",
    provider: "openai",
    promptTokens: 100,
    completionTokens: 20,
    cost: reported,
  });
  assert.equal(usage.cost_usd, 0.00042);
  assert.equal(usage.cost_estimated, false);
  assert.equal(usage.unpriced_tokens, 0);
});

test("OpenRouter pricing payload converts per-token prices to per-million USD", () => {
  const models = pricingFromOpenRouterPayload({
    data: [
      { id: "x-ai/grok-4.7", pricing: { prompt: "0.000002", completion: "0.000006", input_cache_read: "0.0000005" } },
      { id: "openai/gpt-6.3-astra-20261211", pricing: { prompt: "0.000008", completion: "0.00004", input_cache_read: "0.0000004" } },
      { id: "free/sample:free", pricing: { prompt: "0", completion: "0" } },
    ],
  });
  assert.equal(models["x-ai/grok-4.7"].input, 2);
  assert.equal(models["x-ai/grok-4.7"].output, 6);
  assert.equal(models["x-ai/grok-4.7"].cacheRead, 0.5);
  assert.equal(lookupPricingInCatalog(models, "grok-4.7", { provider: "xai" }).output, 6);
  assert.equal(lookupPricingInCatalog(models, "gpt-6.3-astra", { provider: "openai" }).input, 8);
  assert.equal(lookupPricingInCatalog(models, "gpt-6.3-astra-20261211", { provider: "openai" }).output, 40);
});

test("free model names resolve to zero cost rather than unpriced", () => {
  const pricing = pricingForModel("opencode/minimax-m3.1-flash-free");
  assert.deepEqual(pricing, { input: 0, output: 0, cacheRead: 0 });
  const usage = addUsage(emptyUsage(), {
    model: "opencode/minimax-m3.1-flash-free",
    provider: "opencode",
    promptTokens: 500,
    completionTokens: 100,
  });
  assert.equal(usage.unpriced_tokens, 0);
  assert.equal(usage.cost_usd, 0);
});


test("historical xAI usage with zero cost is backfilled from the pricing table", () => {
  const historical = {
    calls: 2,
    prompt_tokens: 1_000_000,
    completion_tokens: 100_000,
    total_tokens: 1_100_000,
    cost_usd: 0,
    cost_estimated: false,
    models: {
      "grok-4.7": {
        calls: 2,
        prompt_tokens: 1_000_000,
        completion_tokens: 100_000,
        total_tokens: 1_100_000,
        cache_read_tokens: 0,
        cost_usd: 0,
      },
    },
  };
  const usage = backfillUsagePricing(historical, { provider: "xai" });
  // 1M input at $2/M + 0.1M output at $6/M = $2.60.
  assert.ok(Math.abs(usage.cost_usd - 2.6) < 0.0001);
  assert.equal(usage.cost_estimated, true);
  assert.equal(usage.unpriced_tokens, 0);
  assert.match(usageCostText(usage), /^~\$2\.6000$/);

  const unknown = backfillUsagePricing({
    calls: 1,
    prompt_tokens: 100,
    completion_tokens: 20,
    total_tokens: 120,
    models: { "unknown-remote": { calls: 1, prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 } },
  }, { provider: "openai" });
  assert.equal(unknown.unpriced_tokens, 120);
  assert.equal(usageCostText(unknown), "unpriced");
});
