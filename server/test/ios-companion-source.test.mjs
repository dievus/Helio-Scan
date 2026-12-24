import assert from "node:assert/strict";
import test from "node:test";

import { buildScanRuleCatalog, resolveScanRuleAiDefaults, scanRuleFirewall } from "../src/review/scan-rules.js";

function catalogFor({ companionSource }) {
  return buildScanRuleCatalog({
    review: { filename: "allsafe-ios.ipa" },
    context: { ios: { bundle_id: "com.example.allsafe" }, companion_source: companionSource },
    speed: { ai: "opencode" },
    mode: "opencode",
  });
}

test("iOS package with companion source activates the source review lanes", () => {
  const catalog = catalogFor({ companionSource: true });
  const sourceGroup = catalog.ai.groups.find((group) => group.id === "ai.lanes.source");
  assert.ok(sourceGroup);
  assert.equal(sourceGroup.active, true);
  assert.equal(sourceGroup.label, "Source review lanes (companion)");
  assert.ok(sourceGroup.rules.every((rule) => rule.status === "active"));
  const sourceRules = catalog.deterministic.groups.flatMap((group) => group.rules)
    .filter((rule) => /^det\.app\.(?!cve$)/.test(String(rule.id || "")));
  assert.ok(sourceRules.length > 0);
  assert.ok(sourceRules.every((rule) => rule.status === "active"));
});

test("iOS package without companion source keeps source lanes inactive", () => {
  const catalog = catalogFor({ companionSource: false });
  const sourceGroup = catalog.ai.groups.find((group) => group.id === "ai.lanes.source");
  assert.ok(sourceGroup);
  assert.equal(sourceGroup.active, false);
  const sourceRules = catalog.deterministic.groups.flatMap((group) => group.rules)
    .filter((rule) => /^det\.app\.(?!cve$)/.test(String(rule.id || "")));
  assert.ok(sourceRules.every((rule) => rule.status === "not_applicable"));
});

test("scan rules reflect the actual provider, model, and raw credential setting", () => {
  const ollama = buildScanRuleCatalog({
    review: {
      filename: "sample.xapk",
      ai_provider: "ollama",
      ai_model: "qwen3.5-9b-abliterated:latest",
      ai_credentials_and_secrets: true,
      scan_speed: "deep",
    },
    context: { apk: { package: "com.example.sample" } },
    speed: { id: "deep", label: "Deep", ai: "agent" },
  });
  assert.equal(ollama.review.mode, "ai");
  assert.equal(ollama.review.provider, "ollama");
  assert.equal(ollama.review.model, "qwen3.5-9b-abliterated:latest");
  assert.equal(ollama.firewall.raw_credentials_to_ai, true);
  assert.equal(ollama.firewall.sanitized_ai_workspace, false);

  const withheld = buildScanRuleCatalog({
    review: { filename: "sample.zip", ai_credentials_and_secrets: false },
    context: {},
    speed: { id: "deep", label: "Deep", ai: "agent" },
  });
  assert.notEqual(withheld.review.mode, "opencode");
  assert.equal(withheld.firewall.raw_credentials_to_ai, false);
  assert.equal(withheld.firewall.sanitized_ai_workspace, true);
});

test("scan rules inherit global Ollama model and honor project raw-secret access", () => {
  const defaults = resolveScanRuleAiDefaults({
    review: { filename: "app.xapk" },
    project: { ai_provider: null, ai_model: null },
    settings: {
      llm_provider: "ollama",
      platform_default_provider: "ollama",
      platform_default_model: "qwen3.5-9b-abliterated:latest",
      provider_config: { ollama: { model: "qwen3.5-9b-abliterated:latest" } },
      provider_models: { ollama: [{ id: "first-cached-model" }, { id: "qwen3.5-9b-abliterated:latest" }] },
    },
  });
  assert.equal(defaults.provider, "ollama");
  assert.equal(defaults.model, "qwen3.5-9b-abliterated:latest");
  assert.equal(scanRuleFirewall({
    ai_credentials_and_secrets: true,
    ai_secret_access: false,
  }, { mode: "agent" }).raw_credentials_to_ai, true);
});
