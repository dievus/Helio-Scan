import test from "node:test";
import assert from "node:assert/strict";
import { resolveReviewAiDisplay } from "../src/ai-display.js";

const ollamaSettings = {
  llm_provider: "ollama",
  llm_model: "qwen3.5-9b-abliterated:latest",
  platform_default_provider: "ollama",
  platform_default_model: "qwen3.5-9b-abliterated:latest",
  provider_config: {
    ollama: { model: "qwen3.5-9b-abliterated:latest", base_url: "" },
  },
  provider_models: {
    ollama: [
      { id: "hf.co/mradermacher/DeepSeek-V4-Pro-Qwen3.5-4B-UNCENSORED-heretic-GGUF:latest" },
      { id: "qwen3.5-9b-abliterated:latest" },
      { id: "qwen3.8:latest" },
    ],
  },
};

test("inherited Ollama display uses the configured platform default, not the first cached model", () => {
  const display = resolveReviewAiDisplay({
    review: { status: "running", ai_provider: null, ai_model: null },
    settings: ollamaSettings,
    liveRun: true,
  });
  assert.equal(display.providerKey, "ollama");
  assert.equal(display.providerDisplay, "Ollama");
  assert.equal(display.modelLabel, "qwen3.5-9b-abliterated:latest");
});

test("pinned review model wins and provider mismatch is surfaced", () => {
  const pinned = resolveReviewAiDisplay({
    review: { status: "running", ai_provider: "ollama", ai_model: "qwen3.8:latest" },
    settings: ollamaSettings,
    liveRun: true,
  });
  assert.equal(pinned.modelLabel, "qwen3.8:latest");
  assert.equal(pinned.modelMismatch, false);

  const mismatch = resolveReviewAiDisplay({
    review: { status: "running", ai_provider: "ollama", ai_model: "opencode/deepseek-v4.1-flash" },
    settings: ollamaSettings,
    liveRun: false,
  });
  assert.equal(mismatch.modelMismatch, true);
  assert.equal(mismatch.modelLabel, "qwen3.5-9b-abliterated:latest");
});
