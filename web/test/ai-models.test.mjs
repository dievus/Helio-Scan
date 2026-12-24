import assert from "node:assert/strict";
import test from "node:test";
import { modelIdAllowedForProvider, modelsForProvider } from "../src/ai-models.js";

const settings = {
  models: [
    { id: "opencode-go/beam-contributor", provider: "opencode-go", name: "beam-contributor" },
    { id: "opencode/deepseek-v4.1-flash", provider: "opencode", name: "deepseek-v4.1-flash" },
    { id: "xai/grok-4.7", provider: "xai", name: "grok-4.7" },
    { id: "opencode-go/beam-contributor", provider: "opencode", name: "beam-contributor" },
    { id: "xai/grok-4.7", provider: "opencode", name: "grok-4.7" },
  ],
  provider_models: {
    opencode: [
      { id: "opencode-go/beam-contributor" },
      { id: "opencode/deepseek-v4.1-flash" },
      { id: "xai/grok-4.7" },
      { id: "qwen3.5:latest" },
      { id: "hf.co/mradermacher/model:latest" },
    ],
    ollama: [
      { id: "qwen3.5:latest" },
      { id: "hf.co/mradermacher/model:latest" },
      { id: "opencode-go/beam-contributor" },
    ],
    xai: [
      { id: "grok-4.7" },
      { id: "grok-4.6" },
      { id: "opencode/deepseek-v4.1-flash" },
    ],
    openai: [],
  },
};

test("each provider only lists models that belong to it", () => {
  assert.deepEqual(
    modelsForProvider(settings, "opencode").map((model) => model.id),
    ["opencode-go/beam-contributor", "opencode/deepseek-v4.1-flash"],
  );
  assert.deepEqual(
    modelsForProvider(settings, "ollama").map((model) => model.id),
    ["qwen3.5:latest", "hf.co/mradermacher/model:latest"],
  );
  assert.deepEqual(
    modelsForProvider(settings, "xai").map((model) => model.id),
    ["grok-4.7", "grok-4.6"],
  );
  assert.deepEqual(modelsForProvider(settings, "openai"), []);
  assert.deepEqual(modelsForProvider(settings, ""), []);
  // Local Ollama models whose names contain slashes must never leak into OpenCode.
  assert.equal(
    modelsForProvider({
      models: [{ id: "hf.co/mradermacher/model:latest", provider: "ollama" }],
      provider_models: {
        opencode: [{ id: "opencode/deepseek-v4.1-flash" }],
        ollama: [{ id: "hf.co/mradermacher/model:latest" }],
      },
    }, "opencode").some((model) => model.id.startsWith("hf.co/")),
    false,
  );
});

test("model ownership checks reject cross-provider identifiers", () => {
  assert.equal(modelIdAllowedForProvider("opencode", "opencode-go/glm-5.3"), true);
  assert.equal(modelIdAllowedForProvider("opencode", "opencode/glm-5.3"), true);
  assert.equal(modelIdAllowedForProvider("opencode", "xai/grok-4.7"), false);
  assert.equal(modelIdAllowedForProvider("opencode", "qwen3.5:latest"), false);
  assert.equal(modelIdAllowedForProvider("xai", "grok-4.7"), true);
  assert.equal(modelIdAllowedForProvider("xai", "xai/grok-4.7"), true);
  assert.equal(modelIdAllowedForProvider("xai", "opencode-go/glm-5.3"), false);
  assert.equal(modelIdAllowedForProvider("ollama", "hf.co/mradermacher/model:latest"), true);
  assert.equal(modelIdAllowedForProvider("ollama", "xai/grok-4.7"), false);
});
