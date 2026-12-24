import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { compactJsonSchema, promptSchema } from "../src/review/schema.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fullSchema = JSON.parse(fs.readFileSync(path.join(here, "../../review-kit/schema/findings.schema.json"), "utf8"));

test("compact prompt schema preserves structure and drops prose", () => {
  const compact = compactJsonSchema(fullSchema);
  const fullPretty = JSON.stringify(fullSchema, null, 2);
  const compactText = JSON.stringify(compact);
  // The pretty schema is ~64 KB; the prompt only needs the shape.
  assert.ok(compactText.length < fullPretty.length / 3);
  assert.deepEqual(compact.required, fullSchema.required);
  assert.equal(compact.properties.findings.items.properties.id.type, "string");
  assert.equal(compact.properties.findings.items.properties.severity.enum.length, 5);
  assert.equal(compact.properties.findings.items.properties.rule_id.description, undefined);
  assert.ok(Object.keys(compact.properties).length >= 6);
});

test("promptSchema keeps the full schema when compact mode is off", () => {
  assert.equal(promptSchema(fullSchema, false), fullSchema);
});

test("compact agent and single-pass prompts fit a 16k local context", async () => {
  const os = await import("node:os");
  const { buildPrompt } = await import("../src/review/analyze.js");
  const { agentPrompt } = await import("../src/review/agent.js");
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "prompt-budget-"));
  try {
    for (let index = 0; index < 8; index += 1) {
      fs.writeFileSync(path.join(repo, `File${index}.java`), `class File${index} { String value = "${"x".repeat(800)}"; }\n`);
    }
    const context = {
      project: "demo",
      stack: "Android (Native/JNI)",
      stats: { files_scanned: 8, loc: 6400 },
      audits: [],
      apk: {
        package: "com.example.demo",
        format: "apk",
        app_name: "Demo",
        components: {
          activities: Array.from({ length: 8 }, (_, index) => ({ name: `com.example.demo.Activity${index}`, exported: true })),
          services: Array.from({ length: 4 }, (_, index) => ({ name: `com.example.demo.Service${index}`, exported: true })),
          receivers: [],
          providers: [],
        },
        permissions: Array.from({ length: 30 }, (_, index) => `android.permission.PERMISSION_${index}`),
        dex: {
          urls: Array.from({ length: 20 }, (_, index) => ({ scheme: "https", url: `https://example.com/${index}` })),
          secret_hits: Array.from({ length: 10 }, (_, index) => ({ type: "key", redacted: `***${index}` })),
          api_hits: {},
        },
        flags: {},
        signing: {},
        defenses: {},
        native_libraries: [],
      },
    };
    const tokens = (prompt) => Math.ceil((prompt.system.length + prompt.user.length) / 4);
    const fullAgent = agentPrompt(context, repo, fullSchema, { compactPrompt: false }, null);
    const compactAgent = agentPrompt(context, repo, fullSchema, { compactPrompt: true, maxPromptTokens: 12000 }, null);
    assert.ok(tokens(compactAgent) < tokens(fullAgent));
    assert.ok(tokens(compactAgent) <= 12000, `agent prompt is ${tokens(compactAgent)} tokens`);
    const { config } = await import("../src/config.js");
    config.reviewKitDir = path.resolve(here, "../../review-kit");
    const fullSingle = buildPrompt(context, repo, { llmMaxFiles: 8, llmMaxBytes: 100000 }, null);
    const compactSingle = buildPrompt(context, repo, { compactPrompt: true, llmMaxFiles: 8, llmMaxBytes: 18000, maxPromptTokens: 12000 }, null);
    assert.ok(tokens(compactSingle) < tokens(fullSingle));
    assert.ok(tokens(compactSingle) <= 12000, `single-pass prompt is ${tokens(compactSingle)} tokens`);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("compact agent prompt trims huge APK heaps and coverage checklists to the token budget", async () => {
  const os = await import("node:os");
  const { agentPrompt } = await import("../src/review/agent.js");
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "prompt-budget-deep-"));
  try {
    for (let index = 0; index < 4; index += 1) {
      fs.writeFileSync(path.join(repo, `File${index}.java`), `class File${index} {}\n`);
    }
    const rows = Array.from({ length: 1233 }, (_, index) => ({
      path: `_decompiled/sources/com/example/deepfeature/ui/Screen${String(index).padStart(4, "0")}Controller.java`,
      lines: 120,
    }));
    const context = {
      project: "demo",
      stack: "Android (Native/JNI)",
      stats: { files_scanned: 1234, loc: 120000 },
      audits: [],
      apk: {
        package: "com.example.demo",
        format: "apk",
        app_name: "Demo",
        components: {
          activities: Array.from({ length: 120 }, (_, index) => ({ name: `com.example.demo.Activity${index}`, exported: index % 2 === 0 })),
          services: Array.from({ length: 40 }, (_, index) => ({ name: `com.example.demo.Service${index}`, exported: true })),
          receivers: Array.from({ length: 40 }, (_, index) => ({ name: `com.example.demo.Receiver${index}`, exported: true })),
          providers: Array.from({ length: 20 }, (_, index) => ({ name: `com.example.demo.Provider${index}`, exported: true })),
        },
        permissions: Array.from({ length: 80 }, (_, index) => `android.permission.PERMISSION_${index}`),
        dex: {
          urls: Array.from({ length: 300 }, (_, index) => ({ scheme: index % 2 ? "https" : "http", url: `https://example.com/${index}` })),
          secret_hits: Array.from({ length: 60 }, (_, index) => ({ type: "key", redacted: `***${index}` })),
          api_hits: Object.fromEntries(Array.from({ length: 500 }, (_, index) => [
            `com.example.demo.ApiCall${index}`,
            Array.from({ length: 30 }, (__, n) => `com.example.demo.Location${index}_${n}`),
          ])),
          files: 20,
          strings: 10000,
        },
        flags: {},
        signing: {},
        defenses: {},
        native_libraries: ["lib/arm64-v8a/libdemo.so"],
      },
    };
    const limits = {
      compactPrompt: true,
      maxPromptTokens: 12000,
      reservedPromptTokens: 1500,
      promptCharsPerToken: 3.4,
      coverageTarget: 1,
      coveragePrioritized: true,
      coverageFiles: rows.map((row) => row.path),
      coverageFileRows: rows,
      agentMaxSteps: 100,
    };
    const prompt = agentPrompt(context, repo, fullSchema, limits, null);
    const tokens = Math.ceil((prompt.system.length + prompt.user.length) / 4);
    assert.ok(tokens <= 12000, `compact agent prompt is ${tokens} tokens`);
    assert.match(prompt.user, /Coverage checklist \(\d+ of 1233 high-value reviewable files\)/);
    assert.match(prompt.user, /remaining reviewable files/);
    assert.match(prompt.user, /com\.example\.demo/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("agent finalization uses a compact digest instead of the full history", async () => {
  const { finalizationPrompt } = await import("../src/review/agent.js");
  const messages = [];
  for (let index = 0; index < 60; index += 1) {
    messages.push({ role: "assistant", content: `Checked component ${index}` });
    messages.push({ role: "tool", content: JSON.stringify({ ok: true, path: `File${index % 8}.java`, content: "x".repeat(1200) }) });
  }
  const readPaths = new Set(Array.from({ length: 60 }, (_, index) => `File${index}.java`));
  const context = { project: "demo", stack: "Android (Native/JNI)", stats: { files_scanned: 60, loc: 10000 } };
  const prompt = finalizationPrompt(context, fullSchema, messages, readPaths, { compactPrompt: true, maxPromptTokens: 12000 }, null);
  const tokens = Math.ceil((prompt.system.length + prompt.user.length) / 4);
  assert.ok(tokens <= 12000, `finalization prompt is ${tokens} tokens`);
  assert.match(prompt.user, /"findings"/);
  assert.doesNotMatch(prompt.user, /"residual_risks"\s*:/);
});

test("findings-only finalization wraps a non-empty metadata scope", async () => {
  const { wrapFindingsOnly } = await import("../src/review/agent.js");
  const wrapped = wrapFindingsOnly({ findings: [{ title: "Example", impact: "Impact", evidence: [] }] }, { project: "demo" });
  assert.ok(Array.isArray(wrapped.metadata.scope));
  assert.ok(wrapped.metadata.scope.length > 0);
  assert.deepEqual(wrapped.metadata.scope, ["demo Android package"]);
  assert.equal(wrapped.findings.length, 1);
});

test("full finalization documents also get a non-empty scope", async () => {
  const { wrapFindingsOnly } = await import("../src/review/agent.js");
  const wrapped = wrapFindingsOnly({
    metadata: { scope: [] },
    summary: { release_recommendation: "conditional" },
    findings: [{ title: "Example", impact: "Impact", evidence: [] }],
  }, { project: "demo" });
  assert.deepEqual(wrapped.metadata.scope, ["demo Android package"]);
});

test("empty finalization findings do not fabricate a summary action finding", async () => {
  const { wrapFindingsOnly } = await import("../src/review/agent.js");
  const parsed = { findings: [] };
  assert.equal(wrapFindingsOnly(parsed, { project: "demo" }), parsed);
});
