import assert from "node:assert/strict";
import test from "node:test";

process.env.DATA_DIR = "/tmp/helio-scan-agent-context";
process.env.WORKSPACES_DIR = "/tmp/helio-scan-agent-context-ws";

const {
  compactAgentHistory,
  mergeAgentFindings,
  messagesAfterCheckpoint,
  findingFingerprint,
  finalizationPrompt,
  requeueCheckpointDigest,
  finalizationDigestSource,
  shouldAcceptEarlyAgentFinal,
  chunkCheckpointDigest,
  addReadRange,
  isReadRangeCovered,
  toolCallSignature,
  agentPrompt,
} = await import("../src/review/agent.js");
const { isOpenCodeProvider } = await import("../src/llm.js");
const { resolveScanSpeed } = await import("../src/scan-speed.js");

function history(pairs) {
  const messages = [
    { role: "system", content: "system prompt" },
    { role: "user", content: "user prompt" },
  ];
  for (let index = 0; index < pairs; index += 1) {
    messages.push({
      role: "assistant",
      content: "",
      tool_calls: [{ id: `call-${index}`, type: "function", function: { name: "read_file", arguments: "{}" } }],
    });
    messages.push({
      role: "tool",
      tool_call_id: `call-${index}`,
      content: JSON.stringify({ ok: true, path: `file-${index}.js`, content: "x".repeat(2000) }),
    });
  }
  return messages;
}

test("compacts old agent history without orphaning tool results", () => {
  const messages = history(30);
  const result = compactAgentHistory(messages, 5000);
  assert.equal(result.compacted, true);
  assert.ok(result.messages.length < messages.length);
  assert.equal(result.messages[0].role, "system");
  assert.equal(result.messages[1].role, "user");
  assert.equal(result.messages[2].role, "user");
  assert.match(result.messages[2].content, /Earlier tool activity/);
  assert.notEqual(result.messages[3]?.role, "tool");
  assert.ok(result.dropped > 0);
});

test("leaves small histories untouched", () => {
  const messages = history(1);
  const result = compactAgentHistory(messages, 200000);
  assert.equal(result.compacted, false);
  assert.equal(result.messages, messages);
});


test("recognizes OpenCode-family provider IDs", () => {
  assert.equal(isOpenCodeProvider("opencode"), true);
  assert.equal(isOpenCodeProvider("opencode-go"), true);
  assert.equal(isOpenCodeProvider("opencode_go"), true);
  assert.equal(isOpenCodeProvider("xai"), false);
});

test("merges checkpoint findings without dropping distinct evidence", () => {
  const a = { title: "Hardcoded key", severity: "high", evidence: [{ path: "a.java", line_start: 10 }] };
  const b = { title: "Hardcoded key", severity: "high", evidence: [{ path: "a.java", line_start: 10 }] };
  const c = { title: "Exported activity", severity: "medium", evidence: [{ path: "AndroidManifest.xml", line_start: 4 }] };
  const merged = mergeAgentFindings([a], [b, c]);
  assert.equal(merged.length, 2);
  assert.equal(findingFingerprint(a), findingFingerprint(b));
  assert.equal(merged[1].title, "Exported activity");
});

test("checkpoint rebuild keeps banked titles and recent tools", () => {
  const rebuilt = messagesAfterCheckpoint({
    system: "system",
    user: "user",
    bankedFindings: [{ title: "Trust-all TLS" }],
    readPaths: ["src/MainActivity.java"],
    unreadPaths: ["src/DeepLinkActivity.java", "src/CryptoHelper.java"],
    messages: history(4),
    historyBytes: 200000,
  });
  assert.equal(rebuilt[0].content, "system");
  assert.equal(rebuilt[1].content, "user");
  assert.match(rebuilt[2].content, /Checkpoint saved 1 finding/);
  assert.match(rebuilt[2].content, /Trust-all TLS/);
  assert.match(rebuilt[2].content, /Unread priority/);
  assert.match(rebuilt[2].content, /DeepLinkActivity\.java/);
  assert.match(rebuilt[2].content, /Do not re-read files already inspected/);
  assert.ok(rebuilt.some((message) => message.role === "tool"));
});

test("checkpoint prompts stay small so cloud providers can answer quickly", () => {
  const hugeFacts = {
    project: "AndroGoat",
    stack: "Android",
    stats: { files_scanned: 100, loc: 1000 },
    apk: {
      package_name: "owasp.sat.agoat",
      permissions: Array.from({ length: 80 }, (_, i) => `perm.${i}`),
      components: { activities: Array.from({ length: 40 }, (_, i) => ({ name: `.A${i}`, exported: true })) },
      dex: { urls: Array.from({ length: 40 }, (_, i) => `https://example.com/${i}`), secret_hits: [] },
    },
  };
  const toolHeavy = history(8);
  const checkpoint = finalizationPrompt(hugeFacts, { properties: { findings: { type: "array" } } }, toolHeavy, ["a.java"], {
    maxPromptTokens: 32000,
    findingTarget: "18-35 findings",
  }, null, { mode: "checkpoint", digestMessages: toolHeavy.slice(-6) });
  const tokens = Math.ceil((checkpoint.system.length + checkpoint.user.length) / 4);
  assert.ok(tokens < 8000, `checkpoint prompt too large: ~${tokens} tokens`);
  assert.equal(checkpoint.user.includes("APK STATIC FACTS:"), false);
});

test("agent scan speeds keep depth while enabling checkpoint banking", () => {
  const moderate = resolveScanSpeed("moderate");
  const thorough = resolveScanSpeed("slow");
  const deep = resolveScanSpeed("deep");
  assert.equal(moderate.agentMaxSteps, 30);
  assert.equal(thorough.agentMaxSteps, 90);
  assert.equal(deep.agentMaxSteps, 100);
  assert.equal(deep.coverageTarget, 1);
  assert.equal(moderate.agentCheckpointEvery, 8);
  assert.equal(thorough.agentCheckpointEvery, 10);
  assert.equal(deep.agentCheckpointEvery, 10);
  assert.equal(deep.agentCheckpointTimeoutMs, 120000);
  assert.ok(deep.maxPromptTokens >= thorough.maxPromptTokens);
  assert.ok(thorough.maxPromptTokens >= moderate.maxPromptTokens);
});

test("all AI scan speeds share the full Deep enrichment budget", () => {
  const deep = resolveScanSpeed("deep");
  for (const id of ["fast", "moderate", "slow", "deep"]) {
    const profile = resolveScanSpeed(id);
    assert.equal(profile.enrich, deep.enrich, `${id} enrich`);
    assert.equal(profile.enrichRepair, deep.enrichRepair, `${id} enrichRepair`);
    assert.equal(profile.enrichRepairMax, deep.enrichRepairMax, `${id} enrichRepairMax`);
    assert.equal(profile.enrichTimeoutMs, deep.enrichTimeoutMs, `${id} enrichTimeoutMs`);
  }
  assert.equal(resolveScanSpeed("turbo").enrichRepair, false);
});

test("failed checkpoint evidence is re-queued ahead of newer digests", () => {
  const slice = [{ role: "tool", content: "old-a" }, { role: "tool", content: "old-b" }];
  const newer = [{ role: "tool", content: "new-c" }];
  const queued = requeueCheckpointDigest(slice, newer);
  assert.deepEqual(queued.map((item) => item.content), ["old-a", "old-b", "new-c"]);
  assert.deepEqual(requeueCheckpointDigest([], newer), newer);
  assert.deepEqual(requeueCheckpointDigest(slice, null), slice);
});

test("finalization prefers unrecovered checkpoint evidence in the digest source", () => {
  const pending = [{ role: "tool", content: "retained-slice" }];
  const history = [{ role: "system", content: "sys" }, { role: "user", content: "ask" }];
  assert.deepEqual(finalizationDigestSource(pending, history)[0], pending[0]);
  assert.equal(finalizationDigestSource(pending, history).length, 3);
  assert.deepEqual(finalizationDigestSource([], history), history);
});

test("requeue after failed finalization still preserves leftover evidence order", () => {
  // Mirrors the leftover-reconcile restore path when the compact harvest aborts.
  const slice = [{ role: "tool", content: "leftover-a" }, { role: "assistant", content: "", tool_calls: [] }];
  const restored = requeueCheckpointDigest(slice, [{ role: "tool", content: "later" }]);
  assert.equal(restored[0].content, "leftover-a");
  assert.equal(restored.at(-1).content, "later");
  assert.equal(finalizationDigestSource(restored, []).length, 3);
});

test("deep coverage rejects voluntary early finals while budget remains", () => {
  assert.equal(shouldAcceptEarlyAgentFinal({
    coveragePercent: 55.6,
    coverageTarget: 1,
    stepsRemaining: 86,
    timeRemainingMs: 600000,
    earlyFinalNudges: 0,
  }), false);
  assert.equal(shouldAcceptEarlyAgentFinal({
    coveragePercent: 100,
    coverageTarget: 1,
    stepsRemaining: 86,
    timeRemainingMs: 600000,
  }), true);
  assert.equal(shouldAcceptEarlyAgentFinal({
    coveragePercent: 55.6,
    coverageTarget: 1,
    stepsRemaining: 86,
    timeRemainingMs: 600000,
    earlyFinalNudges: 3,
  }), true);
  assert.equal(shouldAcceptEarlyAgentFinal({
    coveragePercent: 55.6,
    coverageTarget: 1,
    stepsRemaining: 2,
    timeRemainingMs: 600000,
  }), true);
  assert.equal(shouldAcceptEarlyAgentFinal({
    coveragePercent: 55.6,
    coverageTarget: 0,
    stepsRemaining: 86,
    timeRemainingMs: 600000,
  }), true);
});

test("checkpoint digests stay single-shot for normal intervals and only split oversized dumps", () => {
  const interval = [];
  for (let index = 0; index < 10; index += 1) {
    interval.push({ role: "assistant", content: "", tool_calls: [{ id: `c${index}` }] });
    interval.push({ role: "tool", tool_call_id: `c${index}`, content: `{"ok":true,"path":"f${index}.java"}` });
  }
  // Routine 8–10 tool intervals must not fan out into serial LLM waits.
  assert.equal(chunkCheckpointDigest(interval, 16).length, 1);
  assert.equal(chunkCheckpointDigest(interval, 12).length, 1);

  const oversized = [];
  for (let index = 0; index < 30; index += 1) {
    oversized.push({ role: "assistant", content: "", tool_calls: [{ id: `o${index}` }] });
    oversized.push({ role: "tool", tool_call_id: `o${index}`, content: `{"ok":true,"path":"g${index}.java"}` });
  }
  const chunks = chunkCheckpointDigest(oversized, 16);
  assert.ok(chunks.length >= 2);
  assert.equal(chunks[0].filter((item) => item.role === "tool").length, 16);
  assert.deepEqual(chunkCheckpointDigest([], 16), []);
});


test("agent read-range tracking rejects repeated file reads", () => {
  let ranges = addReadRange([], 1, 250);
  assert.equal(isReadRangeCovered(ranges, 1, 100), true);
  assert.equal(isReadRangeCovered(ranges, 1, 500), false);
  ranges = addReadRange(ranges, 100, 500);
  assert.deepEqual(ranges, [[1, 500]]);
  assert.equal(isReadRangeCovered(ranges, 1, 500), true);
  assert.equal(isReadRangeCovered(ranges, 400, 600), false);
});

test("agent duplicate-call signatures normalize argument order and whitespace", () => {
  const left = toolCallSignature("grep", { path: "src", pattern: " token " });
  const right = toolCallSignature("grep", { pattern: "token", path: "src" });
  assert.equal(left, right);
  assert.notEqual(left, toolCallSignature("grep", { pattern: "secret", path: "src" }));
});

test("deep agent prompt includes the reviewable-file coverage checklist", () => {
  const prompt = agentPrompt({ project: "Example", stack: "Android", stats: {}, apk: null }, process.cwd(), { properties: { findings: { type: "array" } } }, {
    coverageTarget: 1,
    coverageFiles: ["src/A.java", "src/B.java"],
    coverageFileRows: [{ path: "src/A.java", lines: 40 }, { path: "src/B.java", lines: 12 }],
    agentMaxSteps: 100,
  });
  assert.match(prompt.user, /DEEP 100% COVERAGE TARGET/);
  assert.match(prompt.user, /Coverage checklist \(2 reviewable files\)/);
  assert.match(prompt.user, /src\/A\.java \(40 lines\)/);
  assert.match(prompt.system, /must read every file in the coverage checklist/);
});


test("agent prompt labels value-ranked APK coverage as high-value", () => {
  const prompt = agentPrompt({ project: "Example", stack: "Android", stats: {}, apk: null }, process.cwd(), { properties: { findings: { type: "array" } } }, {
    coverageTarget: 1,
    coveragePrioritized: true,
    coverageFiles: ["apk-facts/AndroidManifest.xml", "src/A.java"],
    coverageFileRows: [{ path: "apk-facts/AndroidManifest.xml", lines: 40 }, { path: "src/A.java", lines: 12 }],
    agentMaxSteps: 100,
  });
  assert.match(prompt.user, /2 high-value reviewable files/);
  assert.match(prompt.user, /per-file value indicator/);
});
