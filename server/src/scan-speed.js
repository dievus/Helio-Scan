export const DEFAULT_SCAN_SPEED = "fast";

// Deterministic reviews do not call a model. They are cheap enough to run in a
// separate light lane instead of waiting behind long AI reviews.
export function isDeterministicReview(review) {
  if (!review) return false;
  return review.review_mode_override === "deterministic" || review.scan_speed === "turbo";
}

export const SCAN_SPEEDS = ["turbo", "fast", "moderate", "slow", "deep"];

const PROFILES = {
  turbo: {
    id: "turbo",
    label: "Turbo",
    ai: "none",
    // Full deterministic APK depth (deep-links, JS bridge) without AI cost.
    depth: 3,
    coverageTarget: 0,
    toolBudget: 0,
    coverageLabel: "Deterministic only",
    findingTarget: "deterministic findings only",
    wallClockMs: 600000,
    enrich: true,
    enrichRepair: false,
    enrichRepairMax: 0,
    llmMaxFiles: 0,
    llmMaxBytes: 0,
    llmTimeoutMs: 0,
    agentMaxSteps: 0,
    agentMaxTokens: 0,
    agentFinalTimeoutMs: 0,
    agentToolOutputBytes: 0,
    agentTimeBudgetMs: 0,
    agentCheckpointEvery: 0,
    agentContextBytes: 0,
    maxPromptTokens: 0,
    opencodeTimeoutMs: 0,
    dispositionBatchSize: 1,
    dispositionMaxFindings: 0,
    enrichTimeoutMs: 0,
    estimated: "1–3 minutes",
    description: "Deterministic checks with source analysis and remediation guidance. No AI calls or tokens.",
  },
  fast: {
    id: "fast",
    label: "Fast",
    ai: "single-pass",
    depth: 1,
    coverageTarget: 0,
    toolBudget: 80,
    coverageLabel: "High-signal sample",
    findingTarget: "5-10 high-confidence findings, prioritising Critical and High",
    wallClockMs: 1800000,
    // All AI scan speeds use the same full enrichment/repair budget.
    enrich: true,
    enrichRepair: true,
    enrichRepairMax: 8,
    llmMaxFiles: 20,
    llmMaxBytes: 60000,
    llmTimeoutMs: 600000,
    agentMaxSteps: 0,
    agentMaxTokens: 0,
    agentFinalTimeoutMs: 0,
    agentToolOutputBytes: 0,
    agentTimeBudgetMs: 0,
    agentCheckpointEvery: 0,
    agentContextBytes: 0,
    maxPromptTokens: 0,
    opencodeTimeoutMs: 300000,
    dispositionBatchSize: 4,
    dispositionMaxFindings: 40,
    enrichTimeoutMs: 600000,
    estimated: "3-8 minutes",
    description: "One AI pass over the highest-priority evidence with full remediation patches and PoCs.",
  },
  moderate: {
    id: "moderate",
    label: "Moderate",
    ai: "agent",
    depth: 2,
    coverageTarget: 0.5,
    toolBudget: 140,
    coverageLabel: "At least 50% of reviewable files (value-ranked subset for APK)",
    findingTarget: "8-16 findings across all severities",
    wallClockMs: 1800000,
    // All AI scan speeds use the same full enrichment/repair budget.
    enrich: true,
    enrichRepair: true,
    enrichRepairMax: 8,
    llmMaxFiles: 40,
    llmMaxBytes: 120000,
    llmTimeoutMs: 600000,
    agentMaxSteps: 30,
    agentMaxTokens: 500000,
    agentFinalTimeoutMs: 180000,
    agentToolOutputBytes: 12000,
    // Tool-loop budget for the 50% coverage target. Keep merge finalization shorter;
    // when findings are already banked the agent skips merge and harvests leftovers.
    agentTimeBudgetMs: 420000,
    agentCheckpointEvery: 8,
    agentCheckpointTimeoutMs: 120000,
    agentContextBytes: 120000,
    maxPromptTokens: 24000,
    opencodeTimeoutMs: 480000,
    dispositionBatchSize: 4,
    dispositionMaxFindings: 60,
    enrichTimeoutMs: 600000,
    estimated: "5-10 minutes",
    description: "Bounded tool-driven AI review with full remediation patches and PoCs.",
  },
  slow: {
    id: "slow",
    label: "Thorough",
    ai: "agent",
    depth: 3,
    coverageTarget: 0.8,
    toolBudget: 220,
    coverageLabel: "At least 80% of reviewable files (value-ranked subset for APK)",
    findingTarget: "12-24 findings covering every review lane",
    wallClockMs: 2700000,
    enrich: true,
    enrichRepair: true,
    enrichRepairMax: 8,
    llmMaxFiles: 60,
    llmMaxBytes: 140000,
    llmTimeoutMs: 900000,
    agentMaxSteps: 90,
    agentMaxTokens: 2000000,
    agentFinalTimeoutMs: 360000,
    agentToolOutputBytes: 12000,
    agentTimeBudgetMs: 600000,
    agentCheckpointEvery: 10,
    agentCheckpointTimeoutMs: 120000,
    agentContextBytes: 140000,
    maxPromptTokens: 28000,
    opencodeTimeoutMs: 900000,
    dispositionBatchSize: 4,
    dispositionMaxFindings: 80,
    enrichTimeoutMs: 600000,
    estimated: "15-30 minutes",
    description: "Deeper AI review with remediation patches and PoCs.",
  },
  deep: {
    id: "deep",
    label: "Deep",
    ai: "agent",
    depth: 4,
    coverageTarget: 1,
    toolBudget: 400,
    coverageLabel: "All reviewable files targeted (100%; value-ranked subset for APK)",
    findingTarget: "18-35 findings covering every review lane, including concrete defense-in-depth and hardening issues",
    wallClockMs: 3600000,
    enrich: true,
    enrichRepair: true,
    enrichRepairMax: 8,
    llmMaxFiles: 100,
    llmMaxBytes: 200000,
    llmTimeoutMs: 900000,
    agentMaxSteps: 100,
    agentMaxTokens: 3000000,
    agentFinalTimeoutMs: 600000,
    agentToolOutputBytes: 12000,
    agentTimeBudgetMs: 1200000,
    agentCheckpointEvery: 10,
    agentCheckpointTimeoutMs: 120000,
    agentContextBytes: 160000,
    maxPromptTokens: 32000,
    opencodeTimeoutMs: 3600000,
    dispositionBatchSize: 4,
    dispositionMaxFindings: 120,
    enrichTimeoutMs: 600000,
    estimated: "20-50 minutes",
    description: "Maximum coverage and deepest AI review.",
  },
};

// The depth profile owns the default agent tool-call cap. An explicit
// non-zero operator setting overrides it; zero means "use the depth default".
export function effectiveAgentMaxSteps(profileSteps, overrideSteps) {
  const override = Number(overrideSteps);
  if (Number.isInteger(override) && override > 0) return override;
  return Math.max(0, Number(profileSteps) || 0);
}

export function isScanSpeed(value) {
  return SCAN_SPEEDS.includes(String(value || "").trim().toLowerCase());
}

export function resolveScanSpeed(value, fallback = DEFAULT_SCAN_SPEED) {
  const id = String(value || "").trim().toLowerCase();
  return PROFILES[id] || PROFILES[fallback] || PROFILES[DEFAULT_SCAN_SPEED];
}

export function scanSpeedCatalog() {
  return SCAN_SPEEDS.map((id) => {
    const profile = PROFILES[id];
    return {
      id: profile.id,
      label: profile.label,
      description: profile.description,
      estimated: profile.estimated,
      ai: profile.ai,
      depth: profile.depth,
      coverageTarget: profile.coverageTarget,
      coverageLabel: profile.coverageLabel,
      wallClockMs: profile.wallClockMs,
      enrich: profile.enrich,
    };
  });
}

export function apkDecodeProfileForSpeed(_speed) {
  // Deterministic and SAST checks must see the same decoded evidence at every
  // scan speed. A fast profile that only decompiled the primary DEX files made
  // source-backed deterministic checks depend on the AI speed setting. Speed
  // profiles now control only AI depth, coverage, and time budgets; APK source
  // decoding always uses the full DEX tree.
  return "full";
}

export function legacyScanSpeed(review = {}) {
  if (review.scan_speed) return resolveScanSpeed(review.scan_speed);
  if (review.review_mode_override === "deterministic") return resolveScanSpeed("turbo");
  return resolveScanSpeed(review.enrich === false ? "moderate" : "slow");
}
