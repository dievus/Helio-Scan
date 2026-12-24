/**
 * Static contracts for Android dynamic modules.
 *
 * A module is not "comprehensive" because it has a label. It must declare the
 * device/runtime preconditions, the framework adapters that can observe it,
 * and the coverage style used to decide whether it actually exercised the
 * target path. The execution and coverage code consume this metadata; the UI
 * and validation planner use it to explain what a run can and cannot test.
 */

export const COVERAGE_STATES = [
  "confirmed",
  "tested_negative",
  "not_exercised",
  "blocked",
  "not_applicable",
  "informational",
  "inconclusive",
];

const JAVA_ADAPTERS = ["android", "flutter", "react-native", "unity", "native", "webview"];

export const MODULE_META = {
  supply_chain: { coverage: "inventory", adapters: ["android"], preconditions: [] },
  login: { coverage: "setup", adapters: ["android", "flutter", "react-native", "unity"], preconditions: ["credentials"] },
  components: { coverage: "commands", adapters: ["android"], preconditions: ["device"], requiresExercise: true },
  component_matrix: { coverage: "inventory", adapters: ["android"], preconditions: [] },
  deep_links: { coverage: "commands", adapters: ["android"], preconditions: ["device"], requiresExercise: true },
  injection: { coverage: "commands", adapters: ["android"], preconditions: ["device"], noisy: true, requiresExercise: true },
  storage: { coverage: "commands", adapters: ["android"], preconditions: ["device"] },
  storage_deep: { coverage: "commands", adapters: ["android"], preconditions: ["device"] },
  backup: { coverage: "commands", adapters: ["android"], preconditions: ["device"] },
  crashes: { coverage: "monkey", adapters: ["android"], preconditions: ["device"], requiresExercise: true },
  webview: { coverage: "frida", adapters: ["android", "flutter", "webview"], preconditions: ["frida"], requiresExercise: true },
  network: { coverage: "network", adapters: ["android", "flutter", "react-native", "native"], preconditions: ["device", "proxy", "traffic"], requiresExercise: true },
  crypto: { coverage: "frida", adapters: ["android", "flutter", "native"], preconditions: ["frida"], requiresExercise: true },
  bypass: { coverage: "frida", adapters: ["android", "flutter", "react-native", "unity", "native"], preconditions: ["frida"], requiresExercise: true },
  play_requirements: { coverage: "frida", adapters: ["android"], preconditions: ["frida"], requiresExercise: true },
  native: { coverage: "frida", adapters: ["android", "flutter", "react-native", "unity", "native"], preconditions: ["frida"], requiresExercise: true },
  logging: { coverage: "frida", adapters: ["android", "flutter", "react-native"], preconditions: ["frida"], requiresExercise: true },
  pending_intents: { coverage: "frida", adapters: ["android"], preconditions: ["frida"], requiresExercise: true },
  deserialization: { coverage: "frida", adapters: ["android", "unity"], preconditions: ["frida"], requiresExercise: true },
  intent_redirection: { coverage: "frida", adapters: ["android"], preconditions: ["frida"], requiresExercise: true },
  clipboard: { coverage: "frida", adapters: ["android", "flutter"], preconditions: ["frida"], requiresExercise: true },
  screenshot: { coverage: "frida", adapters: ["android", "flutter"], preconditions: ["frida"], requiresExercise: true },
  tapjacking: { coverage: "frida", adapters: ["android", "flutter"], preconditions: ["frida"], requiresExercise: true },
  task_hijacking: { coverage: "static", adapters: ["android"], preconditions: [] },
  library_load: { coverage: "frida", adapters: ["android", "native"], preconditions: ["frida"], requiresExercise: true },
  java_hooks: { coverage: "frida", adapters: ["android"], preconditions: ["frida"], requiresExercise: true },
  method_tamper: { coverage: "frida", adapters: ["android"], preconditions: ["frida"], requiresExercise: true },
  native_hooks: { coverage: "frida", adapters: ["android", "flutter", "react-native", "unity", "native"], preconditions: ["frida"], requiresExercise: true },
  auth_token: { coverage: "frida", adapters: ["android", "flutter", "react-native"], preconditions: ["frida"], requiresExercise: true },
  api_calls: { coverage: "frida", adapters: ["android", "flutter", "react-native", "native"], preconditions: ["frida", "traffic"], requiresExercise: true },
  idor: { coverage: "frida", adapters: ["android", "flutter", "react-native"], preconditions: ["frida", "credentials", "traffic"], requiresExercise: true },
  ssl_pinning: { coverage: "frida", adapters: ["android", "flutter", "native"], preconditions: ["frida", "traffic"], requiresExercise: true },
  telephony: { coverage: "frida", adapters: ["android", "flutter"], preconditions: ["frida"], requiresExercise: true },
  runtime_probe: { coverage: "inventory", adapters: ["android", "flutter", "react-native", "unity", "native"], preconditions: ["frida"] },
  mono_hooks: { coverage: "frida", adapters: ["unity"], preconditions: ["frida"], requiresExercise: true },
  objection: { coverage: "recon", adapters: ["android"], preconditions: ["objection"] },
};

export function moduleContract(id = "", fallback = {}) {
  const meta = MODULE_META[id] || {};
  return {
    id,
    label: fallback.label || id,
    kind: fallback.kind || "commands",
    adapters: Array.isArray(meta.adapters) && meta.adapters.length ? meta.adapters : JAVA_ADAPTERS,
    preconditions: Array.isArray(meta.preconditions) ? meta.preconditions : [],
    coverage: meta.coverage || "commands",
    noisy: Boolean(meta.noisy),
    requiresExercise: Boolean(meta.requiresExercise),
    default: fallback.default !== false,
  };
}

export function moduleIds() {
  return Object.keys(MODULE_META);
}
