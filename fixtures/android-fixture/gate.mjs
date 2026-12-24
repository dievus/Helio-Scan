#!/usr/bin/env node
// Checkpoint gate: run the real Android fixture through the real planner and
// runner, then assert the expected module matrix. This script executes inside
// the API container, where the server planner is available and the review
// volume is shared with the runner.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const reviewId = process.env.FIXTURE_REVIEW_ID || "helio-fixture-gate";
const apkPath = process.env.FIXTURE_APK || `/app/data/reviews/${reviewId}/upload.zip`;
const expectedPath = process.env.FIXTURE_EXPECTED || "/tmp/android-fixture/expected.json";
const only = String(process.env.FIXTURE_MODULES || "").split(",").map((item) => item.trim()).filter(Boolean);

const expected = JSON.parse(fs.readFileSync(expectedPath, "utf8"));
const { analyzeApk } = await import("/app/server/src/review/apk.js");
const { buildAndroidSuite, androidModuleCoverage, ANDROID_SUITE_CATALOG } = await import("/app/server/src/dynamic/android-suite.js");
const { runAndroidSuite } = await import("/app/server/src/dynamic/android-runner.js");
const { detectFrameworkProfile } = await import("/app/server/src/review/frameworks.js");

if (!fs.existsSync(apkPath)) {
  console.error(`fixture APK missing at ${apkPath}`);
  process.exit(2);
}

console.log(`[fixture] analyzing ${apkPath}`);
const apk = await analyzeApk({ filePath: apkPath, skipDecompile: true, timeoutMs: 180000 });
if (!apk?.package) {
  console.error("fixture analysis failed", apk?.errors || apk);
  process.exit(2);
}
if (!apk.framework_profile) apk.framework_profile = detectFrameworkProfile(apk);
console.log(`[fixture] package=${apk.package} framework=${apk.framework_profile?.primary?.id || "android"} activities=${(apk.components?.activities || []).length} providers=${(apk.components?.providers || []).length} min=${apk.min_sdk} target=${apk.target_sdk}`);

const catalogIds = new Set(ANDROID_SUITE_CATALOG.map((item) => item.id));
const requested = Object.keys(expected.modules).filter((id) => catalogIds.has(id) && (!only.length || only.includes(id)));
const plan = buildAndroidSuite({
  context: { apk },
  requested,
  allowStateChanging: true,
  findings: [],
  hasCredentials: false,
  credentials: null,
  review: { id: reviewId, package: apk.package },
});
plan.modules = plan.modules.filter((module) => requested.includes(module.base_id || module.id));
if (!plan.modules.length) {
  console.error("planner selected no fixture modules");
  process.exit(2);
}
console.log(`[fixture] modules: ${plan.modules.map((module) => `${module.id}/${module.kind}`).join(", ")}`);

const started = Date.now();
const deviceMode = process.env.FIXTURE_DEVICE_MODE || "emulator";
const apiLevel = Number(process.env.FIXTURE_API_LEVEL || 34);
let result;
let replayEvidence = null;
if (process.env.FIXTURE_DIRECT_RUNNER !== "0") {
  // The fixture gate targets the shared runner directly. Per-review runner
  // containers are exercised by the infrastructure smoke test; using the
  // shared runner keeps this gate focused on module correctness and avoids a
  // second emulator consuming the same KVM device.
  const base = String(process.env.ANDROID_RUNNER_URL || "").replace(/\/+$/, "");
  const token = process.env.ANDROID_RUNNER_TOKEN || "";
  if (!base) throw new Error("ANDROID_RUNNER_URL is not configured in the API container.");
  // Node's fetch/undici enforces a 300s headers timeout. A full module suite
  // can legitimately take much longer, so use a plain HTTP request for the
  // suite call and only its explicit timeout applies.
  const postJsonLong = (urlString, body, timeoutMs) => new Promise((resolve, reject) => {
    const url = new URL(urlString);
    const data = JSON.stringify(body);
    const request = http.request({
      hostname: url.hostname,
      port: url.port || 80,
      path: url.pathname + url.search,
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(data),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      timeout: timeoutMs,
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let payload = {};
        try { payload = JSON.parse(text); } catch { payload = { error: text.slice(0, 500) }; }
        if (response.statusCode < 200 || response.statusCode >= 300) {
          reject(new Error(`${url.pathname} returned HTTP ${response.statusCode}: ${payload.error || ""}`));
          return;
        }
        resolve(payload);
      });
    });
    request.on("timeout", () => request.destroy(new Error(`${url.pathname} timed out after ${timeoutMs}ms`)));
    request.on("error", reject);
    request.end(data);
  });
  const call = async (pathname, body, timeoutMs = 120000) => {
    const response = await fetch(`${base}${pathname}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(`${pathname} returned HTTP ${response.status}: ${payload.error || ""}`);
    return payload;
  };
  let payload;
  if (process.env.FIXTURE_WAIT_EXISTING === "1") {
    // The suite can outlive the HTTP client that started it (API restart,
    // host sleep). Poll the runner's retained progress instead of starting a
    // second suite on the same device.
    for (let attempt = 0; attempt < 720; attempt += 1) {
      const progress = await fetch(`${base}/suite/status?review_id=${encodeURIComponent(reviewId)}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      }).then((response) => response.json()).catch(() => null);
      if (progress?.status && progress.status !== "running") {
        payload = progress.result && Array.isArray(progress.result.modules) ? progress.result : progress;
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 5000));
    }
    if (!payload) throw new Error("The running fixture suite did not finish in time.");
    console.log(`[fixture] collected existing suite status=${payload.status || "unknown"} modules=${(payload.modules || []).length}`);
  } else {
    await call("/device/start", { review_id: reviewId, lease: true, mode: deviceMode, api_level: apiLevel }, 180000);
    for (let attempt = 0; attempt < 240; attempt += 1) {
      const health = await fetch(`${base}/health`, { headers: token ? { Authorization: `Bearer ${token}` } : {} }).then((r) => r.json()).catch(() => null);
      if (health?.ready && !health?.booting && (deviceMode === "external" || Number(health?.api_level) === apiLevel)) break;
      if (attempt === 239) throw new Error("The shared runner device did not become ready.");
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
    payload = await postJsonLong(`${base}/suite`, {
      review_id: reviewId,
      apk_path: `reviews/${reviewId}/upload.zip`,
      filename: "helio-fixture.apk",
      package_name: apk.package,
      launcher_activity: plan.launcherActivity || null,
      modules: plan.modules,
      exercise: plan.exercise && Array.isArray(plan.exercise.steps) ? plan.exercise : null,
      gate_hints: Array.isArray(plan.gateHints) ? plan.gateHints : null,
      allow_state_changing: true,
      credentials: null,
      api_level: apiLevel,
      device_mode: deviceMode,
      use_installed_app: false,
      install_external: false,
      keep_installed: false,
      cleanup_installed: deviceMode !== "external",
      cleanup_third_party: false,
      clear_app_data: true,
      reset_gate: true,
    }, 45 * 60 * 1000);
  }
  result = { ...payload, status: payload.status || "completed", modules: Array.isArray(payload.modules) ? payload.modules : [] };
  if (process.env.FIXTURE_WAIT_EXISTING === "1") {
    // The retained suite result may outlive the device lease (idle stop). The
    // proxy replay endpoint requires a lease, so claim the device again before
    // exercising object-level authorization.
    await call("/device/start", { review_id: reviewId, lease: true, mode: deviceMode, api_level: apiLevel }, 180000).catch(() => null);
    for (let attempt = 0; attempt < 120; attempt += 1) {
      const health = await fetch(`${base}/health`, { headers: token ? { Authorization: `Bearer ${token}` } : {} }).then((r) => r.json()).catch(() => null);
      if (health?.ready && !health?.booting) break;
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
  // Exercise the IDOR replay path before releasing the device lease. The
  // fixture server returns different data for /api/users/1 and /api/users/2;
  // a replay from outside the app must reproduce that differential.
  const apiModule = (result.modules || []).find((module) => module.id === "api_calls");
  const candidate = (apiModule?.observations || []).find((item) => item.type === "api.replay_candidate" && item.url && item.segment);
  if (candidate) {
    const tamperedUrl = String(candidate.url).replace(
      new RegExp(`/${String(candidate.segment).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=/|$)`),
      `/${String(candidate.suggested || "2")}`,
    );
    try {
      const original = await call("/device/proxy/replay", {
        review_id: reviewId,
        method: candidate.method || "GET",
        url: candidate.url,
        headers: candidate.headers || {},
        body: candidate.body || null,
      });
      const tampered = await call("/device/proxy/replay", {
        review_id: reviewId,
        method: candidate.method || "GET",
        url: tamperedUrl,
        headers: candidate.headers || {},
        body: candidate.body || null,
      });
      replayEvidence = {
        url: candidate.url,
        tampered_url: tamperedUrl,
        original_status: original.status,
        tampered_status: tampered.status,
        original_excerpt: String(original.body || original.body_excerpt || "").slice(0, 200),
        tampered_excerpt: String(tampered.body || tampered.body_excerpt || "").slice(0, 200),
        different: Number(original.status) === 200 && Number(tampered.status) === 200
          && (String(original.body || "") !== String(tampered.body || "")
            || Number(original.body_bytes) !== Number(tampered.body_bytes)),
      };
    } catch (error) {
      replayEvidence = { error: String(error?.message || error) };
    }
  }
  await call("/device/stop", { review_id: reviewId }, 60000).catch(() => null);
} else {
  result = await runAndroidSuite({ ...plan, modules: plan.modules }, {
    reviewId,
    filename: "helio-fixture.apk",
    packageName: apk.package,
    allowStateChanging: true,
    credentials: null,
    deviceMode,
    apiLevel,
    useInstalledApp: false,
    installExternal: true,
    keepInstalled: false,
    cleanupInstalled: true,
    cleanupThirdParty: false,
    clearAppData: true,
    resetGate: true,
  });
}
const duration = Date.now() - started;
console.log(`[fixture] suite status=${result.status} modules=${result.modules.length} duration=${Math.round(duration / 1000)}s${result.reason ? ` reason=${result.reason}` : ""}`);

const failures = [];
const summary = [];
if (replayEvidence && !replayEvidence.different) {
  failures.push(`idor replay: ${replayEvidence.error || `original ${replayEvidence.original_status}, tampered ${replayEvidence.tampered_status}`}`);
}
// Exercise the finding-promotion layer with the raw runner results. An empty
// document isolates dynamic promotions: inventory modules must not create
// confirmed findings, and module-specific evidence must stay in its finding.
try {
  const { applyAndroidScanResults } = await import("/app/server/src/dynamic/android-suite.js");
  const promotedDocument = { findings: [], summary: {} };
  applyAndroidScanResults({ document: promotedDocument, modules: result.modules || [], target: `android://${result.device_mode || "emulator"}/${result.device || "device"}` });
  const promoted = Array.isArray(promotedDocument.findings) ? promotedDocument.findings : [];
  const requestedSet = new Set(requested);
  const expectClipboardFinding = requestedSet.has("clipboard") && (expected.modules.clipboard?.status || []).includes("confirmed");
  const expectInjectionFinding = requestedSet.has("injection") && (expected.modules.injection?.status || []).includes("confirmed");
  if (expectClipboardFinding && !promoted.some((finding) => /clipboard/i.test(String(finding.title || "")) && finding.status === "confirmed")) {
    failures.push("promotion: sensitive clipboard writes were not confirmed");
  }
  if (expectInjectionFinding && !promoted.some((finding) => /SQL injection/i.test(String(finding.title || "")) && finding.status === "confirmed")) {
    failures.push("promotion: provider SQL injection was not confirmed");
  }
  if (promoted.some((finding) => /Runtime framework probe confirmed/i.test(String(finding.title || "")))) {
    failures.push("promotion: runtime inventory created a confirmed vulnerability");
  }
  const knownModules = new Set((result.modules || []).map((module) => String(module.base_id || module.id)));
  for (const finding of promoted) {
    for (const command of finding.dynamic_validation?.commands || []) {
      const prefix = String(command?.id || "").split(":")[0];
      const validation = finding.dynamic_validation || {};
      const owners = new Set([validation.module, ...(Array.isArray(validation.modules) ? validation.modules : [])].filter(Boolean).map(String));
      if (knownModules.has(prefix) && owners.size && !owners.has(prefix)) {
        failures.push(`promotion: ${finding.id} ${[...owners].join("+")} contains ${command.id}`);
      }
    }
  }
} catch (error) {
  failures.push(`promotion: ${String(error?.message || error)}`);
}
if (expected.framework) {
  const detected = plan.framework || apk.framework_profile?.primary?.id || null;
  if (detected !== expected.framework) {
    failures.push(`framework: detected ${detected || "none"} but expected ${expected.framework}`);
  }
}
for (const module of result.modules || []) {
  const spec = expected.modules[module.id] || expected.modules[module.base_id];
  const coverage = module.coverage || androidModuleCoverage(module);
  const row = {
    id: module.id,
    status: module.status,
    coverage: coverage?.status || null,
    exercised: Boolean(coverage?.exercised),
    reason: String(module.reason || "").slice(0, 220),
    commands: Array.isArray(module.commands) ? module.commands.length : 0,
  };
  summary.push(row);
  if (!spec) {
    // Modules added by the planner (for example ssl_pinning) still have to be
    // honest about coverage but are not part of the fixture matrix.
    if (module.status === "not_reproduced" && !coverage?.exercised) {
      failures.push(`${module.id}: not_reproduced without exercised coverage`);
    }
    continue;
  }
  if (!spec.status.includes(module.status)) {
    failures.push(`${module.id}: status ${module.status} not in ${spec.status.join("|")}`);
  }
  if (spec.coverage && coverage?.status && !spec.coverage.includes(coverage.status)) {
    failures.push(`${module.id}: coverage ${coverage.status} not in ${spec.coverage.join("|")}`);
  }
  if (module.status === "not_reproduced" && !coverage?.exercised) {
    failures.push(`${module.id}: not_reproduced without exercised coverage`);
  }
  const blob = JSON.stringify(module);
  const types = new Set((Array.isArray(module.observations) ? module.observations : []).map((item) => String(item?.type || "")));
  for (const check of spec.observation_checks || []) {
    const observation = (Array.isArray(module.observations) ? module.observations : [])
      .find((item) => String(item?.type || "") === check.type);
    if (!observation) {
      failures.push(`${module.id}: no ${check.type} observation`);
      continue;
    }
    const value = check.field ? observation[check.field] : observation;
    if (check.equals !== undefined && value !== check.equals) {
      failures.push(`${module.id}: ${check.type}.${check.field} = ${JSON.stringify(value)}, expected ${JSON.stringify(check.equals)}`);
    }
    if (check.gte !== undefined && !(Number(value) >= Number(check.gte))) {
      failures.push(`${module.id}: ${check.type}.${check.field} = ${JSON.stringify(value)}, expected >= ${check.gte}`);
    }
    if (check.includes !== undefined && !String(value || "").includes(String(check.includes))) {
      failures.push(`${module.id}: ${check.type}.${check.field} = ${JSON.stringify(value)}, expected to include ${check.includes}`);
    }
  }
  for (const signal of spec.signals || []) {
    const exact = types.has(signal);
    const prefix = !exact && [...types].some((type) => type === signal || (signal.endsWith(".") ? type.startsWith(signal) : type.startsWith(`${signal}.`)));
    // A dotted lowercase token is an observation type, not prose. Do not let
    // the JSON fallback match it inside a longer, different event name.
    const eventPrefixes = ["webview", "telephony", "clipboard", "storage", "screenshot", "tapjacking", "deserialization", "intent", "pending", "native", "crypto", "bypass", "library", "play", "runtime", "dart", "react", "unity", "mono", "api", "auth", "network", "tls", "ssl", "java", "method", "component", "injection", "login"];
    const typeLike = eventPrefixes.some((prefix) => signal.startsWith(`${prefix}.`)) && !signal.includes("/");
    if (!exact && !prefix && !(typeLike ? false : blob.includes(signal))) {
      failures.push(`${module.id}: missing signal ${signal}`);
    }
  }
}

// Command isolation: a module may only carry commands whose id belongs to it.
const moduleIds = new Set(plan.modules.map((module) => String(module.base_id || module.id)));
for (const module of result.modules || []) {
  for (const command of Array.isArray(module.commands) ? module.commands : []) {
    const prefix = String(command?.id || "").split(":")[0];
    const own = String(module.base_id || module.id);
    if (moduleIds.has(prefix) && prefix !== own) {
      failures.push(`${module.id}: leaked command ${command.id} from ${prefix}`);
    }
  }
}

console.log(JSON.stringify({ duration_ms: duration, environment: result.environment, device: result.device, api_level: result.api_level, summary, failures }, null, 2));

if (!(result.modules || []).length) failures.push("the runner returned no module results");
const target = process.env.FIXTURE_RESULT || "/tmp/android-fixture/result.json";
fs.mkdirSync(path.dirname(target), { recursive: true });
fs.writeFileSync(target, `${JSON.stringify({ expected, requested, plan: plan.modules.map((module) => module.id), result, failures }, null, 2)}\n`);
if (failures.length) {
  console.error(`[fixture] ${failures.length} gate failure(s)`);
  process.exit(1);
}
console.log("[fixture] gate passed");
