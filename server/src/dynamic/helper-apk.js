import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { config } from "../config.js";
import { androidDeviceRequest } from "./android-runner.js";

export const HELPER_OPERATIONS = new Set([
  "permission",
  "start_activity",
  "start_service",
  "bind_service",
  "probe_service",
  "send_broadcast",
  "query_provider",
  "call_provider",
  "open_provider_file",
  "mission",
]);

export const HELPER_STEP_OPERATIONS = new Set([...HELPER_OPERATIONS].filter((operation) => operation !== "mission"));
export const MAX_HELPER_STEPS = 6;

const PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const PERMISSION_RE = /^[A-Za-z][A-Za-z0-9_.]*$/;
const COMPONENT_RE = /^[A-Za-z0-9_.]+\/[A-Za-z0-9_.$]+$/;
const ACTION_RE = /^[A-Za-z0-9_.]+$/;
const RESERVED_PACKAGES = [/^android$/, /^android\./, /^com\.android\./, /^com\.google\.android\./];

function stringValue(value, max = 200) {
  return String(value ?? "").trim().slice(0, max);
}

function validUriData(value) {
  const data = stringValue(value, 2048);
  return data && /^[a-z][a-z0-9+.-]*(?:\{[^}]+\})*:\/\//i.test(data) ? data : "";
}

function deepLinkUriFromFilter(filter) {
  const data = Array.isArray(filter?.data) ? filter.data : [];
  const explicit = data.find((entry) => entry?.scheme && entry?.host);
  const scheme = explicit?.scheme || data.find((entry) => entry?.scheme)?.scheme || "";
  if (!scheme) return "";
  const host = explicit?.host || data.find((entry) => entry?.host)?.host || "";
  const pathEntry = data.find((entry) => (entry?.path || entry?.pathPrefix) && (!entry?.scheme || entry.scheme === scheme));
  const pathValue = explicit?.path || explicit?.pathPrefix || pathEntry?.path || pathEntry?.pathPrefix || "";
  return `${scheme}://${host}${pathValue}`;
}

function validAction(value) {
  const action = stringValue(value, 200);
  return ACTION_RE.test(action) ? action : "";
}

function shellTokens(value) {
  const tokens = [];
  let current = "";
  let quote = null;
  let escaped = false;
  for (const character of String(value || "")) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (character === quote) quote = null;
      else current += character;
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      continue;
    }
    if (/\s/.test(character)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += character;
  }
  if (current) tokens.push(current);
  return tokens;
}

function parseAmStartFromPoc(poc) {
  const candidates = [];
  const commands = Array.isArray(poc?.request?.commands) ? poc.request.commands : [];
  for (const raw of commands) {
    let argv = [];
    if (Array.isArray(raw?.argv)) argv = raw.argv.map((item) => String(item ?? ""));
    else if (typeof raw?.command === "string") argv = shellTokens(raw.command);
    if (!argv.length) continue;
    let tokens = [];
    if (argv[0] === "am") tokens = argv;
    else if (argv[0] === "shell" && argv[1] === "am" && argv[2] === "start") tokens = argv.slice(1);
    else if (argv[0] === "shell" && argv.length === 2) tokens = shellTokens(argv[1]);
    if (tokens[0] === "am" && tokens[1] === "start") candidates.push(tokens);
  }
  if (!candidates.length && typeof poc?.code === "string") {
    for (const line of poc.code.split(/\r?\n/)) {
      const withoutPrompt = line.trim().replace(/^\$\s*/, "");
      const match = withoutPrompt.match(/^adb\s+shell\s+(.+)$/i);
      if (!match) continue;
      let body = match[1].trim();
      if ((body.startsWith("'") && body.endsWith("'")) || (body.startsWith('"') && body.endsWith('"'))) {
        body = body.slice(1, -1);
      }
      const tokens = shellTokens(body);
      if (tokens[0] === "am" && tokens[1] === "start") candidates.push(tokens);
    }
  }
  const tokens = candidates[0];
  if (!tokens) return null;
  const parsed = { component: "", action: "", data: "", extras: {} };
  for (let index = 2; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token === "-n") parsed.component = tokens[++index] || "";
    else if (token === "-a") parsed.action = tokens[++index] || "";
    else if (token === "-d" || token === "--data-uri") parsed.data = tokens[++index] || "";
    else if (token === "--es" || token === "-e") {
      const key = tokens[++index] || "";
      const value = tokens[++index] || "";
      if (key) parsed.extras[key] = value;
    } else if (token === "--ez") {
      const key = tokens[++index] || "";
      const value = tokens[++index] || "";
      if (key) parsed.extras[key] = /^true$/i.test(value);
    } else if (token === "--ei" || token === "--el") {
      const key = tokens[++index] || "";
      const value = tokens[++index] || "";
      const number = Number(value);
      if (key) parsed.extras[key] = Number.isFinite(number) ? number : value;
    } else if (token === "--esn") {
      const key = tokens[++index] || "";
      if (key) parsed.extras[key] = "";
    }
  }
  return parsed;
}

function filterMatchesIntent(filter, action, data) {
  const actions = Array.isArray(filter?.actions) ? filter.actions : [];
  if (action && actions.length && !actions.includes(action)) return false;
  const scheme = String(data || "").match(/^([a-z][a-z0-9+.-]*):/i)?.[1]?.toLowerCase();
  if (!scheme) return true;
  const entries = Array.isArray(filter?.data) ? filter.data : [];
  return entries.length === 0 || entries.some((entry) => !entry?.scheme || String(entry.scheme).toLowerCase() === scheme);
}

function normalizeExtras(extras, max = 20) {
  const source = extras && typeof extras === "object" && !Array.isArray(extras) ? extras : {};
  const safeExtras = {};
  for (const key of Object.keys(source).slice(0, max)) {
    if (!/^[A-Za-z0-9_.-]{1,80}$/.test(key)) continue;
    const value = source[key];
    if (value == null) continue;
    if (!["string", "number", "boolean"].includes(typeof value)) continue;
    safeExtras[key] = typeof value === "string" ? value.slice(0, 1000) : value;
  }
  return safeExtras;
}

function normalizeHelperStep(input = {}, { defaults = {}, packageName = "", index = 0 } = {}) {
  const spec = input && typeof input === "object" ? input : {};
  const operation = stringValue(spec.operation, 40);
  if (!HELPER_STEP_OPERATIONS.has(operation)) {
    throw new Error(`Unsupported helper mission step ${index + 1} operation: ${operation || "(missing)"}`);
  }
  const targetPackage = stringValue(spec.target_package || defaults.target_package, 120);
  if (targetPackage && !PACKAGE_RE.test(targetPackage)) {
    throw new Error(`target_package for mission step ${index + 1} must be a valid Android package name.`);
  }
  if (targetPackage && packageName && targetPackage === packageName) {
    throw new Error(`mission step ${index + 1} target_package must differ from package_name.`);
  }
  const targetComponent = stringValue(spec.target_component || defaults.target_component, 200);
  if (targetComponent && !COMPONENT_RE.test(targetComponent)) {
    throw new Error(`target_component for mission step ${index + 1} must use the package/class form.`);
  }
  const action = stringValue(spec.action ?? defaults.action, 200);
  if (action && !ACTION_RE.test(action)) throw new Error(`action for mission step ${index + 1} must be a valid Android action name.`);
  const data = stringValue(spec.data ?? defaults.data, 2048);
  if (data && !/^[a-z][a-z0-9+.-]*(?:\{[^}]+\})*:\/\//i.test(data)) {
    throw new Error(`data for mission step ${index + 1} must be a URI.`);
  }
  const minSdk = Math.max(21, Math.min(35, Number(spec.min_sdk || defaults.min_sdk) || 21));
  const targetSdk = Math.max(minSdk, Math.min(35, Number(spec.target_sdk || defaults.target_sdk) || config.androidApiLevel));
  return {
    operation,
    target_package: targetPackage,
    target_component: targetComponent,
    action,
    data,
    extras: normalizeExtras(spec.extras || defaults.extras),
    observe_tap: spec.observe_tap === true,
    seed_target: spec.seed_target === true,
    min_sdk: minSdk,
    target_sdk: targetSdk,
  };
}

export function normalizeHelperSpec(input = {}) {
  const spec = input && typeof input === "object" ? input : {};
  const packageName = stringValue(spec.package_name, 120);
  if (!PACKAGE_RE.test(packageName) || RESERVED_PACKAGES.some((pattern) => pattern.test(packageName))) {
    throw new Error("package_name must be a valid, non-reserved Android package name.");
  }
  const permissions = (Array.isArray(spec.permissions) ? spec.permissions : [])
    .map((item) => stringValue(item, 150))
    .filter(Boolean);
  if (permissions.length > 20) throw new Error("At most 20 permissions are allowed.");
  for (const permission of permissions) {
    if (!PERMISSION_RE.test(permission)) throw new Error(`Invalid permission: ${permission}`);
  }
  const rawSteps = Array.isArray(spec.steps) ? spec.steps.slice(0, MAX_HELPER_STEPS) : [];
  const operation = rawSteps.length
    ? "mission"
    : stringValue(spec.operation || "permission", 40);
  if (operation === "mission" && !rawSteps.length) throw new Error("A mission needs at least one step.");
  if (operation !== "mission" && !HELPER_STEP_OPERATIONS.has(operation)) throw new Error(`Unsupported helper operation: ${operation}`);
  if (rawSteps.length && spec.operation && !["mission", "permission"].includes(String(spec.operation))) {
    throw new Error("A multi-step helper must use the mission operation.");
  }
  const targetPackage = stringValue(spec.target_package, 120);
  if (targetPackage && !PACKAGE_RE.test(targetPackage)) throw new Error("target_package must be a valid Android package name.");
  if (targetPackage && packageName === targetPackage) throw new Error("package_name must differ from target_package.");
  const targetComponent = stringValue(spec.target_component, 200);
  if (targetComponent && !COMPONENT_RE.test(targetComponent)) throw new Error("target_component must use the package/class form.");
  const action = stringValue(spec.action, 200);
  if (action && !ACTION_RE.test(action)) throw new Error("action must be a valid Android action name.");
  const data = stringValue(spec.data, 2048);
  if (data && !/^[a-z][a-z0-9+.-]*(?:\{[^}]+\})*:\/\//i.test(data)) throw new Error("data must be a URI.");
  const minSdk = Math.max(21, Math.min(35, Number(spec.min_sdk) || 21));
  const targetSdk = Math.max(minSdk, Math.min(35, Number(spec.target_sdk) || config.androidApiLevel));
  const defaults = {
    target_package: targetPackage,
    target_component: targetComponent,
    action,
    data,
    extras: normalizeExtras(spec.extras),
    min_sdk: minSdk,
    target_sdk: targetSdk,
  };
  const steps = rawSteps.map((item, index) => normalizeHelperStep(item, { defaults, packageName, index }));
  const effectiveTargetPackage = targetPackage || steps.find((item) => item.target_package)?.target_package || "";
  return {
    package_name: packageName,
    label: stringValue(spec.label || "HelioScan probe", 60).replace(/[<&>]/g, ""),
    permissions,
    operation,
    mission_id: stringValue(spec.mission_id, 120),
    target_package: effectiveTargetPackage,
    target_component: targetComponent,
    action,
    data,
    extras: normalizeExtras(spec.extras),
    observe_tap: spec.observe_tap === true,
    seed_target: spec.seed_target === true,
    min_sdk: minSdk,
    target_sdk: targetSdk,
    ...(steps.length ? { steps } : {}),
  };
}

function helperPackageName(finding, seed) {
  const digest = crypto.createHash("sha1").update(`${finding?.id || "finding"}:${seed}`).digest("hex").slice(0, 10);
  return `com.helioscan.probe.p${digest}`;
}

function findingText(finding) {
  const evidence = Array.isArray(finding?.evidence)
    ? finding.evidence.map((item) => `${item?.excerpt || ""} ${item?.claim || ""}`).join("\n")
    : "";
  return [
    finding?.title,
    finding?.impact,
    finding?.recommendation,
    finding?.verification,
    evidence,
    finding?.proof_of_concept?.title,
    finding?.proof_of_concept?.code,
    finding?.proof_of_concept?.steps?.join("\n"),
    finding?.proof_of_concept?.expected_vulnerable,
    finding?.proof_of_concept?.expected_fixed,
  ].filter(Boolean).join("\n");
}

function componentKind(text) {
  if (/service/i.test(text)) return "service";
  if (/activity/i.test(text)) return "activity";
  if (/receiver|broadcast/i.test(text)) return "receiver";
  if (/provider/i.test(text)) return "provider";
  return null;
}

function operationForKind(kind) {
  if (kind === "service") return "probe_service";
  if (kind === "activity") return "start_activity";
  if (kind === "receiver") return "send_broadcast";
  if (kind === "provider") return "query_provider";
  return null;
}

/**
 * True when a PoC needs a separate, harmless APK to stand in as a "benign
 * build" or as the replacement/tampered update payload. These PoCs were
 * previously skipped and the operator was told to supply the APKs by hand.
 */
export function needsBenignApk(finding) {
  const text = findingText(finding);
  if (/<BENIGN_APK>|<TAMPERED_APK>|<SHA256_OF_BENIGN_APK>|\bbenign (?:apk|build|update)\b|\btampered (?:apk|build|update)\b|\bsecond (?:test )?apk\b|\bmodified apk\b|\btest apk\b/i.test(text)) {
    return true;
  }
  // Update-integrity findings describe the benign/modified pair by intent
  // ("OTA checksum failure", "update digest mismatch") rather than naming the
  // placeholder. Build the pair for those too instead of declining the run.
  const updateFlow = /(?:ota|over[- ]the[- ]air|in-app update|updater|update (?:flow|handler|package|apk|install|download))/i.test(text);
  const integrity = /checksum|sha-?256|digest|integrity|signature/i.test(text);
  const installOrCompare = /install|package\s*installer|mismatch|tamper|replac|swap|update/i.test(text);
  return updateFlow && integrity && installOrCompare;
}

/**
 * Two valid, harmless, signed APKs for update-integrity tests: one benign
 * build and one modified build with a different digest. Neither talks to the
 * network or requests dangerous permissions.
 */
export function benignApkSpecs(finding, context = {}) {
  const targetSdk = Number(context?.apk?.target_sdk) || config.androidApiLevel;
  const targetPackage = stringValue(context?.apk?.package, 120) || "com.android.settings";
  const seed = crypto.createHash("sha1")
    .update(`${context?.review_id || ""}:${finding?.id || "finding"}:benign`)
    .digest("hex")
    .slice(0, 10);
  const benignPackage = `com.helioscan.benign.p${seed}`;
  const modifiedPackage = `com.helioscan.benign.p${seed}.mod`;
  const spec = (packageName, label) => normalizeHelperSpec({
    package_name: packageName,
    label,
    permissions: [],
    operation: "permission",
    target_package: targetPackage,
    target_sdk: targetSdk,
  });
  return [
    { role: "benign", spec: spec(benignPackage, "HelioScan benign build") },
    { role: "modified", spec: spec(modifiedPackage, "HelioScan modified build") },
  ];
}

export async function buildBenignApkPair({ finding, context = {}, reviewId, signal } = {}) {
  const built = [];
  for (const item of benignApkSpecs(finding, context)) {
    const result = await buildHelperApk(item.spec, { reviewId, signal });
    if (!result.ok) {
      return { ok: false, error: result.error || "The benign APK could not be built.", artifacts: built };
    }
    built.push({
      role: item.role,
      helper_id: result.helper.helper_id,
      package_name: result.helper.package_name,
      label: result.helper.label,
      sha256: result.helper.sha256,
      size: result.helper.size,
      apk_path: result.helper.apk_path,
    });
  }
  return { ok: true, artifacts: built };
}

function serviceProbeKeys(finding, context = {}) {
  const keys = [];
  const addKey = (value) => {
    const clean = stringValue(value, 80);
    if (!clean || !/^[A-Za-z0-9_.-]{1,80}$/.test(clean)) return;
    if (!keys.includes(clean)) keys.push(clean);
  };
  const proofText = [
    finding?.proof_of_concept?.code || "",
    ...(Array.isArray(finding?.proof_of_concept?.steps) ? finding.proof_of_concept.steps : []),
    finding?.proof_of_concept?.expected_vulnerable || "",
    finding?.proof_of_concept?.expected_fixed || "",
  ].join("\n");
  const text = findingText(finding);
  for (const match of proofText.matchAll(/getDeviceKey\s*\(\s*["']([^"']+)["']\s*\)/gi)) addKey(match[1]);
  for (const match of proofText.matchAll(/device_key_([A-Za-z0-9_.-]{1,60})/gi)) addKey(match[1]);
  for (const match of text.matchAll(/getDeviceKey\s*\(\s*["']([^"']+)["']\s*\)/gi)) addKey(match[1]);
  for (const match of text.matchAll(/device_key_([A-Za-z0-9_.-]{1,60})/gi)) addKey(match[1]);
  const reviewId = String(context?.review_id || context?.reviewId || "").trim();
  if (reviewId && keys.length < 10) {
    const roots = [
      path.join(config.dataDir, "reviews", reviewId, "_decompiled", "sources"),
      path.join(config.dataDir, "reviews", reviewId, "_decompiled", "app-sources"),
    ];
    for (const root of roots) {
      if (!fs.existsSync(root)) continue;
      const files = [];
      const stack = [root];
      while (stack.length && files.length < 400) {
        const dir = stack.pop();
        let entries = [];
        try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
        for (const entry of entries) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) stack.push(full);
          else if (entry.isFile() && /\.(?:java|kt|smali)$/i.test(entry.name)) files.push(full);
        }
      }
      for (const file of files) {
        if (keys.length >= 10) break;
        let textValue = "";
        try {
          if (fs.statSync(file).size > 512 * 1024) continue;
          textValue = fs.readFileSync(file, "utf8");
        } catch { continue; }
        if (!/device_key_|getDeviceKey/i.test(textValue)) continue;
        for (const match of textValue.matchAll(/device_key_([A-Za-z0-9_.-]{1,60})/gi)) addKey(match[1]);
        for (const match of textValue.matchAll(/getDeviceKey\s*\(\s*["']([^"']+)["']\s*\)/gi)) addKey(match[1]);
      }
      if (keys.length) break;
    }
  }
  if (!keys.includes("HELIOSCAN_PROBE")) keys.push("HELIOSCAN_PROBE");
  return keys.slice(0, 8);
}

function discoverProviderPath(componentName, context = {}) {
  const reviewId = String(context?.review_id || context?.reviewId || "").trim();
  const simple = String(componentName || "").split(".").pop();
  if (!reviewId || !simple) return "";
  const roots = [
    path.join(config.dataDir, "reviews", reviewId, "_decompiled", "sources"),
    path.join(config.dataDir, "reviews", reviewId, "_decompiled", "app-sources"),
  ];
  for (const root of roots) {
    if (!fs.existsSync(root)) continue;
    try {
      const match = walkSourceFiles(root, 600).find((file) => path.basename(file) === `${simple}.java`);
      if (!match) continue;
      const text = fs.readFileSync(match, "utf8");
      for (const item of text.matchAll(/addURI\s*\(\s*[^,]+,\s*["']([^"']+)["']/g)) {
        const providerPath = String(item[1] || "").replace(/^\/+|\/+$/g, "");
        if (providerPath && /^[A-Za-z0-9_.\/-]+$/.test(providerPath)) return providerPath;
      }
    } catch {
      // Try the next source root.
    }
  }
  return "";
}

function walkSourceFiles(root, limit = 400) {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < limit) {
    const dir = stack.pop();
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (files.length >= limit) break;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else if (entry.isFile() && /\.[A-Za-z0-9]+$/.test(entry.name)) files.push(full);
    }
  }
  return files;
}

function applyServiceProbeKeys(extras, finding, context) {
  const keys = serviceProbeKeys(finding, context);
  if (!keys.length) return extras;
  if (!extras.probe_key) extras.probe_key = keys[0];
  extras.probe_keys = JSON.stringify(keys);
  return extras;
}

/**
 * Derives a safe helper-APK spec from a finding when the PoC needs a
 * separately installed app to exercise a permission or exported component.
 * Returns null when the finding does not map to a helper probe.
 */
function isSyntheticBasicProof(finding) {
  const poc = finding?.proof_of_concept;
  if (!poc) return false;
  if (poc.synthetic === true) return true;
  return poc.type === "manual"
    && String(poc.title || "").startsWith("Validate:")
    && (Array.isArray(poc.notes) ? poc.notes : []).some((note) => /no runner execution is offered/i.test(String(note || "")));
}

export function helperSpecFromFinding(finding, context = {}) {
  if (isSyntheticBasicProof(finding)) return null;
  const apk = context?.apk || {};
  const targetPackage = stringValue(apk.package, 120);
  if (!targetPackage || !PACKAGE_RE.test(targetPackage)) return null;
  const text = findingText(finding);
  const explicitComponent = finding?.component;
  if (explicitComponent?.name && explicitComponent?.kind) {
    const operation = operationForKind(explicitComponent.kind);
    if (!operation) return null;
    const deepLinkClaim = /deep[- ]?link|external URI/i.test(`${finding?.title || ""} ${finding?.impact || ""}`);
    let componentAction = validAction(explicitComponent.action);
    let componentData = validUriData(explicitComponent.data);
    if (explicitComponent.kind === "activity") {
      const activities = Array.isArray(apk.components?.activities) ? apk.components.activities : [];
      const short = String(explicitComponent.name || "").split(".").pop();
      const record = activities.find((item) => item?.name === explicitComponent.name || String(item?.name || "").split(".").pop() === short);
      const filter = (record?.intent_filters || []).find((item) => (
        (item?.actions || []).includes("android.intent.action.VIEW")
        || (item?.categories || []).includes("android.intent.category.BROWSABLE")
      ) && deepLinkUriFromFilter(item));
      if (filter) {
        const derived = validUriData(deepLinkUriFromFilter(filter));
        if (derived && (!componentData || !/^[^:]+:\/\/[^/\s]/i.test(componentData))) componentData = derived;
        if (!componentAction) componentAction = validAction((filter.actions || [])[0] || "android.intent.action.VIEW");
      }
    }
    if (explicitComponent.kind === "provider" && /^content:\/\/[^/]+\/?$/i.test(componentData || "")) {
      const providerPath = discoverProviderPath(explicitComponent.name, context);
      if (providerPath) componentData = validUriData(`${String(componentData).replace(/\/+$/, "")}/${providerPath}`);
    }
    const implicitDeepLink = deepLinkClaim && Boolean(componentData);
    const extras = explicitComponent.extras && typeof explicitComponent.extras === "object"
      ? { ...explicitComponent.extras }
      : {};
    if (explicitComponent.kind === "service" || ["probe_service", "bind_service"].includes(operation)) applyServiceProbeKeys(extras, finding, context);
    return normalizeHelperSpec({
      package_name: helperPackageName(finding, explicitComponent.name),
      label: `HelioScan ${explicitComponent.kind} probe v2`,
      permissions: [],
      mission_id: stringValue(finding?.id || "", 120),
      operation,
      target_package: targetPackage,
      target_component: implicitDeepLink ? "" : `${targetPackage}/${explicitComponent.name}`,
      action: implicitDeepLink ? (componentAction || "android.intent.action.VIEW") : componentAction,
      data: componentData,
      extras,
      target_sdk: Number(apk.target_sdk) || config.androidApiLevel,
    });
  }
  const permission = (text.match(/\b((?:[A-Za-z][A-Za-z0-9_]*\.)+permission\.[A-Za-z0-9_]+)\b/) || [])[1]
    || (text.match(/android:permission="([^"]+)"/) || [])[1]
    || null;
  const permissionRelevant = permission && /protectionlevel|protection level|normal-level|normal level|self-grant|self grant|signature-level|signature level|permission/i.test(text);
  const pocText = `${finding?.proof_of_concept?.code || ""}\n${finding?.proof_of_concept?.steps?.join("\n") || ""}`;
  const helperPlaceholder = /<HELPER_APK>|<HELPER_PACKAGE>|helper apk|helper package/i.test(`${text}\n${pocText}`);
  if (permissionRelevant && (helperPlaceholder || /permission/i.test(finding?.title || ""))) {
    return normalizeHelperSpec({
      package_name: helperPackageName(finding, permission),
      label: "HelioScan permission probe",
      permissions: [permission],
      mission_id: stringValue(finding?.id || "", 120),
      operation: "permission",
      target_package: targetPackage,
      target_sdk: Number(apk.target_sdk) || config.androidApiLevel,
    });
  }

  const componentPool = [];
  for (const [key, list] of Object.entries(apk.components || {})) {
    const itemKind = key === "activities" ? "activity"
      : key === "services" ? "service"
        : key === "receivers" ? "receiver"
          : key === "providers" ? "provider" : null;
    if (!itemKind) continue;
    for (const item of Array.isArray(list) ? list : []) {
      if (!item?.name) continue;
      componentPool.push({ ...item, kind: itemKind });
    }
  }
  const titleText = `${finding?.title || ""}\n${finding?.impact || ""}`;
  const shortComponent = (name) => String(name || "").split(".").pop();
  const matchedComponent = componentPool
    .filter((item) => text.includes(item.name) || text.includes(shortComponent(item.name)))
    .sort((a, b) => (
      (titleText.includes(shortComponent(b.name)) ? 1 : 0) - (titleText.includes(shortComponent(a.name)) ? 1 : 0)
      || String(b.name || "").length - String(a.name || "").length
    ))[0] || null;
  const componentName = matchedComponent?.name
    || (text.match(/android:name="([^"]+)"/) || [])[1]
    || (text.match(/\b([A-Za-z][A-Za-z0-9_$]*(?:\.[A-Za-z][A-Za-z0-9_$]*){2,})\b/) || [])[1]
    || null;
  const kind = matchedComponent?.kind || componentKind(titleText);
  const wantsFileRead = kind === "provider" && /openfile|openinputstream|arbitrary.*file|read.*(?:external|private|log|file)|file provider|fileprovider/i.test(text);
  const callMethod = (text.match(/\bcall\s*\(\s*(?:[^,]+,\s*)?["']([A-Za-z0-9_.-]+)["']/) || [])[1]
    || (text.match(/\binvoke\s+call\(["']?([A-Za-z0-9_.-]+)["']?/i) || [])[1]
    || (kind === "provider" && /\bwithdraw(?:al)?\b/i.test(titleText) ? "withdraw" : "")
    || "";
  const providerCall = kind === "provider" && Boolean(callMethod) && (/\bcall\s*\(|withdraw/i.test(text));
  const operation = wantsFileRead ? "open_provider_file" : providerCall ? "call_provider" : operationForKind(kind);
  if (!componentName || !operation) return null;
  if (!/exported|unprotected|no permission|without permission/i.test(text)) return null;
  const normalizedComponent = componentName.startsWith(".") || componentName.startsWith(targetPackage)
    ? componentName
    : matchedComponent?.name
      ? matchedComponent.name
      : `.${componentName.split(".").pop()}`;
  const component = `${targetPackage}/${normalizedComponent}`;
  if (!COMPONENT_RE.test(component)) return null;
  const action = (text.match(/(?:action|intent-filter)[^A-Za-z0-9_]+([A-Za-z][A-Za-z0-9_.]+)/i) || [])[1] || "";
  const authority = (text.match(/android:authorities="([^";]+)/) || [])[1] || "";
  let data = validUriData(
    (text.match(/content:\/\/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+/) || [])[0]
    || (authority ? `content://${authority}/` : ""),
  );
  if (kind === "provider" && /^content:\/\/[^/]+\/?$/i.test(data || "")) {
    const providerPath = discoverProviderPath(componentName, context);
    if (providerPath) data = validUriData(`${String(data).replace(/\/+$/, "")}/${providerPath}`);
  }
  const extras = {};
  if (kind === "service") applyServiceProbeKeys(extras, finding, context);
  if (operation === "call_provider") {
    const putPattern = /extras\.put(?:Long|Int|String)\s*\(\s*["']([^"']+)["']\s*,\s*([^)\n]+)\)/g;
    let put;
    while ((put = putPattern.exec(text)) && Object.keys(extras).length < 12) {
      const key = String(put[1] || "").trim();
      if (!/^[A-Za-z0-9_.-]{1,60}$/.test(key)) continue;
      const raw = String(put[2] || "").trim();
      const quoted = raw.match(/^["'](.*)["']$/);
      if (quoted) extras[key] = quoted[1].slice(0, 500);
      else if (/^-?\d+[Ll]?$/.test(raw)) extras[key] = Number(raw.replace(/[Ll]$/, ""));
      else if (/^-?\d+(?:\.\d+)?[FfDd]?$/.test(raw)) extras[key] = Number(raw.replace(/[FfDd]$/, ""));
    }
  }
  if (operation === "query_provider") {
    let selection = "";
    const commands = Array.isArray(finding?.proof_of_concept?.request?.commands) ? finding.proof_of_concept.request.commands : [];
    for (const command of commands) {
      const argv = Array.isArray(command?.argv) ? command.argv.map((item) => String(item ?? "")) : [];
      const index = argv.indexOf("--where");
      if (index >= 0 && argv[index + 1]) {
        selection = argv[index + 1];
        break;
      }
    }
    if (!selection) {
      const match = pocText.match(/--where\s+["']?([^"'\n]+)/);
      if (match) selection = match[1].trim();
    }
    if (selection) {
      selection = selection.replace(/\\'/g, "'").trim();
      if ((/^["']?%*["']?\s*or\s*["']?1["']?\s*=\s*["']?1["']?%*["']?$/i.test(selection.replace(/\s+/g, " "))
        || (/'?\bor\b'?\s*1\s*=\s*'?1/i.test(selection) && !/--|\/\*|#/.test(selection)))) {
        selection = "' OR 1=1 --";
      }
      extras.selection = selection.slice(0, 500);
    }
  }
  return normalizeHelperSpec({
    package_name: helperPackageName(finding, component),
    label: `HelioScan ${kind} probe v2`,
    permissions: permission ? [permission] : [],
    mission_id: stringValue(finding?.id || "", 120),
    operation,
    target_package: targetPackage,
    target_component: component,
    action: providerCall ? callMethod : (kind === "receiver" ? action : ""),
    data: kind === "provider" ? data : "",
    extras,
    target_sdk: Number(apk.target_sdk) || config.androidApiLevel,
  });
}

/**
 * Derives a helper-APK probe from an adb `am start` command or code snippet.
 * This keeps exported-activity verification app-to-app instead of relying on
 * the adb shell UID. Returns null when the command does not identify an
 * exported activity or still contains an unhosted attacker-page placeholder.
 */
export function helperSpecFromAmStart(finding, context = {}, poc = finding?.proof_of_concept, { allowUnhosted = false } = {}) {
  if (isSyntheticBasicProof(finding)) return null;
  const apk = context?.apk || {};
  const targetPackage = stringValue(apk.package, 120);
  if (!targetPackage || !PACKAGE_RE.test(targetPackage)) return null;
  const parsed = parseAmStartFromPoc(poc || {});
  if (!parsed) return null;
  if (!allowUnhosted && String(parsed.data || "").includes("<ATTACKER_PAGE_URL>")) return null;
  const activities = Array.isArray(apk.components?.activities) ? apk.components.activities : [];
  let record = null;
  if (parsed.component) {
    const [packageName, rawClass] = String(parsed.component).split("/");
    if (!packageName || !rawClass) return null;
    const shortName = rawClass.slice(rawClass.lastIndexOf(".") + 1);
    const fullName = rawClass.startsWith(".") ? `${packageName}${rawClass}`
      : rawClass.includes(".") ? rawClass : `${packageName}.${rawClass}`;
    record = activities.find((item) => (
      item?.name === fullName || item?.name === rawClass || String(item?.name || "").split(".").pop() === shortName
    )) || null;
  } else if (parsed.action || parsed.data) {
    record = activities.find((item) => {
      if (item?.exported !== true) return false;
      const filters = Array.isArray(item?.intent_filters) ? item.intent_filters : [];
      return filters.some((filter) => filterMatchesIntent(filter, parsed.action, parsed.data)
        && ((!parsed.action && (filter.actions || []).includes("android.intent.action.VIEW"))
          || (filter.actions || []).includes(parsed.action)));
    }) || null;
  }
  if (!record || record.exported !== true) return null;
  const stepsText = Array.isArray(poc?.steps) ? poc.steps.join("\n") : "";
  const extras = { ...(parsed.extras || {}) };
  if (!Object.keys(extras).length) {
    const inputMatch = stepsText.match(/\b(?:enter|type|input)\s+["'`]?([^\n"'`]+?)["'`]?\s+(?:in|into)\s+(?:the\s+)?([A-Za-z0-9_.-]+)\s+field/i);
    if (inputMatch) extras[inputMatch[2]] = inputMatch[1].trim();
  }
  const action = validAction(parsed.action) || (parsed.data ? "android.intent.action.VIEW" : "");
  const synthetic = {
    ...finding,
    component: {
      kind: "activity",
      name: record.name,
      action,
      data: validUriData(parsed.data),
      extras,
    },
  };
  const spec = helperSpecFromFinding(synthetic, context);
  if (!spec || spec.operation !== "start_activity") return null;
  spec.observe_tap = /\b(?:tap|press)\b[^\n]{0,80}\b(?:button|run(?: test)?|test|submit|execute|go|send|apply|continue|next|ok)\b/i.test(stepsText);
  return spec;
}

async function runnerRequest(pathname, body, { signal, timeoutMs = config.androidRunnerTimeoutMs } = {}) {
  const base = String(config.androidRunnerUrl || "").replace(/\/+$/, "");
  if (!base) return { ok: false, error: "Android dynamic runner is not configured." };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const requestSignal = signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([controller.signal, signal])
    : controller.signal;
  try {
    const response = await fetch(`${base}${pathname}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(config.androidRunnerToken ? { Authorization: `Bearer ${config.androidRunnerToken}` } : {}),
      },
      body: JSON.stringify(body),
      signal: requestSignal,
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      return { ok: false, error: payload.error || `Android runner returned HTTP ${response.status}.` };
    }
    return { ok: true, payload };
  } catch (error) {
    const message = error?.name === "AbortError"
      ? `Helper APK request timed out after ${Math.round(timeoutMs / 1000)}s.`
      : String(error?.message || error);
    return { ok: false, error: message };
  } finally {
    clearTimeout(timer);
  }
}

export async function buildHelperApk(spec, { reviewId, signal } = {}) {
  const normalized = normalizeHelperSpec(spec);
  const result = await runnerRequest("/helper-apk", { review_id: reviewId, spec: normalized }, { signal });
  if (!result.ok) return result;
  return { ok: true, helper: result.payload };
}

export async function runHelperProbe(helper, {
  reviewId,
  allowStateChanging = false,
  filename = "",
  packageName = null,
  deviceMode = null,
  apiLevel = null,
  gateHints = null,
  attackerPageToken = null,
  installTarget = true,
  keepTargetInstalled = false,
  signal,
} = {}) {
  if (!helper?.helper_id) return { status: "skipped", reason: "The helper APK has no helper_id.", runner: "android", evidence: { runner: "android", commands: [] }, duration_ms: 0 };
  // Run on the review's selected device, not the shared runner. The review
  // runner is created with the requested API level and device mode, so an old
  // app is not forced onto the default API 34 image.
  let payload;
  try {
    payload = await androidDeviceRequest("/helper-apk/run", {
      reviewId,
      create: true,
      mode: deviceMode,
      apiLevel,
      method: "POST",
      body: {
        review_id: reviewId,
        helper_id: helper.helper_id,
        allow_state_changing: Boolean(allowStateChanging),
        ...(installTarget && reviewId ? { apk_path: path.join("reviews", reviewId, "upload.zip") } : {}),
        filename,
        package_name: packageName,
        device_mode: deviceMode || null,
        api_level: apiLevel || null,
        ...(keepTargetInstalled ? { keep_target_installed: true } : {}),
        ...(attackerPageToken ? { attacker_page_token: attackerPageToken } : {}),
        ...(Array.isArray(gateHints) && gateHints.length ? { gate_hints: gateHints } : {}),
      },
      timeoutMs: config.androidRunnerTimeoutMs,
      envelope: true,
    });
  } catch (error) {
    return {
      status: "skipped",
      reason: String(error?.message || error),
      runner: "android",
      evidence: { runner: "android", helper, commands: [] },
      duration_ms: 0,
    };
  }
  return {
    status: payload.status || "inconclusive",
    reason: payload.reason || "The helper APK completed without a reason.",
    effect: payload.effect || null,
    capture_kind: payload.capture_kind || null,
    captured_app_data: Boolean(payload.captured_app_data),
    runner: "android",
    evidence: {
      runner: "android",
      helper: payload.helper || helper,
      commands: Array.isArray(payload.commands) ? payload.commands : [],
      observations: payload.probe ? [payload.probe] : [],
      effect: payload.effect || null,
      capture_kind: payload.capture_kind || null,
      captured_app_data: Boolean(payload.captured_app_data),
      exfil: payload.exfil || null,
      logcat_excerpt: payload.logcat_excerpt || null,
      device: payload.device || null,
      api_level: payload.api_level || null,
    },
    duration_ms: payload.duration_ms || 0,
  };
}
