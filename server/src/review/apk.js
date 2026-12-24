import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { config } from "../config.js";
import { detectFrameworkProfile } from "./frameworks.js";
import { mergeResourceSecretHits } from "./apk-secrets.js";
import { applyDecodedResources } from "./apk-resources.js";
import { cmsDeliveryCredentialContext } from "../net/cms-credentials.js";

const execFileAsync = promisify(execFile);

function relative(root, file) {
  return path.relative(root, file).split(path.sep).join("/");
}

function truncate(value, limit = 320) {
  const text = String(value ?? "").replace(/\s+/g, " ").trim();
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

function componentCounts(apk) {
  const components = apk?.components || {};
  return {
    activities: Array.isArray(components.activities) ? components.activities.length : 0,
    services: Array.isArray(components.services) ? components.services.length : 0,
    receivers: Array.isArray(components.receivers) ? components.receivers.length : 0,
    providers: Array.isArray(components.providers) ? components.providers.length : 0,
  };
}

export function apkSummary(apk, reviewId = null) {
  if (!apk || typeof apk !== "object") return null;
  if (reviewId) mergeResourceSecretHits(apk, reviewId);
  const counts = componentCounts(apk);
  const exported = exportedComponents(apk);
  const frameworkProfile = detectFrameworkProfile(apk);
  return {
    format: apk.format || "apk",
    package: apk.package || null,
    app_name: apk.app_name || null,
    version_name: apk.version_name || null,
    version_code: apk.version_code || null,
    min_sdk: apk.min_sdk || null,
    target_sdk: apk.target_sdk || null,
    framework_profile: frameworkProfile,
    frameworks: Array.isArray(frameworkProfile.frameworks)
      ? frameworkProfile.frameworks.map((item) => ({
        id: item.id,
        label: item.label,
        category: item.category,
        confidence: item.confidence,
      }))
      : [],
    component_counts: counts,
    exported_count: exported.length,
    permission_count: Array.isArray(apk.permissions) ? apk.permissions.length : 0,
    signing: {
      v1: apk.signing?.v1 ?? null,
      v2: apk.signing?.v2 ?? null,
      v3: apk.signing?.v3 ?? null,
      debug_certificate: Boolean(apk.signing?.debug_certificate),
      certificate_count: Array.isArray(apk.signing?.certificates) ? apk.signing.certificates.length : 0,
      aab: Boolean(apk.signing?.aab),
    },
    flags: apk.flags || {},
    pinning: Boolean(apk.dex?.api_hits?.certificate_pinning),
    defenses: apk.defenses || null,
    trackers: Array.isArray(apk.dex?.api_hits?.trackers) ? apk.dex.api_hits.trackers : [],
    ip_addresses: Array.isArray(apk.dex?.api_hits?.ip_addresses) ? apk.dex.api_hits.ip_addresses : [],
    dex: {
      files: apk.dex?.files || 0,
      strings: apk.dex?.strings || 0,
      secrets: Array.isArray(apk.dex?.secret_hits) ? apk.dex.secret_hits.length : 0,
      http_urls: Array.isArray(apk.dex?.urls) ? apk.dex.urls.filter((item) => item.scheme === "http").length : 0,
      api_hits: apk.dex?.api_hits || {},
    },
    native_libraries: Array.isArray(apk.native_libraries) ? apk.native_libraries.length : 0,
    native_abis: [...new Set((Array.isArray(apk.native_libraries) ? apk.native_libraries : [])
      .map((entry) => String(entry || "").split("/")[1])
      .filter(Boolean))],
    deobfuscation: apk.deobfuscation || null,
    errors: Array.isArray(apk.errors) ? apk.errors.slice(0, 20) : [],
  };
}

export async function analyzeApk({ filePath, onCommand = () => {}, timeoutMs = config.apkTimeoutMs, evidenceDir = null, decompiledDir = null, skipDecompile = false }) {
  const script = path.join(config.reviewKitDir, "scripts", "apk-analyze.py");
  const secretsFile = path.join(os.tmpdir(), `apk-secrets-${crypto.randomUUID()}.json`);
  const command = `${config.apkPythonBin} ${script} <package>`;
  const started = Date.now();
  onCommand({ phase: "start", command, cwd: path.dirname(filePath), kind: "apk" });
  try {
    const { stdout, stderr } = await execFileAsync(config.apkPythonBin, [script, filePath, secretsFile], {
      timeout: timeoutMs,
      maxBuffer: 32 * 1024 * 1024,
      env: {
        ...process.env,
        BUNDLETOOL_JAR: config.bundletoolJar,
        JAVA_BIN: config.javaBin,
        ...(evidenceDir ? { APK_EVIDENCE_DIR: evidenceDir } : {}),
        ...(decompiledDir ? { APK_DECOMPILED_DIR: decompiledDir } : {}),
        ...(skipDecompile ? { APK_SKIP_DECOMPILE: "1" } : {}),
      },
    });
    let parsed;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      throw new Error(`APK analyzer returned invalid JSON${stderr ? `: ${String(stderr).slice(-400)}` : "."}`);
    }
    if (parsed?.error) throw new Error(parsed.error);
    // Raw secret values travel through a 0600 side channel so stdout/logs and
    // evidence files only contain redacted values. Merge them back for Vault
    // capture; the file is removed in the finally block.
    try {
      const sideChannel = JSON.parse(fs.readFileSync(secretsFile, "utf8"));
      const byKey = new Map((Array.isArray(sideChannel) ? sideChannel : []).map((hit) => [
        `${hit.type}\0${hit.source}\0${hit.redacted}`,
        hit.value,
      ]));
      for (const hit of parsed?.dex?.secret_hits || []) {
        const key = `${hit.type}\0${hit.source}\0${hit.redacted}`;
        if (byKey.has(key)) hit.value = byKey.get(key);
      }
    } catch {
      // The analyzer may not have produced a side channel (for example an
      // unsupported container); the redacted hits are still useful.
    }
    // The analyzer writes the decoded manifest to the evidence directory and
    // strips it from stdout. Keep a copy in the context so the APK explorer can
    // serve it without re-parsing the package.
    if (parsed && typeof parsed === "object" && evidenceDir) {
      try {
        parsed.manifest_xml = fs.readFileSync(path.join(evidenceDir, "manifest.xml"), "utf8");
      } catch {
        // The manifest may not be available for every container format.
      }
    }
    onCommand({
      phase: "finish",
      command,
      cwd: path.dirname(filePath),
      kind: "apk",
      status: "passed",
      exit_code: 0,
      duration_ms: Date.now() - started,
      note: parsed?.package || parsed?.format || "",
    });
    return parsed;
  } catch (error) {
    const message = error?.killed
      ? "APK assessment exceeded its time budget; package facts may be incomplete."
      : String(error?.message || error).slice(0, 1200);
    onCommand({
      phase: "finish",
      command,
      cwd: path.dirname(filePath),
      kind: "apk",
      status: "failed",
      exit_code: error?.code ?? 1,
      duration_ms: Date.now() - started,
      note: message,
    });
    return {
      format: "unknown",
      source_file: path.basename(filePath),
      errors: [message],
    };
  } finally {
    fs.rmSync(secretsFile, { force: true });
  }
}

export function exportedComponents(apk) {
  const components = apk?.components || {};
  const rows = [];
  const singular = {
    activities: "activity",
    services: "service",
    receivers: "receiver",
    providers: "provider",
  };
  for (const [kind, items] of Object.entries(components)) {
    for (const item of Array.isArray(items) ? items : []) {
      if (!item?.exported) continue;
      if (item.permission) continue;
      rows.push({ kind: singular[kind] || kind, ...item });
    }
  }
  return rows;
}

function isSystemBroadcastAction(action) {
  return /^(?:android\.intent\.action\.|android\.accounts\.|android\.app\.action\.|android\.telephony\.action\.)/.test(String(action || ""));
}

// Launcher entries, framework broadcast receivers, and library-internal
// components are exported by design. Listing them as permission gaps inflates
// the finding and buries the components that actually accept external input.
function isInformationalExport(item) {
  const name = String(item?.name || "");
  if (/^(?:androidx\.compose\.ui\.tooling\.PreviewActivity|com\.google\.android\.libraries\.social\.licenses\.LicenseMenuActivity|com\.google\.android\.play\.core\.)/.test(name)) return true;
  const filters = Array.isArray(item?.intent_filters) ? item.intent_filters : [];
  const actions = filters.flatMap((filter) => (Array.isArray(filter?.actions) ? filter.actions : []));
  if (item?.kind === "receiver" && actions.length && actions.every(isSystemBroadcastAction)) return true;
  if (item?.kind === "activity") {
    const launcher = filters.some((filter) => (filter?.actions || []).includes("android.intent.action.MAIN")
      && (filter?.categories || []).includes("android.intent.category.LAUNCHER"));
    const view = filters.some((filter) => (filter?.actions || []).includes("android.intent.action.VIEW"));
    if (launcher && !view) return true;
  }
  return false;
}

function exportedComponentRisk(item) {
  const name = String(item?.name || "");
  const filters = Array.isArray(item?.intent_filters) ? item.intent_filters : [];
  const actions = filters.flatMap((filter) => (Array.isArray(filter?.actions) ? filter.actions : []));
  const hasBrowsable = filters.some((filter) => (filter?.categories || []).includes("android.intent.category.BROWSABLE"));
  const hasView = actions.includes("android.intent.action.VIEW");
  const hasCustomAction = actions.some((action) => action && !String(action).startsWith("android.intent.action."));
  if (item?.kind === "provider") return { severity: "medium", label: "provider data may be readable" };
  if (item?.kind === "service") {
    const sensitive = /(?:sleep|endpoint|bridge|rpc|tile|payment|credential|auth|setup|companion|wellbeing|device|profile|account)/i.test(name);
    return { severity: sensitive ? "medium" : "low", label: sensitive ? "bindable service with a sensitive name" : "bindable service" };
  }
  if (item?.kind === "activity") {
    if (hasView || hasBrowsable) return { severity: "medium", label: "deep-link entry point" };
    if (hasCustomAction) return { severity: "medium", label: "custom-action entry point" };
    return { severity: "low", label: "exported activity" };
  }
  if (item?.kind === "receiver") return { severity: "low", label: "broadcast receiver" };
  return { severity: "low", label: "exported component" };
}

function manualPoc({ title, steps, code, safety = "state_changing", confidence = "high", expectedVulnerable, expectedFixed, notes = [], cleanup = [] }) {
  return {
    type: "manual",
    title,
    language: "bash",
    code,
    expected_vulnerable: expectedVulnerable,
    expected_fixed: expectedFixed,
    safety,
    status: "ready_for_manual_validation",
    confidence,
    preconditions: ["Use an authorized test device or emulator with the APK installed."],
    steps,
    notes,
    evidence_refs: [],
    cleanup,
  };
}

function adbPoc({ title, commands, expect, safety = "read_only", confidence = "high", steps = [], code = null, expectedVulnerable, expectedFixed, notes = [] }) {
  const normalized = commands
    .map((command) => (Array.isArray(command) ? { argv: command } : command))
    .filter((command) => Array.isArray(command?.argv) && command.argv.length);
  return {
    type: "adb",
    title,
    language: "bash",
    code: code || normalized.map((command) => `adb ${command.argv.join(" ")}`).join("\n"),
    expected_vulnerable: expectedVulnerable,
    expected_fixed: expectedFixed,
    safety,
    status: "ready_for_manual_validation",
    confidence,
    preconditions: ["Use an authorized emulator or test device with the APK installed."],
    steps,
    notes,
    evidence_refs: [],
    cleanup: [],
    request: {
      commands: normalized,
      ...(expect ? { expect } : {}),
    },
  };
}

function manualRemediation(summary) {
  return { kind: "manual", summary, status: "needs_validation" };
}

const SENSITIVE_ANDROID_PERMISSIONS = new Map([
  ["android.permission.ACCESS_FINE_LOCATION", "precise location"],
  ["android.permission.ACCESS_COARSE_LOCATION", "approximate location"],
  ["android.permission.ACCESS_BACKGROUND_LOCATION", "background location"],
  ["android.permission.CAMERA", "camera"],
  ["android.permission.RECORD_AUDIO", "microphone"],
  ["android.permission.READ_CONTACTS", "contacts read"],
  ["android.permission.WRITE_CONTACTS", "contacts write"],
  ["android.permission.READ_CALL_LOG", "call log read"],
  ["android.permission.WRITE_CALL_LOG", "call log write"],
  ["android.permission.READ_SMS", "SMS read"],
  ["android.permission.SEND_SMS", "SMS send"],
  ["android.permission.READ_PHONE_STATE", "phone state"],
  ["android.permission.CALL_PHONE", "phone calls"],
  ["android.permission.READ_EXTERNAL_STORAGE", "external storage read"],
  ["android.permission.WRITE_EXTERNAL_STORAGE", "external storage write"],
  ["android.permission.BODY_SENSORS", "body sensors"],
  ["android.permission.BLUETOOTH_SCAN", "Bluetooth scan"],
  ["android.permission.BLUETOOTH_CONNECT", "Bluetooth connect"],
]);

const ANALYTICS_SDK_PATTERN = /facebook|meta platforms|datadog|pendo|firebase|google analytics|adjust|appsflyer|branch|mixpanel|amplitude|segment|braze|onesignal|unity ads|adcolony|applovin|ironsource|vungle|chartboost|mopub|tapjoy|bytedance|tiktok|analytics|advertis/i;

function isAnalyticsSdk(name) {
  return ANALYTICS_SDK_PATTERN.test(String(name || ""));
}

function isDebugNetworkAddress(value) {
  const text = String(value || "").trim().toLowerCase();
  return /^(?:10\.0\.2\.[0-9]+|10\.0\.3\.[0-9]+|127\.|localhost|0\.0\.0\.0|::1)/.test(text);
}

function browsableActivities(apk) {
  const rows = [];
  for (const item of Array.isArray(apk?.components?.activities) ? apk.components.activities : []) {
    if (!item?.exported || item.permission) continue;
    const filter = (Array.isArray(item.intent_filters) ? item.intent_filters : []).find((candidate) => {
      const categories = Array.isArray(candidate.categories) ? candidate.categories : [];
      const data = Array.isArray(candidate.data) ? candidate.data : [];
      return categories.includes("android.intent.category.BROWSABLE")
        || data.some((entry) => entry?.scheme || entry?.host);
    });
    if (filter) rows.push({ ...item, filter });
  }
  return rows;
}

export function shortComponent(packageName, name) {
  if (!name) return name;
  if (packageName && name.startsWith(`${packageName}.`)) return `.${name.slice(packageName.length + 1)}`;
  return name;
}

export function providerUri(authority, contentUris = []) {
  if (!authority) return "content://authority/";
  const match = (Array.isArray(contentUris) ? contentUris : []).find((uri) => {
    try {
      const parsed = new URL(uri);
      return parsed.host === authority && parsed.pathname && parsed.pathname !== "/";
    } catch {
      return false;
    }
  });
  return match || `content://${authority}/`;
}

function filterDeepLinkData(filter) {
  const data = Array.isArray(filter?.data) ? filter.data : [];
  const explicit = data.find((item) => item?.scheme && item?.host);
  const scheme = explicit?.scheme || data.find((item) => item?.scheme)?.scheme || "";
  if (!scheme) return null;
  const host = explicit?.host || data.find((item) => item?.host)?.host || "";
  const pathEntry = data.find((item) => (item?.path || item?.pathPrefix) && (!item?.scheme || item.scheme === scheme));
  const pathValue = explicit?.path || explicit?.pathPrefix || pathEntry?.path || pathEntry?.pathPrefix || "";
  return { scheme, host, path: pathValue, uri: `${scheme}://${host}${pathValue}` };
}

export function componentCommand(component, packageName, contentUris = []) {
  const target = `${packageName}/${shortComponent(packageName, component.name)}`;
  if (component.kind === "activity") {
    const filter = (component.intent_filters || []).find((item) => (item.actions || []).includes("android.intent.action.VIEW") && filterDeepLinkData(item))
      || (component.intent_filters || []).find((item) => filterDeepLinkData(item));
    if (filter) {
      const data = filterDeepLinkData(filter);
      const uri = data.uri;
      const action = (filter.actions || [])[0] || "android.intent.action.VIEW";
      return {
        argv: ["shell", "am", "start", "-n", target, "-a", action, "-d", uri],
        expect: { exit_code: 0, stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Activity not started"], stderr_not_contains: ["Exception", "Error:"] },
      };
    }
    return {
      argv: ["shell", "am", "start", "-n", target],
      expect: { exit_code: 0, stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Activity not started"], stderr_not_contains: ["Exception", "Error:"] },
    };
  }
  if (component.kind === "service") {
    return {
      argv: ["shell", "am", "start-foreground-service", "-n", target],
      expect: { exit_code: 0, stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Not found"], stderr_not_contains: ["Exception", "Error:"] },
    };
  }
  if (component.kind === "receiver") {
    const action = (component.intent_filters?.[0]?.actions || [])[0] || "android.intent.action.BOOT_COMPLETED";
    return {
      argv: ["shell", "am", "broadcast", "-a", action, "-n", target],
      expect: { exit_code: 0, stdout_not_contains: ["Permission Denial", "SecurityException"], stderr_not_contains: ["Exception", "Error:", "Unknown URI"] },
    };
  }
  if (component.kind === "provider") {
    const authority = (component.authorities || [])[0];
    if (!authority) return null;
    return {
      argv: ["shell", "content", "query", "--uri", providerUri(authority, contentUris)],
      expect: { exit_code: 0, stdout_not_contains: ["Permission Denial", "SecurityException"], stderr_not_contains: ["Exception", "Error:", "Unknown URI"] },
    };
  }
  return null;
}

function componentPoc(component, packageName, contentUris = []) {
  const target = `${packageName}/${shortComponent(packageName, component.name)}`;
  if (component.kind === "activity") {
    const filter = (component.intent_filters || []).find((item) => (item.actions || []).includes("android.intent.action.VIEW") && filterDeepLinkData(item))
      || (component.intent_filters || []).find((item) => filterDeepLinkData(item));
    if (filter) {
      const data = filterDeepLinkData(filter);
      const uri = data.uri;
      const action = (filter.actions || [])[0] || "android.intent.action.VIEW";
      return {
        title: `Launch exported activity ${component.name}`,
        steps: [`Trigger the exported deep link with adb.`, `Observe whether the activity opens without a permission prompt.`],
        code: `adb shell am start -a "${action}" -d "${uri}" ${packageName}\nadb shell am start -n ${target}`,
        expectedVulnerable: "The activity launches or handles attacker-controlled data without a permission denial.",
        expectedFixed: "The activity rejects the call with a SecurityException or does not export the component.",
        notes: [],
      };
    }
    return {
      title: `Launch exported activity ${component.name}`,
      steps: ["Start the exported activity directly with adb.", "Observe whether it opens without a permission prompt."],
      code: `adb shell am start -n ${target}`,
      expectedVulnerable: "The activity opens for another app or adb without a permission denial.",
      expectedFixed: "The activity is not exported or requires a signature-level permission.",
    };
  }
  if (component.kind === "service") {
    return {
      title: `Start exported service ${component.name}`,
      steps: ["Start the exported service with adb.", "Observe whether the service accepts the request."],
      code: `adb shell am startservice -n ${target}\n# If the service requires a foreground start on Android 8+, use:\n# adb shell am start-foreground-service -n ${target}`,
      expectedVulnerable: "The service starts or handles the intent without a permission denial.",
      expectedFixed: "The service is not exported or requires a signature-level permission.",
    };
  }
  if (component.kind === "receiver") {
    const action = (component.intent_filters?.[0]?.actions || [])[0] || "android.intent.action.BOOT_COMPLETED";
    return {
      title: `Send broadcast to exported receiver ${component.name}`,
      steps: [`Broadcast the receiver's action with adb.`, `Observe whether the receiver processes the broadcast.`],
      code: `adb shell am broadcast -a "${action}" -n ${target}`,
      expectedVulnerable: "The receiver processes the broadcast without a permission denial.",
      expectedFixed: "The receiver is not exported or requires a signature-level permission.",
    };
  }
  if (component.kind === "provider") {
    const authority = (component.authorities || [])[0] || "authority";
    return {
      title: `Query exported provider ${component.name}`,
      steps: ["Query the exported content provider with adb.", "Check whether data is returned without a permission denial."],
      code: `adb shell content query --uri ${providerUri(authority, contentUris)}`,
      safety: "read_only",
      expectedVulnerable: "The provider returns rows or metadata without a permission denial.",
      expectedFixed: "The provider rejects the query with a SecurityException or requires a permission.",
    };
  }
  return null;
}

export function apkFindings(context, repo, limits = {}, onFinding = null) {
  const apk = context?.apk;
  applyDecodedResources(context, repo);
  if (!apk || typeof apk !== "object") return [];
  if (Array.isArray(apk.errors) && apk.errors.length && !apk.package) return [];
  // Decoded resources carry API keys, tokens, and crypto material that the DEX
  // string scanner cannot see. Merge them before the finding is built.
  mergeResourceSecretHits(apk, context?.review_id);
  const contentUris = Array.isArray(apk.dex?.content_uris) ? apk.dex.content_uris : [];
  const evidenceDir = path.join(repo, ".review-evidence");
  const evidenceFile = path.join(evidenceDir, "apk-assessment.txt");
  const evidenceFiles = {
    manifest: path.join(evidenceDir, "manifest.xml"),
    dex: path.join(evidenceDir, "dex-strings.txt"),
    certificates: path.join(evidenceDir, "certificates.txt"),
  };
  const evidenceLines = {};
  for (const [key, file] of Object.entries(evidenceFiles)) {
    try {
      evidenceLines[key] = fs.readFileSync(file, "utf8").split(/\r?\n/);
    } catch {
      evidenceLines[key] = [];
    }
  }
  const lines = [];
  const push = (value) => {
    lines.push(truncate(value, 300));
    return lines.length;
  };
  const apkLabel = apk.source_file || `${apk.package || "uploaded"}.apk`;
  const artifactEvidence = (key, index, line, claim) => {
    const text = String(line || "").slice(0, 2000);
    if (key === "dex") {
      // dex-strings.txt rows look like: classes2.dex<TAB>#9362<TAB>secret:...<TAB>value
      const match = text.match(/^(\S+)\s+#(\d+)\s+(.*)$/);
      if (match) {
        const indexValue = Number(match[2]) || 1;
        return {
          path: match[1],
          line_start: indexValue,
          line_end: indexValue,
          location: `string #${indexValue}`,
          excerpt: text,
          claim,
          artifact: true,
        };
      }
      return {
        path: apkLabel,
        line_start: 1,
        line_end: 1,
        location: "DEX strings",
        excerpt: text,
        claim,
        artifact: true,
      };
    }
    const lineNumber = index + 1;
    if (key === "manifest") {
      return {
        path: "AndroidManifest.xml",
        line_start: lineNumber,
        line_end: lineNumber,
        location: `line ${lineNumber}`,
        excerpt: text,
        claim,
        artifact: true,
      };
    }
    if (key === "certificates") {
      return {
        path: "META-INF signing certificate",
        line_start: lineNumber,
        line_end: lineNumber,
        location: `entry ${lineNumber}`,
        excerpt: text,
        claim,
        artifact: true,
      };
    }
    return {
      path: apkLabel,
      line_start: lineNumber,
      line_end: lineNumber,
      location: `line ${lineNumber}`,
      excerpt: text,
      claim,
      artifact: true,
    };
  };
  const evidenceAt = (line, claim) => ({
    path: apkLabel,
    line_start: line,
    line_end: line,
    location: `assessment line ${line}`,
    excerpt: lines[line - 1] || "",
    claim,
    artifact: true,
  });
  // Prefer the actual captured artifact (decoded manifest, matched DEX strings,
  // certificate dump) over the synthesized assessment summary. Fall back to the
  // summary when a pre-existing review has no captured artifacts.
  const evidenceFrom = (key, needle, claim, fallbackLine) => {
    const fileLines = evidenceLines[key] || [];
    const search = String(needle || "").toLowerCase();
    if (search) {
      const index = fileLines.findIndex((value) => value.toLowerCase().includes(search));
      if (index >= 0) return artifactEvidence(key, index, fileLines[index], claim);
    }
    return evidenceAt(fallbackLine, claim);
  };
  const componentNeedle = (item) => String(item?.name || "").split(".").pop() || item?.name || "";
  const packageName = apk.package || "unknown.package";
  const components = componentCounts(apk);
  const exported = exportedComponents(apk);
  const declaredPermissions = new Set(
    (Array.isArray(apk.permissions) ? apk.permissions : [])
      .filter((permission) => permission?.declared)
      .map((permission) => permission.name)
      .filter(Boolean),
  );
  const singularKind = { activities: "activity", services: "service", receivers: "receiver", providers: "provider" };
  const externallyProtected = [];
  for (const [kind, items] of Object.entries(apk.components || {})) {
    for (const item of Array.isArray(items) ? items : []) {
      if (item?.exported && item?.permission && !declaredPermissions.has(item.permission)) {
        externallyProtected.push({ kind: singularKind[kind] || kind, ...item });
      }
    }
  }
  const findings = [];
  const pushFinding = (finding) => { findings.push(finding); try { onFinding?.(finding); } catch { /* live progress is best effort */ } };
  // APK deterministic coverage should not starve on shallow AI profiles: deep-link
  // and JS-bridge findings require depth >= 2/3. Floor at 3 for package reviews.
  const depth = Math.max(3, Number(limits.depth) || 0);

  push("APK static assessment");
  push(`Source: ${apk.source_file || "uploaded package"}`);
  push(`Format: ${apk.format || "apk"}`);
  push(`Package: ${packageName}`);
  push(`App: ${apk.app_name || "—"}`);
  push(`Version: ${apk.version_name || "—"} (${apk.version_code || "—"})`);
  push(`SDK: min ${apk.min_sdk ?? "—"}, target ${apk.target_sdk ?? "—"}`);
  push(`Components: ${components.activities} activities, ${components.services} services, ${components.receivers} receivers, ${components.providers} providers`);
  push(`Permissions: ${Array.isArray(apk.permissions) ? apk.permissions.length : 0}`);
  const flags = apk.flags || {};
  push(`Flags: debuggable=${Boolean(flags.debuggable)}, allowBackup=${Boolean(flags.allow_backup)}, cleartext=${Boolean(flags.uses_cleartext_traffic)}, sharedUserId=${flags.shared_user_id || "none"}`);
  const signing = apk.signing || {};
  push(`Signing: v1=${signing.v1 ?? "?"}, v2=${signing.v2 ?? "?"}, v3=${signing.v3 ?? "?"}, debug=${Boolean(signing.debug_certificate)}, aab=${Boolean(signing.aab)}`);
  for (const cert of Array.isArray(signing.certificates) ? signing.certificates.slice(0, 3) : []) {
    push(`Certificate: ${cert.subject || "—"}; valid ${cert.valid_from || "—"} to ${cert.valid_to || "—"}; ${cert.hash_algorithm || "unknown"} digest; SHA-256 ${cert.sha256 || "—"}`);
  }
  push(`DEX: ${apk.dex?.files || 0} file(s), ${apk.dex?.strings || 0} string(s); native libraries: ${Array.isArray(apk.native_libraries) ? apk.native_libraries.length : 0}`);
  const apiHits = apk.dex?.api_hits || {};
  const trackers = Array.isArray(apiHits.trackers) ? apiHits.trackers : [];
  const ipAddresses = (Array.isArray(apiHits.ip_addresses) ? apiHits.ip_addresses : []).filter((address) => (
    !/^(?:127\.|10\.0\.2\.2$|10\.0\.3\.2$|0\.0\.0\.0$|::1$)/.test(String(address))
  ));
  const pinning = Boolean(apiHits.certificate_pinning);
  push(`Certificate pinning indicators: ${pinning ? "present" : "not detected"}${flags.network_security_config ? ` (networkSecurityConfig=${flags.network_security_config})` : ""}`);
  if (trackers.length) push(`Third-party SDK/telemetry indicators: ${trackers.join(", ")}`);
  if (ipAddresses.length) push(`Hardcoded IP addresses: ${ipAddresses.slice(0, 12).join(", ")}`);
  push(`Code indicators: random=${Boolean(apiHits.insecure_random)}, logging=${Boolean(apiHits.logging)}, rawSQL=${Boolean(apiHits.raw_sql)}, externalStorage=${Boolean(apiHits.external_storage)}, tempFile=${Boolean(apiHits.temp_file)}, clipboard=${Boolean(apiHits.clipboard)}, webviewJavaScript=${Boolean(apiHits.webview_javascript)}`);
  const defenses = apk.defenses || {};
  const defenseInventory = [];
  if (defenses.anti_debug || apiHits.debugger_check) defenseInventory.push("anti-debug");
  if (defenses.anti_vm || apiHits.emulator_detection) defenseInventory.push("anti-VM / emulator detection");
  if (defenses.root_detection || apiHits.root_detection) defenseInventory.push("root detection");
  if (defenses.certificate_pinning || pinning) defenseInventory.push("certificate pinning");
  if (defenses.pairip) defenseInventory.push("PairIP license/integrity gate");
  if (defenses.play_integrity) defenseInventory.push("Google Play Integrity");
  if (defenses.play_installer) defenseInventory.push("Play Store installer check");
  if (defenses.play_licensing) defenseInventory.push("Google Play licensing");
  if (defenses.play_signature) defenseInventory.push("Play signature check");
  for (const packer of Array.isArray(defenses.packers) ? defenses.packers : []) defenseInventory.push(`packer: ${packer}`);
  const obfuscators = [
    ...(Array.isArray(defenses.obfuscators) ? defenses.obfuscators : []),
    ...(defenses.obfuscator ? [defenses.obfuscator] : []),
  ];
  if (obfuscators.length) defenseInventory.push(`obfuscator: ${[...new Set(obfuscators)].join(", ")}`);
  if (apiHits.integrity_check) defenseInventory.push("integrity / attestation checks");
  if (apiHits.tamper_check) defenseInventory.push("signature / tamper checks");
  // Compilers (Kotlin/R8/…) are build inventory, not application defenses.
  push(`Application defenses: ${defenseInventory.length ? defenseInventory.join(", ") : "none detected"}`);
  for (const error of (Array.isArray(apk.errors) ? apk.errors : []).slice(0, 10)) push(`Analyzer note: ${error}`);

  if (flags.debuggable) {
    const line = push("android:debuggable=\"true\" allows debugger attachment and run-as access on debuggable builds.");
    pushFinding({
      severity: "high",
      category: "security",
      title: "Android application is debuggable",
      impact: "The APK declares android:debuggable=\"true\". On a debuggable build an attacker with device or adb access can attach a debugger, inspect application data, and execute code in the app process.",
      evidence: [evidenceFrom("manifest", 'debuggable="true"', "Manifest declares debuggable=true.", line)],
      recommendation: "Remove android:debuggable or set it to false in release builds. Verify the release manifest and build variant before publishing.",
      effort: "S",
      owner: "Mobile",
      verification: "The release manifest contains android:debuggable=\"false\" and a release build no longer permits run-as.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Disable debuggable in the release build type and verify the merged manifest."),
      proof_of_concept: adbPoc({
        title: "Confirm debuggable application data access",
        steps: ["Install the APK on an authorized emulator or test device.", "Run the adb commands and check whether run-as succeeds."],
        commands: [
          { id: "run-as-id", argv: ["shell", "run-as", packageName, "id"] },
          { id: "run-as-ls", argv: ["shell", "run-as", packageName, "ls", "-la", `/data/data/${packageName}`] },
        ],
        expect: { exit_code: 0, stdout_not_contains: ["not debuggable", "Permission denied", "unknown package"], stderr_not_contains: ["Exception", "Error:"] },
        safety: "read_only",
        code: `adb shell run-as ${packageName} id\nadb shell run-as ${packageName} ls -la /data/data/${packageName}`,
        expectedVulnerable: "run-as succeeds and lists the application's private data directory.",
        expectedFixed: "run-as fails with 'package not debuggable' or a permission error.",
      }),
    });
  }

  const reportableExports = exported.filter((item) => !isInformationalExport(item));
  const componentFindings = reportableExports.filter((item) => item.kind !== "provider");
  for (const item of componentFindings.slice(0, 24)) {
    const risk = exportedComponentRisk(item);
    const short = String(item.name || "").split(".").filter(Boolean).pop() || item.name;
    const title = item.kind === "service"
      ? `Exported service ${short} is bindable by other apps`
      : item.kind === "receiver"
        ? `Exported receiver ${short} accepts external broadcasts`
        : (item.intent_filters || []).some((filter) => (filter?.categories || []).includes("android.intent.category.BROWSABLE"))
          ? `Exported deep-link activity ${short} accepts external URIs`
          : `Exported activity ${short} accepts external intents`;
    const line = push(`Exported ${item.kind}: ${item.name}${item.deep_link ? " (deep link)" : ""}${item.authorities?.length ? ` authorities=${item.authorities.join(",")}` : ""}`);
    const poc = componentPoc(item, packageName, contentUris);
    const command = componentCommand(item, packageName, contentUris);
    const probeFilter = (item.intent_filters || []).find((filter) => (filter?.actions || []).includes("android.intent.action.VIEW"))
      || (item.intent_filters || [])[0]
      || null;
    const probeAction = (probeFilter?.actions || [])[0] || null;
    const probeData = probeFilter ? filterDeepLinkData(probeFilter) : null;
    const probeUri = probeData?.uri || null;
    const deepLink = (item.intent_filters || []).some((filter) => filter?.deep_link
      || (filter?.categories || []).includes("android.intent.category.BROWSABLE"));
    pushFinding({
      severity: risk.severity,
      category: "security",
      title,
      component: { kind: item.kind, name: item.name, action: probeAction, data: probeUri },
      impact: `${item.kind} ${item.name} is exported without a component-level permission and is a ${risk.label}. Reachability is confirmed from the manifest, but the security effect is not validated until the handler or Binder is exercised with adversarial input.${command || poc ? "" : " No direct adb invocation is available for this component type."}`,
      evidence: [evidenceFrom("manifest", componentNeedle(item), `${item.kind} ${item.name} is exported without a component-level permission.`, line)],
      recommendation: "Set android:exported=\"false\" unless cross-app access is required. For components that must remain exported, enforce a signature-level permission and validate every intent extra, URI, action, and Binder argument.",
      effort: "M",
      owner: "Mobile",
      verification: "A different-signature app cannot invoke the component, or the handler rejects untrusted input.",
      confidence: "medium",
      status: "partially_confirmed",
      requires_validation: true,
      claim_verdict: "partial",
      claims: [
        {
          id: "exported_component",
          kind: "artifact",
          statement: "The cited component is exported in the decoded manifest.",
          verdict: "supported",
          reason: `${item.kind} ${item.name} is exported without a component-level permission.`,
        },
        {
          id: "exported_impact",
          kind: "impact",
          statement: "The exported component exposes a sensitive action to an untrusted caller.",
          verdict: "unverified",
          reason: "Reachability is confirmed; no adversarial invocation or sensitive effect was demonstrated.",
        },
      ],
      remediation: manualRemediation("Remove unnecessary export or require a signature-level permission and validate input."),
      // Package/component names come from the APK — these PoCs are runnable as-is.
      proof_of_concept: command ? adbPoc({
        title: `Validate ${item.kind} ${short}`,
        steps: [
          "Install the APK on an authorized test device.",
          ...(poc?.steps || []),
          "Inspect the resulting screen, state change, or Binder response.",
        ],
        commands: [command],
        expect: {
          exit_code: 0,
          stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Not found", "Error: Activity not started"],
          stderr_not_contains: ["Exception", "Error:"],
        },
        safety: deepLink || item.kind === "receiver" ? "state_changing" : "read_only",
        confidence: "medium",
        code: `adb ${(command.argv || []).join(" ")}`,
        expectedVulnerable: poc?.expectedVulnerable
          || "The component accepts the call without a permission denial.",
        expectedFixed: poc?.expectedFixed
          || "The component is not exported or requires a signature-level permission.",
        notes: ["A successful launch or bind confirms reachability only; impact still requires handler analysis."],
      }) : null,
    });
  }
  const providerExports = reportableExports.filter((item) => item.kind === "provider" && !item.grant_uri_permissions);
  for (const item of providerExports.slice(0, 12)) {
    const short = String(item.name || "").split(".").filter(Boolean).pop() || item.name;
    const line = push(`Exported provider: ${item.name} authorities=${(item.authorities || []).join(",") || "—"} permission=${item.permission || "none"}`);
    const poc = componentPoc(item, packageName, contentUris);
    const command = componentCommand(item, packageName, contentUris);
    pushFinding({
      severity: "medium",
      category: "security",
      title: `Exported content provider ${short} is accessible without permission`,
      impact: `The content provider ${item.name} is exported with authorities ${(item.authorities || []).join(", ") || "—"} and has no read or write permission. Reachability is visible in the manifest; the data exposed and the effect of a query are not validated until the provider is exercised.`,
      evidence: [evidenceFrom("manifest", componentNeedle(item), `provider ${item.name} is exported without a read or write permission.`, line)],
      recommendation: "Set android:exported=\"false\" or require a signature-level read/write permission, and validate every URI path and projection.",
      effort: "M",
      owner: "Mobile",
      verification: "A different-signature app cannot query the provider or receives only non-sensitive data.",
      confidence: "medium",
      status: "partially_confirmed",
      requires_validation: true,
      claim_verdict: "partial",
      claims: [
        {
          id: "exported_provider",
          kind: "artifact",
          statement: "The cited content provider is exported in the decoded manifest.",
          verdict: "supported",
          reason: `provider ${item.name} is exported with no read or write permission.`,
        },
        {
          id: "exported_provider_impact",
          kind: "impact",
          statement: "The exported provider exposes sensitive data to an untrusted caller.",
          verdict: "unverified",
          reason: "Reachability is confirmed; no provider query or returned data was demonstrated.",
        },
      ],
      remediation: manualRemediation("Remove unnecessary provider export or require a signature-level permission."),
      proof_of_concept: command ? adbPoc({
        title: `Query ${short}`,
        steps: poc?.steps || ["Query the exported content provider with adb.", "Check whether data is returned without a permission denial."],
        commands: [command],
        expect: {
          exit_code: 0,
          stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Not found"],
          stderr_not_contains: ["Exception", "Error:"],
        },
        safety: "read_only",
        confidence: "medium",
        code: `adb ${(command.argv || []).join(" ")}`,
        expectedVulnerable: poc?.expectedVulnerable || "The provider returns rows or metadata without a permission denial.",
        expectedFixed: poc?.expectedFixed || "The provider rejects the query with a SecurityException or requires a permission.",
        notes: ["A successful query confirms reachability; review returned columns for sensitive data."],
      }) : null,
    });
  }
  const remainingExports = componentFindings.slice(24);
  if (remainingExports.length) {
    pushFinding({
      severity: "low",
      category: "security",
      title: `${remainingExports.length} additional exported components need review`,
      impact: `These components are exported without a component-level permission: ${remainingExports.map((item) => `${item.kind} ${item.name}`).join(", ")}. The list is capped to keep the report focused; review them in the manifest.`,
      evidence: [],
      recommendation: "Reduce exported surface and require signature-level permissions where export is required.",
      effort: "S",
      owner: "Mobile",
      verification: "Each component is either non-exported or permission-protected.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Review the remaining exported components."),
    });
  }

  const providerGrant = (apk.components?.providers || []).filter((item) => item.exported && item.grant_uri_permissions);
  if (providerGrant.length) {
    const evidence = providerGrant.slice(0, 5).map((item) => {
      const line = push(`Exported provider grants URI permissions: ${item.name} authorities=${(item.authorities || []).join(",") || "—"}`);
      return evidenceFrom("manifest", componentNeedle(item), `Provider ${item.name} is exported and allows URI permission grants.`, line);
    });
    pushFinding({
      severity: "high",
      category: "security",
      title: "Exported content provider grants URI permissions",
      impact: "One or more exported providers allow URI permission grants. If paths are not constrained, another app can obtain read or write access to provider data through a granted URI.",
      evidence,
      recommendation: "Set android:exported=\"false\" or enforce a signature-level permission, restrict android:grantUriPermissions, and validate paths with android:pathPermission or a restricted-path configuration.",
      effort: "M",
      owner: "Mobile",
      verification: "Unauthorized apps cannot query or write to the provider; URI grants are limited to required paths.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Restrict exported providers and URI grant paths."),
      proof_of_concept: adbPoc({
        title: "Query exported provider with URI grants",
        steps: ["Install the APK on an authorized emulator or test device.", "Query the exported provider and inspect the result."],
        commands: providerGrant.slice(0, 3).flatMap((item) => {
          const authority = (item.authorities || [])[0];
          return authority ? [{ id: `query-${authority}`, argv: ["shell", "content", "query", "--uri", providerUri(authority, contentUris)] }] : [];
        }),
        expect: { exit_code: 0, stdout_not_contains: ["Permission Denial", "SecurityException"], stderr_not_contains: ["Exception", "Error:", "Unknown URI"] },
        safety: "read_only",
        expectedVulnerable: "The provider returns rows or metadata without a permission denial.",
        expectedFixed: "The provider rejects the query with a SecurityException or requires a permission.",
        notes: ["Some providers expose no rows for a bare collection URI; use a discovered path if needed."],
      }),
    });
  }

  if (signing.debug_certificate) {
    const line = push(`Debug signing certificate detected: ${(signing.certificates?.[0]?.subject) || "Android Debug"}`);
    pushFinding({
      severity: "high",
      category: "build",
      title: "APK is signed with the Android debug certificate",
      impact: "The APK uses the well-known Android debug key. Debug-signed builds are not suitable for distribution; anyone with the debug key can produce an update that the device may accept for the same package.",
      evidence: [evidenceFrom("certificates", "Android Debug", "The signing certificate common name is Android Debug.", line)],
      recommendation: "Sign release APKs with a protected release keystore, restrict access to the signing key, and verify the certificate before publishing.",
      effort: "S",
      owner: "Mobile",
      verification: "The release certificate is not the Android debug certificate and the signing key is stored in a controlled signing service.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Replace the debug signing key with the release signing configuration."),
      proof_of_concept: manualPoc({
        title: "Inspect the APK signing certificate",
        steps: ["Run the local signing inspection command against a copy of the APK."],
        // apksigner understands APK Signature Scheme v2/v3. keytool only reads
        // JAR (v1) signatures and reports modern APKs as "Not a signed jar file".
        code: `apksigner verify --print-certs <apk>\n# v1-only fallback: keytool -printcert -jarfile <apk>`,
        safety: "read_only",
        confidence: "high",
        expectedVulnerable: "The certificate subject contains CN=Android Debug.",
        expectedFixed: "The certificate is the controlled release certificate.",
      }),
    });
  }

  const certIssues = [];
  for (const cert of Array.isArray(signing.certificates) ? signing.certificates : []) {
    const expires = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
    if (Number.isFinite(expires) && expires < Date.now()) certIssues.push(`certificate expired ${cert.valid_to}`);
    if (["md5", "sha1"].includes(String(cert.hash_algorithm || "").toLowerCase())) certIssues.push(`weak ${cert.hash_algorithm} digest`);
  }
  if (!signing.v2 && !signing.v3 && signing.v1 && !signing.aab) certIssues.push("v1-only signing");
  if (certIssues.length) {
    const line = push(`Signing issues: ${certIssues.join("; ")}`);
    pushFinding({
      severity: "medium",
      category: "build",
      title: "APK signing configuration has weaknesses",
      impact: `The signing configuration has one or more weaknesses: ${certIssues.join("; ")}. This can weaken update authenticity, tamper detection, or long-term trust in the package.`,
      evidence: [evidenceFrom("certificates", signing.certificates?.[0]?.sha256 || "Certificate", `Signing issues: ${certIssues.join("; ")}.`, line)],
      recommendation: "Use a current release certificate with SHA-256 or stronger, enable v2/v3 signing, and rotate or replace expired certificates through a controlled signing process.",
      effort: "M",
      owner: "Mobile",
      verification: "The APK is signed with a valid release certificate using v2/v3 and a strong digest.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Re-sign with a current release certificate and v2/v3 signing enabled."),
    });
  }

  if (flags.allow_backup) {
    const line = push(`android:allowBackup is enabled (${flags.allow_backup_explicit ? "explicit" : "default"}).`);
    const rules = apk.resource_rules || null;
    const backupRuleEvidence = [];
    let rulesResolved = false;
    if (rules?.backup?.file) {
      rulesResolved = true;
      backupRuleEvidence.push({
        path: `_apktool-resources/res/xml/${rules.backup.file}`,
        line_start: 1,
        line_end: 1,
        excerpt: `Includes: ${(rules.backup.includes || []).map((item) => `${item.domain}:${item.path}`).join(", ") || "none"}. Excludes: ${(rules.backup.excludes || []).map((item) => `${item.domain}:${item.path}`).join(", ") || "none"}.`,
        claim: "Decoded backup rules.",
        artifact: true,
      });
    }
    if (rules?.data_extraction?.file) {
      rulesResolved = true;
      backupRuleEvidence.push({
        path: `_apktool-resources/res/xml/${rules.data_extraction.file}`,
        line_start: 1,
        line_end: 1,
        excerpt: `Data-extraction includes: ${(rules.data_extraction.includes || []).map((item) => `${item.domain}:${item.path}`).join(", ") || "none"}. Excludes: ${(rules.data_extraction.excludes || []).map((item) => `${item.domain}:${item.path}`).join(", ") || "none"}.`,
        claim: "Decoded data-extraction rules.",
        artifact: true,
      });
    }
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "Android application backup is enabled",
      impact: rulesResolved
        ? "The APK permits Android backup. The decoded backup/data-extraction rules determine which paths are included; review the listed rules before treating all app data as extractable."
        : "The APK permits Android backup. On supported devices, application data may be copied through adb or cloud backup, potentially exposing tokens, cached data, or user records.",
      evidence: [evidenceFrom("manifest", "allowBackup", "Manifest permits application backup.", line), ...backupRuleEvidence],
      resolved_resources: rulesResolved,
      recommendation: "Set android:allowBackup=\"false\" or provide explicit backup/data-extraction rules that exclude credentials and sensitive stores.",
      effort: "S",
      owner: "Mobile",
      verification: "Backup is disabled or restricted to non-sensitive data by backup rules.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Disable backup or add restrictive backup/data-extraction rules."),
      proof_of_concept: manualPoc({
        title: "Attempt an application data backup",
        steps: ["Install the APK on an authorized test device.", "Run adb backup and inspect whether application data is included."],
        code: `adb backup -f ${packageName}.ab ${packageName}`,
        safety: "read_only",
        confidence: "medium",
        expectedVulnerable: "The backup completes and includes application data.",
        expectedFixed: "The package does not allow backup or excludes sensitive data.",
        notes: ["Android 12+ may restrict adb backup behavior; verify on the target OS version."],
      }),
    });
  }

  const ignoredHttpHost = /(^|\.)(?:g\.co|dashif\.org|w3\.org|schemas\.android\.com|xmlpull\.org|apache\.org|example\.com|localhost)$/i;
  const httpUrls = (apk.dex?.urls || []).filter((item) => (
    item.scheme === "http"
    && item.host
    && !ignoredHttpHost.test(item.host)
    && !/^127\./.test(item.host)
  ));
  // A URL string is not permission to use cleartext. Only report this when
  // the manifest actually permits cleartext; runtime traffic catches the rest.
  if (flags.uses_cleartext_traffic) {
    const evidence = [];
    if (flags.uses_cleartext_traffic) {
      const line = push(`Cleartext traffic permitted: ${flags.uses_cleartext_traffic_explicit ? "explicit manifest flag" : "default for target SDK"}`);
      evidence.push(evidenceFrom("manifest", "usesCleartextTraffic", "Manifest permits cleartext network traffic.", line));
    }
    for (const url of httpUrls.slice(0, 8)) {
      const line = push(`Cleartext HTTP endpoint: http://${url.host}${url.path || "/"}`);
      evidence.push(evidenceFrom("dex", url.host, `Cleartext endpoint http://${url.host}${url.path || "/"} is referenced in DEX strings.`, line));
    }
    pushFinding({
      severity: "medium",
      category: "security",
      title: "APK permits or references cleartext HTTP traffic",
      impact: `The APK ${flags.uses_cleartext_traffic ? "permits cleartext traffic" : "contains cleartext endpoints"}${httpUrls.length ? ` and references ${httpUrls.length} HTTP endpoint${httpUrls.length === 1 ? "" : "s"}` : ""}. Cleartext requests can be intercepted or modified on a hostile network.`,
      evidence,
      recommendation: "Enforce HTTPS, set android:usesCleartextTraffic=\"false\", and use a network security configuration that limits any required cleartext domains to development only.",
      effort: "M",
      owner: "Mobile",
      verification: "The release manifest disables cleartext traffic and no production endpoint uses http://.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Disable cleartext traffic and migrate endpoints to HTTPS."),
    });
  }

  const sensitiveApis = [];
  if (apiHits.command_exec || apiHits.cat_command) {
    const line = push(`DEX references system command execution: ${apiHits.cat_command ? "/system/bin/cat" : "Runtime.exec/ProcessBuilder"}.`);
    sensitiveApis.push("command execution");
    pushFinding({
      severity: "high",
      category: "security",
      title: "APK invokes system commands to read or process local data",
      impact: "DEX strings reference shell command execution (for example /system/bin/cat, Runtime.exec, or ProcessBuilder). If the command or its arguments are influenced by untrusted input, this can lead to command injection or disclosure of app-private files.",
      evidence: [evidenceFrom("dex", apiHits.cat_command ? "api:cat_command" : "api:command_exec", "DEX strings reference shell command execution.", line)],
      recommendation: "Replace shell commands with scoped platform APIs, validate every argument, and never pass untrusted input to a shell.",
      effort: "M",
      owner: "Mobile",
      verification: "The app no longer invokes a shell or system command with untrusted input.",
      confidence: "high",
      status: "needs_validation",
      remediation: manualRemediation("Replace shell command execution with scoped platform APIs."),
    });
  }
  if (apiHits.device_identifiers) {
    const line = push("DEX references TelephonyManager device identifiers (IMEI/IMSI/MEID).");
    sensitiveApis.push("device identifiers");
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "APK reads persistent device identifiers",
      impact: "DEX strings reference TelephonyManager.getDeviceId, getImei, getMeid, or getSubscriberId. These identifiers are persistent and can be used to track a user across sessions or apps.",
      evidence: [evidenceFrom("dex", "api:device_identifiers", "DEX references persistent device identifier APIs.", line)],
      recommendation: "Avoid persistent hardware identifiers. Use scoped, resettable identifiers and document the purpose and retention.",
      effort: "M",
      owner: "Privacy",
      verification: "The app does not collect persistent device identifiers or documents a lawful, scoped need.",
      confidence: "high",
      status: "needs_validation",
      remediation: manualRemediation("Remove persistent device identifier collection or document a scoped need."),
    });
  }
  if (apiHits.sms_send) {
    const line = push("DEX references SmsManager.sendTextMessage/sendMultipartTextMessage.");
    sensitiveApis.push("SMS sending");
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "APK can send SMS messages",
      impact: "DEX strings reference SmsManager. If the app sends SMS without clear user action, it can incur charges, leak data, or be abused for premium-rate messaging.",
      evidence: [evidenceFrom("dex", "api:sms_send", "DEX references SMS sending APIs.", line)],
      recommendation: "Require explicit user confirmation for every message, avoid background SMS, and never include sensitive data in SMS bodies.",
      effort: "M",
      owner: "Privacy",
      verification: "SMS sending is user-initiated and contains no sensitive data.",
      confidence: "high",
      status: "needs_validation",
      remediation: manualRemediation("Require explicit user action and remove sensitive data from SMS."),
    });
  }
  if (apiHits.contacts_read) {
    const line = push("DEX references ContactsContract or the contacts content provider.");
    sensitiveApis.push("contacts access");
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "APK references contacts provider APIs",
      impact: "DEX strings reference ContactsContract or the contacts content provider. This demonstrates capability, not proof that the app queried contacts or collected personal data. Confirm runtime access, consent, and whether any contact data leaves the device.",
      evidence: [evidenceFrom("dex", "api:contacts_read", "DEX references contacts provider APIs.", line)],
      recommendation: "Request contacts access only at the point of use, minimize the fields read, and document consent, retention, and sharing.",
      effort: "M",
      owner: "Privacy",
      verification: "Contacts access is scoped, consent-gated, and limited to the minimum fields required.",
      confidence: "low",
      status: "needs_validation",
      remediation: manualRemediation("Scope and consent-gate contacts access."),
    });
  }
  if ((apiHits.device_identifiers || apiHits.contacts_read || apiHits.command_exec || apiHits.cat_command) && httpUrls.length) {
    const line = push(`Sensitive device APIs and cleartext HTTP endpoints co-occur: ${httpUrls.slice(0, 3).map((url) => `http://${url.host}${url.path || "/"}`).join(", ")}.`);
    const endpoint = httpUrls[0];
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "Device APIs and cleartext HTTP endpoints co-occur",
      impact: `The APK references ${sensitiveApis.join(", ")} and cleartext HTTP endpoints (for example http://${endpoint.host}${endpoint.path || "/"}). This is a capability co-occurrence, not proof that device data is transmitted. Confirm the actual data flow and transport.`,
      recommendation: "Confirm whether the referenced device data reaches the cleartext endpoint. If it does, enforce HTTPS, minimize collection, and remove identifiers from outbound payloads.",
      evidence: [
        evidenceFrom("dex", apiHits.cat_command ? "api:cat_command" : apiHits.device_identifiers ? "api:device_identifiers" : "api:contacts_read", "DEX references sensitive device APIs.", line),
        evidenceFrom("dex", endpoint.host, "DEX references a cleartext HTTP endpoint.", line),
      ],
      effort: "M",
      owner: "Security",
      verification: "Sensitive data is minimized and all transmissions use validated HTTPS.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Remove unnecessary collection and enforce validated HTTPS."),
    });
  }
  if (apiHits.device_identifiers && apiHits.sms_send) {
    const line = push("Device identifier APIs and SMS sending APIs co-occur.");
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "Device-identifier APIs and SMS APIs co-occur",
      impact: "The APK references persistent device identifiers and SMS sending. This is a capability co-occurrence, not proof that identifiers are sent over SMS. Confirm the actual data flow and user action.",
      evidence: [evidenceFrom("dex", "api:device_identifiers", "DEX references device identifiers and SMS sending.", line)],
      recommendation: "Remove the combination or require explicit user action; never include device identifiers in SMS messages.",
      effort: "M",
      owner: "Privacy",
      verification: "Device identifiers are not sent over SMS and SMS sending is user-initiated.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Remove device identifiers from SMS flows and require user action."),
    });
  }
  if (apiHits.contacts_read && (apiHits.sms_send || httpUrls.length)) {
    const line = push("Contacts access and SMS/HTTP transmission APIs co-occur.");
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "Contacts APIs and outbound channels co-occur",
      impact: "The APK references the contacts provider together with SMS or network transmission. This is a capability co-occurrence, not proof that contacts are collected or sent. Confirm the data flow, consent, and destination.",
      evidence: [evidenceFrom("dex", "api:contacts_read", "DEX references contacts access and an exfiltration channel.", line)],
      recommendation: "Remove contacts collection unless it is essential, require explicit consent, minimize fields, and never transmit contacts to untrusted endpoints.",
      effort: "M",
      owner: "Privacy",
      verification: "Contacts are not transmitted off-device or are limited to an explicit, consented workflow.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Remove or consent-gate contacts transmission."),
    });
  }
  if ((apiHits.command_exec || apiHits.cat_command) && (httpUrls.length || apiHits.sms_send)) {
    const line = push("System command execution and network/SMS transmission APIs co-occur.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Command execution APIs and outbound channels co-occur",
      impact: "The APK references shell command execution together with HTTP or SMS transmission. This is a capability co-occurrence, not proof that local files are read or transmitted. Confirm the command source and data flow.",
      evidence: [evidenceFrom("dex", apiHits.cat_command ? "api:cat_command" : "api:command_exec", "DEX references shell command execution and an exfiltration channel.", line)],
      recommendation: "Remove shell-based file reads and restrict all outbound data to the minimum necessary, with explicit consent and validated HTTPS.",
      effort: "M",
      owner: "Security",
      verification: "Local file contents are not read through a shell or transmitted off-device.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Remove shell-based file reads and restrict outbound data."),
    });
  }

  const hasInternetPermission = (Array.isArray(apk.permissions) ? apk.permissions : [])
    .some((permission) => permission?.name === "android.permission.INTERNET");
  const httpsUrls = (apk.dex?.urls || []).filter((url) => url?.scheme === "https");
  if (!pinning && (hasInternetPermission || httpsUrls.length || httpUrls.length)) {
    const line = push(`Certificate pinning: not detected${httpsUrls.length ? `; ${httpsUrls.length} HTTPS endpoint(s) referenced` : ""}.`);
    pushFinding({
      severity: "low",
      category: "security",
      title: "Certificate pinning is not implemented",
      impact: "The APK does not show certificate pinning indicators. If a user trusts an attacker-controlled CA, or the device is compromised, a local proxy can intercept HTTPS traffic.",
      evidence: [evidenceAt(line, "Certificate pinning indicators were not detected in the APK.")],
      recommendation: "Implement certificate pinning with a controlled backup pin, preferably through the network security configuration, and test rotation before release.",
      effort: "M",
      owner: "Mobile",
      verification: "An interception proxy with a trusted CA cannot read pinned production traffic, and the backup pin is validated.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Add certificate pinning with a controlled backup pin."),
    });
  }

  // Root, emulator, debugger, integrity, and tamper checks are positive
  // defensive controls, not vulnerabilities. They are reported as strengths
  // rather than findings.

  const allSecrets = Array.isArray(apk.dex?.secret_hits) ? apk.dex.secret_hits : [];
  const flagSecrets = allSecrets.filter((secret) => /flag/i.test(String(secret?.type || ""))).slice(0, 8);
  if (flagSecrets.length) {
    const evidence = flagSecrets.map((secret) => {
      const line = push(`Embedded flag marker in ${secret.source || "APK"}: ${secret.redacted || "redacted"}`);
      const assetPath = secret.path || secret.source || "upload.zip";
      const lineNumber = Number(secret.line) || 1;
      return {
        path: assetPath,
        line_start: lineNumber,
        line_end: lineNumber,
        location: secret.asset ? `asset line ${lineNumber}` : `line ${lineNumber}`,
        excerpt: `${secret.type}: ${secret.redacted || "redacted"}`,
        claim: `Embedded flag marker found in ${secret.source || assetPath}; the value is redacted.`,
        artifact: true,
      };
    });
    pushFinding({
      severity: "high",
      category: "security",
      title: "Embedded flag or secret marker in packaged assets",
      impact: `${flagSecrets.length} embedded flag marker${flagSecrets.length === 1 ? "" : "s"} were recovered from packaged assets (${flagSecrets.map((secret) => secret.path || secret.source).filter(Boolean).join(", ")}). Anyone who obtains the APK can extract the marker with standard unzip tooling. Treat it as exposed secret material and check whether the same value protects a live system.`,
      evidence,
      recommendation: "Remove flag/challenge markers and any real secret material from release assets, rotate the exposed value if it is live, and add a packaging check that rejects secret-like strings.",
      effort: "S",
      owner: "Security",
      verification: "The marker is removed from the release APK and the exposed value no longer grants access to any system.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Remove embedded flag/secret markers from packaged assets and rotate exposed values."),
    });
  }
  const secrets = allSecrets.filter((secret) => !/flag/i.test(String(secret?.type || ""))).slice(0, 8);
  if (secrets.length) {
    const evidence = secrets.map((secret) => {
      const line = push(`Potential ${secret.type} in ${secret.source || "DEX"}: ${secret.redacted || "redacted"}`);
      const source = String(secret.source || "");
      const resourcePath = secret.path || (/^res\//.test(source) ? source.split(":")[0] : null);
      if (resourcePath) {
        const lineNumber = Number(secret.line) || 1;
        return {
          path: resourcePath,
          line_start: lineNumber,
          line_end: lineNumber,
          location: `line ${lineNumber}`,
          excerpt: `${secret.type}: ${secret.redacted || "redacted"}`,
          claim: `Potential ${secret.type} found in ${source}; the value is redacted.`,
          artifact: true,
        };
      }
      return evidenceFrom("dex", `secret:${secret.type}`, `Potential ${secret.type} found in ${secret.source || "DEX"}; the value is redacted.`, line);
    });
    const resourceCount = secrets.filter((secret) => secret.resource).length;
    const dexCount = secrets.length - resourceCount;
    const locationText = [
      resourceCount ? `${resourceCount} from decoded resources` : null,
      dexCount ? `${dexCount} from DEX strings` : null,
    ].filter(Boolean).join(" and ");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Potential credentials embedded in APK resources and DEX strings",
      impact: `${secrets.length} high-confidence credential pattern${secrets.length === 1 ? "" : "s"} were found (${locationText}). If any value is live, anyone who obtains the APK can extract and reuse it.`,
      evidence,
      recommendation: "Remove hardcoded credentials from the app, rotate any exposed values, and load secrets from a server-side service or short-lived token exchange at runtime.",
      effort: "M",
      owner: "Security",
      verification: "The secret is removed from the APK, rotated, and no longer accepted by the backend.",
      confidence: resourceCount ? "high" : "medium",
      status: "needs_validation",
      remediation: manualRemediation("Move credentials server-side and rotate any exposed values."),
    });
  }

  if (flags.shared_user_id) {
    const line = push(`Manifest declares sharedUserId=${flags.shared_user_id}.`);
    pushFinding({
      severity: "medium",
      category: "security",
      title: "APK uses a shared Android user ID",
      impact: "The manifest declares a sharedUserId, which allows multiple packages to share a Linux UID and potentially access each other's files. This expands the trust boundary and is deprecated in modern Android.",
      evidence: [evidenceFrom("manifest", "sharedUserId", "Manifest declares sharedUserId.", line)],
      recommendation: "Remove sharedUserId unless it is strictly required, and migrate shared state to a permission-protected content provider or service.",
      effort: "M",
      owner: "Mobile",
      verification: "The manifest has no sharedUserId and the package no longer depends on shared storage.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Remove sharedUserId and replace shared storage with a permission-protected interface."),
    });
  }

  if (apiHits.trust_all_certificates) {
    const line = push("DEX references certificate trust-all or custom hostname verification APIs.");
    pushFinding({
      severity: "high",
      category: "security",
      title: "APK references trust-all certificate handling",
      impact: "DEX strings reference trust-all or custom certificate validation APIs. If used in production, TLS certificate validation may be bypassed, enabling man-in-the-middle attacks.",
      evidence: [evidenceFrom("dex", "api:trust_all_certificates", "DEX strings reference trust-all certificate APIs.", line)],
      recommendation: "Remove trust-all TrustManager and hostname verifier implementations. Use the platform trust store and certificate pinning only with a controlled backup pin.",
      effort: "M",
      owner: "Mobile",
      verification: "TLS validation succeeds against a valid certificate and fails against an invalid one.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Remove trust-all TLS handling and validate certificates normally."),
    });
  }
  if (apiHits.dynamic_code_loading) {
    const line = push("DEX references dynamic code loading (DexClassLoader/PathClassLoader/loadDex).");
    const verified = Boolean(apiHits.integrity_check || apiHits.tamper_check);
    pushFinding({
      severity: verified ? "medium" : "high",
      category: "security",
      title: "Dynamic code loading without visible integrity verification",
      impact: "The APK loads code at runtime with DexClassLoader, PathClassLoader, InMemoryDexClassLoader, or loadDex. If the loaded code is not verified with a pinned hash or signature, anyone who can write to the load path can execute code inside the app.",
      evidence: [evidenceFrom("dex", "api:dynamic_code_loading", "DEX references dynamic code loading APIs.", line)],
      recommendation: "Pin a hash or signature for every downloaded plugin, store plugins in internal storage, verify the signer before loading, and prefer server-side feature flags over downloadable code.",
      effort: "M",
      owner: "Mobile",
      verification: "Every dynamic load verifies a pinned hash or signature and the plugin path is not writable by other apps.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Add a pinned hash or signature check before DexClassLoader or PathClassLoader."),
    });
  }

  const exportedServices = (Array.isArray(apk.components?.services) ? apk.components.services : [])
    .filter((service) => service?.exported);
  if (apiHits.binder_service && exportedServices.length && !apiHits.binder_caller_check) {
    const line = push(`DEX references Binder/AIDL; exported services: ${exportedServices.map((service) => service.name).slice(0, 5).join(", ")}`);
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Exported Binder/AIDL service without a visible caller check",
      impact: `The APK exports ${exportedServices.length} service(s) and references Binder/AIDL, but no getCallingUid(), getCallingPackage(), or permission enforcement was detected. Any installed app may bind and invoke the interface.`,
      evidence: [evidenceFrom("dex", "api:binder_service", "DEX references Binder/AIDL and the manifest exports a service.", line)],
      recommendation: "Require a signature-level permission on the service and verify the caller inside the Binder method with getCallingUid() or getCallingPackage().",
      effort: "M",
      owner: "Mobile",
      verification: "A different-signature app cannot bind or invoke the service.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Protect the exported service with a signature permission and enforce the caller identity."),
    });
  }

  if (apiHits.license_check) {
    const line = push("DEX references client-side license, premium, billing, or entitlement logic.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Client-side license or premium check detected",
      impact: "The APK contains license, premium, billing, or entitlement logic. If the server does not enforce the same entitlement, an attacker can patch the client boolean or method and unlock the feature.",
      evidence: [evidenceFrom("dex", "api:license_check", "DEX references license or entitlement APIs.", line)],
      recommendation: "Enforce entitlement on the server before returning premium data or performing privileged actions. Treat the client check as display state only.",
      effort: "M",
      owner: "Mobile",
      verification: "A patched client cannot obtain premium data from the server.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Move entitlement enforcement to the server."),
    });
  }

  const fileEntries = Array.isArray(apk.file_entries?.entries) ? apk.file_entries.entries : [];
  const highValueAssets = fileEntries.filter((entry) => (
    /(^|\/)(assets|res\/raw)\//i.test(entry.path || "")
    && /(model|\.tflite|\.onnx|\.pt$|\.bin$|algorithm|pricing|license|secret|\.pem$|\.p12$|\.jks$)/i.test(entry.path || "")
  ));
  if (highValueAssets.length) {
    const assetNames = highValueAssets.slice(0, 8).map((entry) => entry.path);
    const line = push(`High-value asset candidates: ${assetNames.join(", ")}`);
    pushFinding({
      severity: "medium",
      category: "security",
      title: "High-value assets are packaged in the APK",
      impact: `The APK packages ${highValueAssets.length} sensitive-looking asset(s): ${assetNames.join(", ")}. These files look like proprietary models, algorithms, pricing logic, keys, or licensing material. The APK is a readable ZIP archive, so they are extractable without executing the app.`,
      evidence: [evidenceFrom("dex", highValueAssets[0].path, `A high-value asset path is present in the APK: ${assetNames.join(", ")}.`, line)],
      recommendation: "Remove assets that do not need to ship. If an asset must ship, encrypt it with a key that is not stored in the same package, and accept that a determined attacker can recover it.",
      effort: "M",
      owner: "Mobile",
      verification: "The asset inventory contains no secrets, proprietary models, or licensing material that would cause unacceptable loss if extracted.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Move high-value assets server-side or encrypt them with an external key."),
    });
  }

  if (apiHits.logging && Array.isArray(apiHits.pii_strings) && apiHits.pii_strings.length) {
    const line = push(`Logging APIs and PII-related strings are both present: ${apiHits.pii_strings.slice(0, 8).join(", ")}`);
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "Logging APIs and PII strings are present together",
      impact: "The APK uses Android logging APIs and contains strings associated with email, phone, location, contacts, tokens, or addresses. If those values reach logcat, crash reports, or telemetry, PII and session material can leak.",
      evidence: [evidenceFrom("dex", "api:logging", "DEX references logging APIs and PII-related strings.", line)],
      recommendation: "Remove PII and tokens from logs, redact sensitive fields, disable verbose logging in release builds, and strip sensitive fields from crash and analytics SDKs.",
      effort: "S",
      owner: "Privacy",
      verification: "Release-build logcat and crash reports contain no PII or tokens.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Redact PII and disable verbose logging in release builds."),
    });
  }

  if (apiHits.weak_tls_protocol) {
    const line = push("DEX references legacy TLS/SSL protocol identifiers or setEnabledProtocols.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Legacy TLS/SSL protocol identifiers are present",
      impact: "The APK references TLSv1, TLSv1.1, SSLv3, PROTOCOL_TLSv1, or setEnabledProtocols. If these protocols are enabled, the client can negotiate deprecated TLS versions with known weaknesses.",
      evidence: [evidenceFrom("dex", "api:weak_tls_protocol", "DEX references legacy TLS/SSL protocol identifiers.", line)],
      recommendation: "Require TLS 1.2 or 1.3, remove legacy protocol identifiers, and verify the negotiated protocol at runtime.",
      effort: "S",
      owner: "Mobile",
      verification: "The client rejects TLS 1.0 and 1.1 and negotiates only TLS 1.2 or 1.3.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Remove legacy TLS/SSL protocol configuration."),
    });
  }

  if (apiHits.token_in_url) {
    const urlSecretHosts = [...new Set(
      (Array.isArray(apiHits.token_in_url_hosts) ? apiHits.token_in_url_hosts : [])
        .map((host) => String(host || "").trim().toLowerCase())
        .filter(Boolean),
    )];
    const cmsContexts = urlSecretHosts.map((host) => cmsDeliveryCredentialContext(host)).filter(Boolean);
    const cmsOnly = cmsContexts.length > 0 && cmsContexts.length === urlSecretHosts.length;
    const line = push(cmsOnly
      ? "A URL query contains a read-only CMS content-delivery token."
      : "A URL query contains token, access_token, api_key, password, email, phone, or ssn.");
    if (cmsOnly) {
      const provider = [...new Set(cmsContexts.map((item) => item.provider))].join(", ");
      const service = [...new Set(cmsContexts.map((item) => item.service))].join(", ");
      const hosts = [...new Set(cmsContexts.map((item) => item.host))];
      const preview = cmsContexts.some((item) => item.preview);
      const scope = [...new Set(cmsContexts.map((item) => item.scope))].join("; ");
      pushFinding({
        severity: preview ? "medium" : "low",
        category: "security",
        title: `${provider} CMS delivery token is placed in a URL query`,
        impact: `A URL query contains a read-only ${provider} ${service} token for ${hosts.join(", ")}. Query strings are recorded by proxies, servers, logs, and referrer headers even when TLS is used, but this is a read-only content-delivery credential for ${scope}, not a mobile-app authentication or session token. Exposure permits read-only CMS content access and delivery-quota use, not CMS writes or customer-account access.`,
        evidence: [evidenceFrom("dex", "api:token_in_url", "DEX references a URL with a sensitive query parameter.", line)],
        recommendation: "Send the CMS token only in an Authorization header or through a backend proxy, remove it from URL query parameters, and assess it as a read-only content credential.",
        effort: "S",
        owner: "Mobile",
        verification: "No request URL contains the CMS delivery token in its query string.",
        confidence: "high",
        status: "needs_validation",
        severity_adjudication: {
          previous: preview ? "medium" : "low",
          severity: preview ? "medium" : "low",
          effect: "read_only_cms_content_exposure",
          basis: "A read-only CMS delivery token in a URL query exposes published/preview CMS content access and quota use, not mobile-app authentication or CMS write access.",
          source: "static",
          at: new Date().toISOString(),
        },
        remediation: manualRemediation("Move the CMS delivery token out of the URL query and into a protected header or backend proxy."),
      });
    } else {
      pushFinding({
        severity: "medium",
        category: "security",
        title: "Sensitive value is placed in a URL query",
        impact: "A URL query contains a token, API key, password, email, phone, or SSN. Query strings are recorded by proxies, servers, browser history, and referrer headers, even when TLS is used.",
        evidence: [evidenceFrom("dex", "api:token_in_url", "DEX references a URL with a sensitive query parameter.", line)],
        recommendation: "Send credentials and PII in an Authorization header or a POST body, never in a URL query.",
        effort: "S",
        owner: "Backend",
        verification: "No request URL contains a token, API key, password, email, phone, or SSN.",
        confidence: "medium",
        status: "needs_validation",
        remediation: manualRemediation("Move sensitive values from the URL query to headers or the request body."),
      });
    }
  }

  if (apiHits.mixed_content) {
    const line = push("DEX references MIXED_CONTENT_ALWAYS_ALLOW or setMixedContentMode.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "WebView allows mixed content",
      impact: "The app configures a WebView to allow mixed content. An HTTPS page can load active HTTP resources, which a network attacker can replace.",
      evidence: [evidenceFrom("dex", "api:mixed_content", "DEX references mixed-content WebView configuration.", line)],
      recommendation: "Set MIXED_CONTENT_NEVER_ALLOW and load only HTTPS subresources from an HTTPS page.",
      effort: "S",
      owner: "Mobile",
      verification: "The WebView rejects HTTP subresources on an HTTPS page.",
      confidence: "high",
      status: "needs_validation",
      remediation: manualRemediation("Disable mixed content in the WebView."),
    });
  }

  if (apiHits.staging_endpoint) {
    const line = push("DEX references a staging, dev, test, QA, internal, localhost, or emulator endpoint.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Staging or development endpoint is referenced",
      impact: "The APK references a hostname that looks like staging, development, test, QA, internal, localhost, or an emulator address. A release build can reach a non-production service or an attacker-controlled host.",
      evidence: [evidenceFrom("dex", "api:staging_endpoint", "DEX references a non-production endpoint.", line)],
      recommendation: "Remove non-production endpoints from release builds and enforce the production host in configuration.",
      effort: "S",
      owner: "Mobile",
      verification: "Release-build strings and configuration contain no staging, test, localhost, or emulator endpoints.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Remove non-production endpoints from the release build."),
    });
  }

  if (apiHits.predictable_key_material && (apiHits.keystore_use || (Array.isArray(apiHits.weak_crypto) && apiHits.weak_crypto.length))) {
    const line = push("DEX references build-property key material together with Keystore or weak crypto APIs.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Key material may be derived from public device properties",
      impact: "The APK references Build.MANUFACTURER/MODEL/DEVICE/PRODUCT together with Keystore or crypto APIs. If those values are used to derive a key or IV, the key is predictable from the device or a public device database.",
      evidence: [evidenceFrom("dex", "api:predictable_key_material", "DEX references build properties and crypto APIs.", line)],
      recommendation: "Generate random keys and store them in Keystore. Never derive keys from device IDs, build properties, usernames, or timestamps.",
      effort: "M",
      owner: "Mobile",
      verification: "A key-recovery test cannot reproduce the key from public device properties.",
      confidence: "low",
      status: "needs_validation",
      remediation: manualRemediation("Replace predictable key derivation with a random Keystore key."),
    });
  }

  if (apiHits.webview_debugging || (apiHits.javascript_interface && depth < 3)) {
    const line = push(`DEX WebView indicators: remoteDebugging=${Boolean(apiHits.webview_debugging)}, javascriptInterface=${Boolean(apiHits.javascript_interface)}.`);
    pushFinding({
      severity: "medium",
      category: "security",
      title: "APK contains potentially risky WebView configuration",
      impact: "DEX strings reference WebView remote debugging or JavaScript bridge APIs. If enabled in a release build, these can expose WebView content or native interfaces to an attacker.",
      evidence: [evidenceFrom("dex", apiHits.webview_debugging ? "api:webview_debugging" : "api:javascript_interface", "DEX strings reference WebView debugging or JavaScript bridge APIs.", line)],
      recommendation: "Disable WebView remote debugging in release builds, avoid addJavascriptInterface with untrusted content, and restrict loaded URLs to trusted origins.",
      effort: "M",
      owner: "Mobile",
      verification: "Release builds do not enable WebView debugging and JavaScript bridges are absent or restricted.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Disable WebView debugging and remove or constrain JavaScript bridges."),
    });
  }
  if (apiHits.webview_javascript && !apiHits.javascript_interface && !apiHits.webview_debugging) {
    const line = push("DEX references WebView JavaScript or file-access APIs.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "APK enables JavaScript in WebView",
      impact: "DEX strings reference WebView JavaScript or file-access APIs. If a WebView loads remote or untrusted content, JavaScript execution and unsafe file access settings can expose app data or native interfaces.",
      evidence: [evidenceFrom("dex", "api:webview_javascript", "DEX references WebView JavaScript or file-access APIs.", line)],
      recommendation: "Load only trusted origins in WebViews, disable unnecessary JavaScript and file access, and avoid addJavascriptInterface with remote content.",
      effort: "M",
      owner: "Mobile",
      verification: "Remote WebView content cannot execute JavaScript or access local files unless explicitly required.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Restrict WebView origins and disable unnecessary JavaScript/file access."),
    });
  }
  if (Array.isArray(apiHits.weak_crypto) && apiHits.weak_crypto.length) {
    const line = push(`DEX references weak cryptography identifiers: ${apiHits.weak_crypto.join(", ")}.`);
    pushFinding({
      severity: "low",
      category: "security",
      title: "APK references weak cryptography identifiers",
      impact: `DEX strings reference weak or deprecated cryptography identifiers (${apiHits.weak_crypto.join(", ")}). This is not proof of use, but it warrants validation in the code paths that handle sensitive data.`,
      evidence: [evidenceFrom("dex", "weak_crypto:", "DEX strings reference weak cryptography identifiers.", line)],
      recommendation: "Use AES-GCM for symmetric encryption, SHA-256 or stronger for hashing, and modern TLS. Remove DES, ECB, MD5, and SHA-1 from security-sensitive paths.",
      effort: "M",
      owner: "Mobile",
      verification: "Sensitive data paths use modern algorithms and no weak identifiers remain.",
      confidence: "low",
      status: "needs_validation",
      remediation: manualRemediation("Replace weak cryptography identifiers after validating the sensitive data paths."),
    });
  }
  if (externallyProtected.length) {
    const evidence = externallyProtected.slice(0, 8).map((item) => {
      const line = push(`Exported ${item.kind}: ${item.name} uses externally defined permission ${item.permission}.`);
      return evidenceFrom("manifest", componentNeedle(item), `${item.kind} ${item.name} is exported and relies on a permission not declared in this APK.`, line);
    });
    pushFinding({
      severity: "medium",
      category: "security",
      title: "Exported components rely on externally defined permissions",
      impact: `${externallyProtected.length} exported component${externallyProtected.length === 1 ? "" : "s"} are guarded by permissions not declared in the APK. The protection level is controlled outside this package; if it is normal or dangerous, another app can request it and reach the component.`,
      evidence,
      recommendation: "Verify each permission's protection level at its defining package. Use signature-level permissions for components that must remain exported, or set android:exported=\"false\".",
      effort: "M",
      owner: "Mobile",
      verification: "Each externally defined permission is signature-level or the component is no longer exported.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Validate external component permissions and reduce exported surface."),
    });
  }

  if (apiHits.insecure_random) {
    const line = push("DEX references java.util.Random, Math.random, or Kotlin random APIs.");
    pushFinding({
      severity: "medium",
      category: "security",
      title: "APK references insecure random number generation",
      impact: "DEX strings reference non-cryptographic random APIs. If these APIs generate tokens, keys, nonces, or session identifiers, the values may be predictable.",
      evidence: [evidenceFrom("dex", "api:insecure_random", "DEX references non-cryptographic random APIs.", line)],
      recommendation: "Use SecureRandom or a platform cryptographic random API for security-sensitive values. Validate every java.util.Random and Math.random call site.",
      effort: "M",
      owner: "Mobile",
      verification: "Security-sensitive random values are generated with a cryptographically secure source.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Replace non-cryptographic random usage in security-sensitive paths with SecureRandom."),
    });
  }

  if (apiHits.logging) {
    const line = push("DEX references Android logging APIs.");
    pushFinding({
      severity: "low",
      category: "privacy",
      title: "APK references Android logging APIs",
      impact: "DEX strings reference Android logging APIs. If logs include tokens, credentials, personal data, or operational records, they may be exposed through logcat, crash reports, or device diagnostics.",
      evidence: [evidenceFrom("dex", "api:logging", "DEX references Android logging APIs.", line)],
      recommendation: "Remove sensitive values from logs, disable verbose logging in release builds, and review third-party SDK logging.",
      effort: "S",
      owner: "Mobile",
      verification: "Release logs do not contain credentials, tokens, or personal data.",
      confidence: "low",
      status: "needs_validation",
      remediation: manualRemediation("Review and redact sensitive logging."),
    });
  }

  if (apiHits.raw_sql) {
    const line = push("DEX references raw SQLite execution APIs.");
    pushFinding({
      severity: "low",
      category: "security",
      title: "APK references raw SQLite execution APIs",
      impact: "DEX strings reference raw SQLite execution APIs such as execSQL or compileStatement. This is a capability indicator; no caller-controlled SQL concatenation or reachable injection was established.",
      evidence: [evidenceFrom("dex", "api:raw_sql", "DEX references raw SQLite execution APIs.", line)],
      recommendation: "Review raw SQL call sites for bound parameters and caller-controlled input.",
      effort: "M",
      owner: "Mobile",
      verification: "Raw SQL call sites use bound parameters and reject untrusted input.",
      confidence: "low",
      status: "needs_validation",
      remediation: manualRemediation("Review raw SQL call sites and use parameterized queries."),
    });
  }

  if (apiHits.external_storage) {
    const line = push("DEX references external storage paths or permissions.");
    pushFinding({
      severity: "medium",
      category: "privacy",
      title: "APK reads or writes external storage",
      impact: "DEX strings reference external storage APIs or permissions. Data written outside app-scoped storage may be readable by other apps or exposed on removable media.",
      evidence: [evidenceFrom("dex", "api:external_storage", "DEX references external storage APIs or permissions.", line)],
      recommendation: "Use app-scoped storage and the Storage Access Framework. Avoid storing credentials, databases, or personal data on shared external storage.",
      effort: "M",
      owner: "Mobile",
      verification: "Sensitive data is stored only in app-scoped or encrypted storage.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Move sensitive data from shared external storage to app-scoped storage."),
    });
  }

  if (apiHits.temp_file) {
    const line = push("DEX references temporary file or cache APIs.");
    pushFinding({
      severity: "low",
      category: "privacy",
      title: "APK references temporary file APIs",
      impact: "DEX strings reference temporary file or cache APIs. Sensitive content written to temp files may persist longer than intended or be included in backups.",
      evidence: [evidenceFrom("dex", "api:temp_file", "DEX references temporary file or cache APIs.", line)],
      recommendation: "Avoid writing credentials or personal data to temp files, clear caches on logout, and exclude sensitive paths from backup.",
      effort: "S",
      owner: "Mobile",
      verification: "Temporary files do not contain sensitive data and are cleared appropriately.",
      confidence: "low",
      status: "needs_validation",
      remediation: manualRemediation("Review temp-file and cache usage for sensitive data."),
    });
  }

  if (apiHits.clipboard) {
    const line = push("DEX references clipboard APIs.");
    pushFinding({
      severity: "low",
      category: "privacy",
      title: "APK references clipboard APIs",
      impact: "DEX strings reference clipboard APIs. Sensitive values copied to the clipboard can be read by other applications on the device.",
      evidence: [evidenceFrom("dex", "api:clipboard", "DEX references clipboard APIs.", line)],
      recommendation: "Avoid copying credentials, tokens, or personal data to the clipboard. When required, mark sensitive clipboard entries and clear them promptly.",
      effort: "S",
      owner: "Mobile",
      verification: "Sensitive data is not placed on the shared clipboard.",
      confidence: "low",
      status: "needs_validation",
      remediation: manualRemediation("Remove sensitive clipboard usage or clear clipboard data promptly."),
    });
  }

  if (ipAddresses.length) {
    const evidence = ipAddresses.slice(0, 8).map((address) => {
      const line = push(`Hardcoded IP address: ${address}`);
      return evidenceFrom("dex", address, "A hardcoded IP address is present in DEX or asset strings.", line);
    });
    pushFinding({
      severity: "low",
      category: "security",
      title: "APK contains hardcoded IP addresses",
      impact: `${ipAddresses.length} hardcoded IP address${ipAddresses.length === 1 ? "" : "es"} were found. Hardcoded infrastructure addresses can expose internal services, break TLS hostname validation, or become stale.`,
      evidence,
      recommendation: "Replace hardcoded addresses with HTTPS hostnames from configuration, and remove debug, emulator, or internal service addresses from production builds.",
      effort: "S",
      owner: "Mobile",
      verification: "Production builds contain no hardcoded debug or internal IP addresses.",
      confidence: "medium",
      status: "needs_validation",
      remediation: manualRemediation("Replace hardcoded IP addresses with configured HTTPS endpoints."),
    });
  }

  const minSdk = Number(apk.min_sdk);
  if (Number.isFinite(minSdk) && minSdk > 0 && minSdk < 29) {
    const line = push(`minSdk=${minSdk} permits installation on Android versions older than API 29.`);
    pushFinding({
      severity: "low",
      category: "build",
      title: "APK supports outdated Android versions",
      impact: `The APK declares minSdk ${minSdk}, so it can be installed on Android versions that no longer receive security updates and lack modern platform hardening.`,
      evidence: [evidenceFrom("manifest", "minSdkVersion", "Manifest permits installation on an outdated Android version.", line)],
      recommendation: "Raise minSdk to at least API 29 after validating device coverage, and document any older-device exception.",
      effort: "S",
      owner: "Mobile",
      verification: "The release manifest targets a supported minimum Android version.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Raise the minimum supported API level."),
    });
  }

  if (trackers.length) {
    const evidence = trackers.slice(0, 10).map((tracker) => {
      const line = push(`Third-party SDK/telemetry indicator: ${tracker}`);
      return evidenceFrom("dex", `tracker:${tracker}`, "A third-party SDK or telemetry library package is referenced in the APK.", line);
    });
    pushFinding({
      severity: "low",
      category: "privacy",
      title: "Third-party SDKs and telemetry libraries detected",
      impact: `The APK references ${trackers.length} third-party SDK or telemetry librar${trackers.length === 1 ? "y" : "ies"}: ${trackers.join(", ")}. These libraries may collect device, usage, or user data outside the app's core functionality.`,
      evidence,
      recommendation: "Review each SDK's data collection, privacy configuration, retention, and opt-out requirements. Remove SDKs that are not required for the release.",
      effort: "S",
      owner: "Privacy",
      verification: "The SDK inventory matches the privacy notice and approved data-processing requirements.",
      confidence: "high",
      status: "needs_validation",
      remediation: manualRemediation("Review and minimize third-party SDK data collection."),
    });
  }

  if (flags.request_legacy_external_storage || flags.test_only) {
    const notes = [];
    if (flags.request_legacy_external_storage) notes.push("requestLegacyExternalStorage=true");
    if (flags.test_only) notes.push("testOnly=true");
    const line = push(`Manifest build flags: ${notes.join(", ")}.`);
    pushFinding({
      severity: "low",
      category: "build",
      title: "APK contains development-oriented manifest flags",
      impact: `The manifest sets ${notes.join(" and ")}. These flags reduce isolation or indicate a development build and should not be present in production.`,
      evidence: [evidenceFrom("manifest", flags.request_legacy_external_storage ? "requestLegacyExternalStorage" : "testOnly", "Manifest contains development-oriented flags.", line)],
      recommendation: "Remove requestLegacyExternalStorage and testOnly from release builds; verify the merged release manifest.",
      effort: "S",
      owner: "Mobile",
      verification: "The production manifest does not contain these flags.",
      confidence: "high",
      status: "confirmed",
      remediation: manualRemediation("Remove development-only manifest flags from the release build."),
    });
  }

  // Depth-aware coverage: deeper scans add specific, actionable findings that
  // the baseline inventory intentionally aggregates.
  if (depth >= 2) {
    const deepLinks = browsableActivities(apk);
    for (const item of deepLinks.slice(0, 5)) {
      const filter = item.filter || {};
      const data = filterDeepLinkData(filter) || {};
      const scheme = data.scheme || "";
      const host = data.host || "";
      const pathValue = data.path || "";
      const uri = data.uri || "";
      const action = (Array.isArray(filter.actions) ? filter.actions : [])[0] || "android.intent.action.VIEW";
      const shortName = shortComponent(packageName, item.name);
      const line = push(`Exported browsable activity: ${item.name}${scheme ? ` scheme=${scheme}` : ""}${host ? ` host=${host}` : ""}`);
      const commands = [];
      if (uri) commands.push({ id: "start-deeplink", argv: ["shell", "am", "start", "-a", action, "-d", uri] });
      commands.push({ id: "start-component", argv: ["shell", "am", "start", "-n", `${packageName}/${shortName}`] });
      const isDeepLink = Boolean(uri);
      const label = isDeepLink ? "deep-link activity" : "activity";
      pushFinding({
        severity: "high",
        category: "security",
        title: `Exported ${label} ${shortName} is reachable without permission`,
        impact: isDeepLink
          ? `The activity ${item.name} is exported and handles a browsable intent filter (scheme ${scheme}${host ? `, host ${host}` : ""}). Any installed app or browser can launch it with attacker-controlled data. If the activity trusts intent extras or deep-link parameters, this can lead to unauthorized navigation, data disclosure, or state changes.`
          : `The activity ${item.name} is exported and has a browsable intent filter, but no concrete URI was recovered. Any installed app can launch it by explicit component. If the activity trusts intent extras, this can lead to unauthorized navigation, data disclosure, or state changes.`,
        evidence: [evidenceFrom("manifest", componentNeedle(item), isDeepLink
          ? "Exported activity handles a browsable/deep-link intent filter without a component-level permission."
          : "Exported activity is reachable by explicit component without a permission.", line)],
        recommendation: isDeepLink
          ? "Validate and authorize every deep-link parameter, require authentication for sensitive actions, prefer Android App Links with autoVerify, and set android:exported=\"false\" if external launch is not required."
          : "Set android:exported=\"false\" if external launch is not required; otherwise require a signature-level permission and validate all intent extras.",
        effort: "M",
        owner: "Mobile",
        verification: isDeepLink
          ? "An unauthorized app cannot reach sensitive actions through the deep link; parameters are validated and authenticated."
          : "An unauthorized app cannot launch the activity or reach sensitive actions without a permission.",
        confidence: "high",
        status: "needs_validation",
        remediation: manualRemediation(isDeepLink
          ? "Validate and authorize deep-link parameters and reduce the exported surface."
          : "Reduce the exported surface and require a permission for external launches."),
        proof_of_concept: adbPoc({
          title: `Launch exported ${label} ${item.name}`,
          steps: isDeepLink
            ? ["Install the APK on an authorized emulator or test device.", "Launch the exported deep link and inspect the resulting screen/state."]
            : ["Install the APK on an authorized emulator or test device.", "Start the exported activity by explicit component and inspect the resulting screen/state."],
          commands,
          expect: { exit_code: 0, stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Activity not started"], stderr_not_contains: ["Exception", "Error:"] },
          safety: "state_changing",
          expectedVulnerable: isDeepLink
            ? "The activity opens and processes the attacker-controlled deep link without a permission denial."
            : "The activity starts without a permission denial.",
          expectedFixed: "The activity rejects the call or requires authentication/validation.",
        }),
      });
    }

    const analytics = trackers.filter(isAnalyticsSdk);
    if (analytics.length) {
      const line = push(`Analytics/advertising SDKs: ${analytics.join(", ")}`);
      pushFinding({
        severity: "medium",
        category: "privacy",
        title: "Analytics and advertising SDKs can collect personal data",
        impact: `The APK bundles ${analytics.length} analytics or advertising SDK(s): ${analytics.join(", ")}. These libraries can collect device identifiers, usage events, location, or user attributes. Without consent gating, data minimization, and a documented purpose, this creates privacy and regulatory risk.`,
        evidence: [evidenceFrom("dex", "tracker:", "Analytics or advertising SDKs are bundled in the APK.", line)],
        recommendation: "Inventory each SDK's data collection, gate non-essential collection behind consent, disable advertising identifiers where not required, and align retention and disclosure with the privacy notice.",
        effort: "M",
        owner: "Privacy",
        verification: "SDK collection is documented, consent-gated, and limited to approved purposes.",
        confidence: "medium",
        status: "needs_validation",
        remediation: manualRemediation("Review and minimize analytics/advertising SDK data collection and add consent gating."),
      });
    }
  }

  if (depth >= 3) {
    const sensitivePermissions = (Array.isArray(apk.permissions) ? apk.permissions : [])
      .filter((permission) => SENSITIVE_ANDROID_PERMISSIONS.has(permission.name));
    if (sensitivePermissions.length) {
      const names = sensitivePermissions.map((permission) => `${permission.name.replace("android.permission.", "")} (${SENSITIVE_ANDROID_PERMISSIONS.get(permission.name)})`);
      const line = push(`Sensitive permissions: ${names.join(", ")}`);
      pushFinding({
        severity: "medium",
        category: "privacy",
        title: "Sensitive Android permissions lack documented purpose limitation",
        impact: `The APK requests ${sensitivePermissions.length} sensitive permission(s): ${names.join(", ")}. These capabilities can expose location, camera, microphone, contacts, messages, call data, Bluetooth, or storage. Without a documented purpose, runtime rationale, and least-privilege review, this creates privacy, consent, and regulatory risk.`,
        evidence: [evidenceFrom("manifest", sensitivePermissions[0]?.name || "uses-permission", "Manifest requests sensitive Android permissions.", line)],
        recommendation: "Remove permissions that are not required, prefer scoped APIs and one-time grants, document each purpose in the privacy notice and runtime rationale, and verify the app degrades gracefully when permission is denied.",
        effort: "M",
        owner: "Privacy",
        verification: "Each sensitive permission has a documented purpose and is requested only at the point of use.",
        confidence: "medium",
        status: "needs_validation",
        remediation: manualRemediation("Apply least privilege to sensitive permissions and document each purpose."),
      });
    }

    if (apiHits.javascript_interface) {
      const line = push("DEX references addJavascriptInterface (native JavaScript bridge).");
      pushFinding({
        severity: "medium",
        category: "security",
        title: "WebView exposes a native JavaScript bridge",
        impact: "The APK references addJavascriptInterface, which exposes native methods to JavaScript. If a WebView loads untrusted or attacker-influenced content, the bridge can be abused to read app data or invoke privileged native functionality.",
        evidence: [evidenceFrom("dex", "api:javascript_interface", "DEX strings reference addJavascriptInterface.", line)],
        recommendation: "Remove the JavaScript bridge unless it is strictly required, restrict WebView navigation to trusted origins, validate all bridge inputs, and use WebViewAssetLoader or a message channel instead of exposing native objects.",
        effort: "M",
        owner: "Mobile",
        verification: "Untrusted WebView content cannot invoke native bridge methods.",
        confidence: "medium",
        status: "needs_validation",
        remediation: manualRemediation("Remove or constrain the WebView JavaScript bridge."),
      });
    }
  }

  if (depth >= 4) {
    const debugAddresses = ipAddresses.filter(isDebugNetworkAddress);
    if (debugAddresses.length) {
      const line = push(`Emulator/loopback network addresses: ${debugAddresses.join(", ")}`);
      pushFinding({
        severity: "medium",
        category: "security",
        title: "APK contains emulator or loopback network addresses",
        impact: `The APK references development or emulator network addresses: ${debugAddresses.join(", ")}. Loopback and emulator host addresses can bypass TLS hostname validation or indicate a debug configuration that should not ship in a production build.`,
        evidence: [evidenceFrom("dex", debugAddresses[0], "DEX strings reference loopback or emulator host addresses.", line)],
        recommendation: "Remove loopback, emulator, and debug endpoints from release builds; route all traffic through configured HTTPS hostnames and verify the production network configuration.",
        effort: "S",
        owner: "Mobile",
        verification: "Production builds contain no loopback or emulator addresses.",
        confidence: "high",
        status: "needs_validation",
        remediation: manualRemediation("Remove loopback and emulator endpoints from the release build."),
      });
    }
  }

  fs.mkdirSync(path.dirname(evidenceFile), { recursive: true });
  fs.writeFileSync(evidenceFile, `${lines.join("\n")}\n`, "utf8");
  for (const finding of findings) finding.deterministic = true;
  return findings;
}
