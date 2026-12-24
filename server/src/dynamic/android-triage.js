import { MASTG_MODULE_COVERAGE } from "./mastg.js";

const SINGULAR = { activities: "activity", services: "service", receivers: "receiver", providers: "provider" };

// Binary XML and library metadata often contain namespace URLs. They are not
// application endpoints and must not make the network module applicable.
const NAMESPACE_HOSTS = new Set([
  "schemas.android.com",
  "www.w3.org",
  "ns.adobe.com",
  "xmlpull.org",
  "www.xmlpull.org",
  "json-schema.org",
  "schemas.xmlsoap.org",
  "www.apache.org",
]);

function isApplicationUrl(url) {
  const host = String(url?.host || "").toLowerCase();
  if (!host || NAMESPACE_HOSTS.has(host)) return false;
  const pathValue = String(url?.path || "").toLowerCase();
  return !(pathValue.endsWith(".dtd") || pathValue.endsWith(".xsd"));
}

function exportedComponents(apk) {
  const rows = [];
  for (const [kind, items] of Object.entries(apk?.components || {})) {
    for (const item of Array.isArray(items) ? items : []) {
      if (!item?.exported) continue;
      rows.push({ kind: SINGULAR[kind] || kind, ...item });
    }
  }
  return rows;
}

function launcherActivity(apk) {
  return (Array.isArray(apk?.components?.activities) ? apk.components.activities : [])
    .find((activity) => (Array.isArray(activity.intent_filters) ? activity.intent_filters : [])
      .some((filter) => (Array.isArray(filter.categories) ? filter.categories : []).includes("android.intent.category.LAUNCHER")));
}

function hasDeepLinks(apk) {
  return (Array.isArray(apk?.components?.activities) ? apk.components.activities : [])
    .some((activity) => (Array.isArray(activity.intent_filters) ? activity.intent_filters : [])
      .some((filter) => (
        (Array.isArray(filter.categories) ? filter.categories : []).includes("android.intent.category.BROWSABLE")
        || (Array.isArray(filter.data) ? filter.data : []).some((data) => data?.scheme || data?.host)
      )));
}

function hasPermission(apk, name) {
  return (Array.isArray(apk?.permissions) ? apk.permissions : []).some((permission) => permission?.name === name);
}

function moduleEntry(applicable, reason, tested = [], manual = []) {
  return { applicable, reason: reason || null, tested, manual };
}

function intersect(ids, allowed) {
  const set = new Set(allowed);
  return ids.filter((id) => set.has(id));
}

export function triageAndroid(context, { deepUiDiscovery = false } = {}) {
  const apk = context?.apk || {};
  const components = exportedComponents(apk);
  const activities = components.filter((item) => item.kind === "activity");
  const services = components.filter((item) => item.kind === "service");
  const receivers = components.filter((item) => item.kind === "receiver");
  const providers = components.filter((item) => item.kind === "provider");
  const api = apk.dex?.api_hits || {};
  const urls = (Array.isArray(apk.dex?.urls) ? apk.dex.urls : []).filter(isApplicationUrl);
  const secrets = Array.isArray(apk.dex?.secret_hits) ? apk.dex.secret_hits : [];
  const nativeLibraries = Array.isArray(apk.native_libraries) ? apk.native_libraries : [];
  // Loading a library or dex from an external/writable path and executing a
  // shell command are native-surface behaviors even when the package ships no
  // .so files. Triage must not hide those modules behind "no native libraries".
  const runtimeNativeSurface = Boolean(api.dynamic_code_loading || api.command_exec);
  const trackers = Array.isArray(api.trackers) ? api.trackers : [];
  const weakCrypto = Array.isArray(api.weak_crypto) ? api.weak_crypto : [];
  // uses_cleartext_traffic defaults to true for legacy target SDKs. Only an
  // explicit flag is a network surface signal; otherwise require a real URL,
  // INTERNET permission, pinning, or a network security config.
  const cleartextExplicit = Boolean(apk.flags?.uses_cleartext_traffic_explicit) && Boolean(apk.flags?.uses_cleartext_traffic);
  const cleartext = cleartextExplicit || urls.some((url) => url?.scheme === "http");
  const hasInternet = hasPermission(apk, "android.permission.INTERNET");
  const pinning = Boolean(api.certificate_pinning) || Boolean(apk.flags?.network_security_config);
  const network = Boolean(urls.length || hasInternet || cleartextExplicit || pinning);
  const webview = Boolean(api.webview_javascript || api.javascript_interface || api.webview_debugging);
  const storageApis = Boolean(api.raw_sql || api.external_storage || api.temp_file || api.clipboard || api.logging || secrets.length);
  const crypto = Boolean(weakCrypto.length || api.insecure_random || api.certificate_pinning || secrets.length);
  const launcher = launcherActivity(apk);
  const rootDefense = Boolean(api.root_detection);
  const emulatorDefense = Boolean(api.emulator_detection);
  const integrityDefense = Boolean(api.integrity_check);
  const debuggerDefense = Boolean(api.debugger_check);
  const tamperDefense = Boolean(api.tamper_check);
  const bypass = rootDefense || emulatorDefense || integrityDefense || debuggerDefense || tamperDefense;
  const coverage = MASTG_MODULE_COVERAGE;

  const modules = {
    supply_chain: moduleEntry(
      true,
      null,
      [],
      [],
    ),
    components: moduleEntry(
      components.length > 0,
      components.length ? null : "No exported components were found in the manifest.",
      [
        ...(activities.length ? ["MASTG-TEST-0364"] : []),
        ...(services.length ? ["MASTG-TEST-0365"] : []),
        ...(receivers.length ? ["MASTG-TEST-0366"] : []),
        ...(providers.length ? ["MASTG-TEST-0356"] : []),
        ...(components.length ? ["MASTG-TEST-0029", "MASTG-TEST-0007"] : []),
      ],
      [
        ...(Array.isArray(apk.permissions) && apk.permissions.length ? ["MASTG-TEST-0024"] : []),
        ...coverage.components.manual,
      ],
    ),
    deep_links: moduleEntry(
      hasDeepLinks(apk),
      hasDeepLinks(apk) ? null : "No exported BROWSABLE or deep-link activities were found.",
      hasDeepLinks(apk) ? ["MASTG-TEST-0028", "MASTG-TEST-0394"] : [],
      coverage.deep_links.manual,
    ),
    injection: moduleEntry(
      providers.length > 0 || hasDeepLinks(apk) || (deepUiDiscovery && (Boolean(webview) || Boolean(launcher))),
      providers.length > 0 || hasDeepLinks(apk) || (deepUiDiscovery && (Boolean(webview) || Boolean(launcher)))
        ? null
        : deepUiDiscovery
          ? "No exported providers, deep links, WebView, or launchable UI input surface is available for injection probes."
          : "No exported providers or deep links are available for injection probes. Enable deep UI/WebView discovery to include launchable/WebView input surfaces.",
      [],
      [],
    ),
    storage: moduleEntry(
      Boolean(apk.flags?.debuggable || storageApis),
      apk.flags?.debuggable || storageApis ? null : "No storage, logging, clipboard, or secret indicators were found.",
      [
        ...(apk.flags?.debuggable || storageApis ? ["MASTG-TEST-0001"] : []),
        ...(api.logging ? ["MASTG-TEST-0003"] : []),
        ...(storageApis ? ["MASTG-TEST-0207", "MASTG-TEST-0287"] : []),
      ],
      [
        ...(api.external_storage ? ["MASTG-TEST-0200", "MASTG-TEST-0201", "MASTG-TEST-0202"] : []),
        ...(api.logging ? ["MASTG-TEST-0203", "MASTG-TEST-0231"] : []),
      ],
    ),
    backup: moduleEntry(
      Boolean(apk.flags?.allow_backup),
      apk.flags?.allow_backup ? null : "android:allowBackup is disabled; there is no backup surface to test.",
      [],
      apk.flags?.allow_backup ? ["MASTG-TEST-0009", "MASTG-TEST-0216", "MASTG-TEST-0262"] : [],
    ),
    crashes: moduleEntry(
      Boolean(launcher),
      launcher ? null : "No launchable activity was found, so the monkey cannot exercise the app.",
      launcher ? ["MASTG-TEST-0043"] : [],
      [],
    ),
    webview: moduleEntry(
      webview,
      webview ? null : "No WebView, JavaScript bridge, or WebView debugging indicators were found.",
      webview
        ? [
          ...(api.webview_javascript ? ["MASTG-TEST-0031", "MASTG-TEST-0027", "MASTG-TEST-0253"] : []),
          ...(api.javascript_interface ? ["MASTG-TEST-0033", "MASTG-TEST-0334"] : []),
          ...(api.webview_debugging ? ["MASTG-TEST-0031"] : []),
          ...(api.webview_javascript ? ["MASTG-TEST-0252"] : []),
          "MASTG-TEST-0284",
        ]
        : [],
      coverage.webview.manual,
    ),
    network: moduleEntry(
      network,
      network ? null : "No network endpoints, INTERNET permission, or cleartext traffic indicators were found.",
      network
        ? [
          "MASTG-TEST-0019",
          "MASTG-TEST-0020",
          "MASTG-TEST-0021",
          "MASTG-TEST-0022",
          ...(cleartext ? ["MASTG-TEST-0236", "MASTG-TEST-0238"] : []),
          ...(trackers.length ? ["MASTG-TEST-0004"] : []),
          ...(api.certificate_pinning ? ["MASTG-TEST-0242", "MASTG-TEST-0244"] : []),
          ...(api.trust_all_certificates ? ["MASTG-TEST-0282", "MASTG-TEST-0283"] : []),
        ]
        : [],
      [
        ...(cleartext ? ["MASTG-TEST-0233", "MASTG-TEST-0235"] : []),
        ...coverage.network.manual,
      ],
    ),
    crypto: moduleEntry(
      crypto,
      crypto ? null : "No cryptography, weak algorithm, insecure random, or hardcoded key indicators were found.",
      crypto
        ? [
          ...(weakCrypto.length ? ["MASTG-TEST-0013", "MASTG-TEST-0014", "MASTG-TEST-0221", "MASTG-TEST-0232", "MASTG-TEST-0350"] : []),
          ...(api.insecure_random ? ["MASTG-TEST-0016", "MASTG-TEST-0204"] : []),
          ...(secrets.length ? ["MASTG-TEST-0212"] : []),
          "MASTG-TEST-0015",
        ]
        : [],
      coverage.crypto.manual,
    ),
    native: moduleEntry(
      nativeLibraries.length > 0 || runtimeNativeSurface,
      nativeLibraries.length || runtimeNativeSurface ? null : "No native libraries or runtime code-loading/command-execution indicators were found.",
      [],
      nativeLibraries.length ? coverage.native.manual : [],
    ),
    bypass: moduleEntry(
      bypass,
      bypass ? null : "No root, emulator, debugger, integrity, or tamper checks were detected.",
      bypass ? ["MASTG-TEST-0044"] : [],
      [],
    ),
    storage_deep: moduleEntry(
      true,
      null,
      ["MASTG-TEST-0001", "MASTG-TEST-0287", "MASTG-TEST-0207"],
      ["MASTG-TEST-0200", "MASTG-TEST-0201", "MASTG-TEST-0202"],
    ),
    logging: moduleEntry(
      true,
      null,
      ["MASTG-TEST-0003", "MASTG-TEST-0203", "MASTG-TEST-0231"],
      [],
    ),
    pending_intents: moduleEntry(
      true,
      null,
      ["MASTG-TEST-0030", "MASTG-TEST-0381"],
      [],
    ),
    library_load: moduleEntry(
      nativeLibraries.length > 0 || runtimeNativeSurface,
      nativeLibraries.length || runtimeNativeSurface ? null : "No native libraries or runtime code-loading indicators were found.",
      ["MASTG-TEST-0043"],
      ["MASTG-TEST-0042"],
    ),
    java_hooks: moduleEntry(
      true,
      null,
      [],
      ["MASTG-TEST-0026", "MASTG-TEST-0030"],
    ),
    method_tamper: moduleEntry(
      true,
      null,
      [],
      ["MASTG-TEST-0030"],
    ),
    native_hooks: moduleEntry(
      nativeLibraries.length > 0,
      nativeLibraries.length ? null : "No native libraries were found in the package.",
      [],
      ["MASTG-TEST-0042", "MASTG-TEST-0222", "MASTG-TEST-0223"],
    ),
    auth_token: moduleEntry(
      true,
      null,
      [],
      ["MASTG-TEST-0016", "MASTG-TEST-0232"],
    ),
    api_calls: moduleEntry(
      network,
      network ? null : "No network endpoints or INTERNET permission were found.",
      ["MASTG-TEST-0019", "MASTG-TEST-0236"],
      ["MASTG-TEST-0233", "MASTG-TEST-0235"],
    ),
    idor: moduleEntry(
      network,
      network ? null : "No network endpoints or INTERNET permission were found.",
      [],
      ["MASTG-TEST-0025", "MASTG-TEST-0355"],
    ),
    ssl_pinning: moduleEntry(
      network,
      network ? null : "No network endpoints or INTERNET permission were found.",
      ["MASTG-TEST-0019", "MASTG-TEST-0236", "MASTG-TEST-0238"],
      ["MASTG-TEST-0233", "MASTG-TEST-0235"],
    ),
  };

  for (const [id, entry] of Object.entries(modules)) {
    const mapped = coverage[id];
    if (mapped) {
      entry.tested = [...new Set([...entry.tested, ...(mapped.automated || []), ...(mapped.partial || [])])];
      entry.manual = [...new Set([...entry.manual, ...(mapped.manual || []), ...(mapped.static || [])])];
    } else {
      entry.tested = [...new Set(entry.tested)];
      entry.manual = [...new Set(entry.manual)];
    }
  }

  const applicableModules = Object.entries(modules).filter(([, entry]) => entry.applicable).map(([id]) => id);
  const skippedModules = Object.entries(modules).filter(([, entry]) => !entry.applicable).map(([id, entry]) => ({ id, reason: entry.reason }));
  return {
    signals: {
      exportedActivities: activities.length,
      exportedServices: services.length,
      exportedReceivers: receivers.length,
      exportedProviders: providers.length,
      deepLinks: hasDeepLinks(apk),
      webview,
      network,
      cleartext,
      crypto,
      storage: Boolean(apk.flags?.debuggable || storageApis),
      nativeLibraries: nativeLibraries.length,
      backup: Boolean(apk.flags?.allow_backup),
      trackers: trackers.length,
      permissions: Array.isArray(apk.permissions) ? apk.permissions.length : 0,
      launcher: Boolean(launcher),
      rootDefense,
      emulatorDefense,
      integrityDefense,
      debuggerDefense,
      tamperDefense,
      bypass,
    },
    modules,
    applicableModules,
    skippedModules,
  };
}
