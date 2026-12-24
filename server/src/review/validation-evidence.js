import fs from "node:fs";
import path from "node:path";
import { walkFiles } from "../../../review-kit/scripts/lib.mjs";

const API_SYMBOLS = [
  "DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "ClassLoader", "loadClass",
  "Binder", "IBinder", "AIDL", "X509TrustManager", "TrustManager", "HostnameVerifier",
  "Log.d", "Log.e", "Log.i", "Log.w", "Log.v", "Build.MODEL", "Build.MANUFACTURER",
  "Build.FINGERPRINT", "Build.SERIAL", "Cipher", "SecretKeySpec", "KeyStore", "WebView",
  "addJavascriptInterface", "setWebContentsDebuggingEnabled", "getLastKnownLocation",
  "requestLocationUpdates", "ContactsContract", "SmsManager", "ContentResolver",
  "SQLiteDatabase", "rawQuery", "execSQL", "Runtime.getRuntime", "ProcessBuilder",
];

const FQCN_RE = /\b(?:android|java|javax|okhttp3|retrofit2|org\.apache|com\.google)\.[A-Za-z0-9_.$]+/g;
const URL_RE = /https?:\/\/[^\s"'<>)]+/g;
const ASSET_RE = /\b(?:assets|res)\/[A-Za-z0-9_./-]+/g;
const API_HIT_RE = /api:([a-z0-9_]+)=([^;\s]+)/gi;

function collectSymbols(finding) {
  const text = [
    finding?.title,
    finding?.impact,
    finding?.recommendation,
    ...(Array.isArray(finding?.evidence) ? finding.evidence.map((item) => `${item?.excerpt || ""} ${item?.claim || ""}`) : []),
    ...(Array.isArray(finding?.claims) ? finding.claims.map((item) => `${item?.statement || ""} ${item?.reason || ""} ${item?.upgrade || ""}`) : []),
  ].filter(Boolean).join("\n");
  const title = String(finding?.title || "");

  const symbols = new Set();
  // Add the symbols the title implies, not only symbols that appear verbatim
  // in the finding. Otherwise a "logging/PII" finding searches for the word
  // "logging" and misses the actual Log.d call with a token.
  const add = (...items) => items.forEach((item) => symbols.add(item));
  if (/log(?:ging)?|pii|sensitive/i.test(title)) add("token", "password", "email", "api key", "Log.d", "Log.e");
  if (/build|crypto|predictable|key material/i.test(title)) add("Build.MODEL", "Build.MANUFACTURER", "Build.DEVICE", "Build.PRODUCT", "SecretKeySpec", "Cipher");
  if (/shell|command|process/i.test(title)) add("/system/bin/sh", "Runtime.getRuntime", "ProcessBuilder");
  if (/license|premium|entitlement/i.test(title)) add("LicenseManager", "isProUnlocked", "premium");
  if (/cleartext|device api|http/i.test(title)) add("Build.MODEL", "Build.MANUFACTURER", "HttpURLConnection", "ApiClient");
  for (const symbol of API_SYMBOLS) {
    if (text.includes(symbol)) symbols.add(symbol);
  }
  for (const match of text.matchAll(FQCN_RE)) {
    const value = String(match[0] || "").trim();
    if (value) symbols.add(value);
  }
  for (const match of text.matchAll(API_HIT_RE)) {
    const descriptor = String(match[2] || "");
    const classMatch = descriptor.match(/L([^;]+);/);
    if (classMatch) symbols.add(classMatch[1].split("/").pop());
    if (match[1]) symbols.add(String(match[1]).replace(/_/g, " "));
  }
  for (const match of text.matchAll(URL_RE)) symbols.add(match[0]);
  for (const match of text.matchAll(ASSET_RE)) symbols.add(match[0]);

  return [...symbols]
    .map((value) => String(value).trim())
    .filter((value) => value.length >= 3 && value.length <= 160)
    .filter((value, index, all) => all.findIndex((other) => other.toLowerCase() === value.toLowerCase()) === index)
    .slice(0, 14);
}

function readText(file) {
  try {
    const stat = fs.statSync(file);
    if (stat.size > 250 * 1024) return "";
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

function sourceFiles(root) {
  if (!root || !fs.existsSync(root)) return [];
  try {
    return walkFiles(root, { extensions: [".java", ".kt", ".smali"], maxFiles: 6000 });
  } catch {
    return [];
  }
}

function snippetFor(text, index, lines) {
  const lineStart = Math.max(0, index - 5);
  const lineEnd = Math.min(lines.length, index + 6);
  return {
    line_start: lineStart + 1,
    line_end: lineEnd,
    code: lines.slice(lineStart, lineEnd).join("\n").slice(0, 4000),
  };
}

function manifestEvidence(apk, title) {
  if (!apk || !/exported|component|activity|service|receiver|provider|deep.?link/i.test(String(title || ""))) return [];
  // A large app can have more exported activities than the evidence cap. Put
  // the component type the finding is about first so a service/provider is not
  // crowded out by the activity list.
  const priority = /service|binder|aidl/i.test(String(title || ""))
    ? ["services", "providers", "receivers", "activities"]
    : /provider/i.test(String(title || ""))
      ? ["providers", "services", "receivers", "activities"]
      : /receiver/i.test(String(title || ""))
        ? ["receivers", "services", "providers", "activities"]
        : ["activities", "services", "providers", "receivers"];
  const rows = [];
  for (const kind of priority) {
    let count = 0;
    for (const item of Array.isArray(apk.components?.[kind]) ? apk.components[kind] : []) {
      if (!item?.exported) continue;
      rows.push({
        kind,
        name: item.name,
        exported: true,
        permission: item.permission || null,
        intent_filters: (item.intent_filters || []).slice(0, 3),
      });
      count += 1;
      if (count >= 6 || rows.length >= 24) break;
    }
    if (rows.length >= 24) break;
  }
  return rows;
}

function apkFacts(apk, symbols) {
  if (!apk) return null;
  const apiHits = apk.dex?.api_hits && typeof apk.dex.api_hits === "object" ? apk.dex.api_hits : {};
  const matchingHits = {};
  for (const [key, values] of Object.entries(apiHits)) {
    const haystack = `${key} ${JSON.stringify(values || [])}`.toLowerCase();
    if (symbols.some((symbol) => haystack.includes(String(symbol).toLowerCase().split(".").pop()))) {
      matchingHits[key] = values;
    }
  }
  const secretHits = Array.isArray(apk.dex?.secret_hits) ? apk.dex.secret_hits : [];
  return {
    api_hits: Object.keys(matchingHits).length ? matchingHits : apiHits,
    secret_hits: secretHits.slice(0, 8).map((hit) => ({
      path: hit.path || hit.source || null,
      kind: hit.kind || hit.type || null,
      preview: hit.preview || hit.redacted || "redacted",
    })),
    urls: Array.isArray(apk.urls) ? apk.urls.slice(0, 12) : [],
    network_security_config: apk.network_security_config || null,
  };
}

/**
 * Gather the evidence the first validation pass did not have: concrete source
 * call sites, manifest exports, and decoded APK facts. The second pass uses
 * this to confirm/reject the finding or state exactly what is still missing.
 */
export function buildValidationEvidence(finding, { sourceRoot = null, smaliRoots = [], apk = null } = {}) {
  const symbols = collectSymbols(finding);
  const roots = [sourceRoot, ...smaliRoots].filter(Boolean);
  const snippets = [];
  let searchedFiles = 0;

  for (const root of roots) {
    for (const file of sourceFiles(root)) {
      searchedFiles += 1;
      const text = readText(file);
      if (!text) continue;
      const lines = text.split(/\r?\n/);
      const matched = symbols.filter((symbol) => {
        const needle = String(symbol).split(".").pop();
        return needle && text.includes(needle);
      });
      if (!matched.length) continue;
      const first = lines.findIndex((line) => matched.some((symbol) => line.includes(String(symbol).split(".").pop())));
      if (first < 0) continue;
      snippets.push({
        path: path.relative(root, file).split(path.sep).join("/"),
        symbols: matched.slice(0, 4),
        file_code: text.slice(0, 20000),
        ...snippetFor(text, first, lines),
      });
      if (snippets.length >= 8) break;
    }
    if (snippets.length >= 8) break;
  }

  // Logging findings need the actual Log call, not the first file that mentions
  // a token symbol. Prioritize lines that both log and carry a sensitive value.
  if (/log(?:ging)?|pii/i.test(String(finding?.title || ""))) {
    const targeted = [];
    for (const root of roots) {
      for (const file of sourceFiles(root)) {
        const text = readText(file);
        if (!text) continue;
        const lines = text.split(/\r?\n/);
        const index = lines.findIndex((line) => /Log\.[dweiv]\(/.test(line) && /(token|password|email|location|contacts|ssn|pii|api key)/i.test(line));
        if (index < 0) continue;
        targeted.push({
          path: path.relative(root, file).split(path.sep).join("/"),
          symbols: ["Log", "sensitive value"],
          file_code: text.slice(0, 20000),
          ...snippetFor(text, index, lines),
        });
        if (targeted.length >= 4) break;
      }
      if (targeted.length >= 4) break;
    }
    if (targeted.length) snippets.unshift(...targeted);
    snippets.splice(10);
  }

  const gaps = [];
  if (!roots.length) gaps.push("No decompiled Java/Kotlin or smali source is available; only decoded APK facts can be checked.");
  if (!snippets.length && roots.length) gaps.push("No call site for the referenced APIs/strings was found in the supplied source.");
  if (!manifestEvidence(apk, finding?.title).length && /exported|component|activity|service|receiver|provider/i.test(String(finding?.title || ""))) {
    gaps.push("No exported manifest component matched the finding title.");
  }

  return {
    symbols,
    snippets,
    manifest: manifestEvidence(apk, finding?.title),
    apk_facts: apkFacts(apk, symbols),
    searched_files: searchedFiles,
    roots: roots.map((root) => path.basename(root)),
    gaps,
  };
}

export function suggestedValidationSteps(finding) {
  const title = String(finding?.title || "").toLowerCase();
  if (/dynamic code|class loader|dexclassloader|loadclass/i.test(title)) {
    return {
      missing_evidence: ["The caller of the class loader and the source of the loaded class/path."],
      next_steps: ["Exercise app entry points while hooking DexClassLoader/PathClassLoader/loadClass.", "Record the loaded class names and source paths; verify the path is attacker-controlled."],
      runtime_probe: "frida -U -f <package> -l dex-loader-probe.js",
    };
  }
  if (/binder|aidl|service/i.test(title)) {
    return {
      missing_evidence: ["The exported service transaction surface and any permission or caller checks."],
      next_steps: ["Enumerate the service transactions and invoke the sensitive ones from an unprivileged shell.", "Confirm whether data or privileged actions are returned."],
      runtime_probe: "adb shell service list && adb shell service call <service> <transaction>",
    };
  }
  if (/logging|logcat|pii|sensitive/i.test(title)) {
    return {
      missing_evidence: ["A log call that receives sensitive runtime data."],
      next_steps: ["Exercise login/account flows while streaming logcat.", "Search for tokens, email, location, or account identifiers in the captured log."],
      runtime_probe: "adb logcat -c && adb logcat | grep -Ei 'token|email|location|account'",
    };
  }
  if (/build|crypto|predictable|key material/i.test(title)) {
    return {
      missing_evidence: ["The key derivation call and whether device/build values are the only entropy source."],
      next_steps: ["Hook the key derivation path and record its inputs and output length.", "Check whether the same key is produced on another emulator/device."],
      runtime_probe: "frida -U -f <package> -l crypto-key-probe.js",
    };
  }
  if (/pinning|trust|tls|network/i.test(title)) {
    return {
      missing_evidence: ["An intercepted request that proves the app accepts the proxy certificate."],
      next_steps: ["Install the proxy CA and capture a request from the app.", "If TLS fails, identify whether pinning or a trust manager rejects the proxy."],
      runtime_probe: "adb shell settings put global http_proxy <host>:<port>",
    };
  }
  return {
    missing_evidence: ["A concrete runtime observation tying the artifact to a security effect."],
    next_steps: ["Run the matching dynamic module and capture the runtime evidence.", "If no dynamic module covers it, record the exact API call and manual reproduction steps."],
    runtime_probe: null,
  };
}
