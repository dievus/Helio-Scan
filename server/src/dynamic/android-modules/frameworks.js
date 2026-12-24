/**
 * Framework adapter detection.
 *
 * Java Frida hooks cannot observe Dart, Hermes, Unity, or most native logic.
 * The scanner must state which adapter can observe a module and whether that
 * adapter has a runtime hook or is inventory-only. Unsupported adapter paths
 * become not_exercised, never tested_negative.
 */

const ADAPTERS = {
  android: { label: "Android/Java", observation: "java", maturity: "full" },
  flutter: { label: "Flutter/Dart", observation: "dart", maturity: "inventory" },
  "react-native": { label: "React Native", observation: "javascript", maturity: "inventory" },
  unity: { label: "Unity/Mono", observation: "mono", maturity: "partial" },
  native: { label: "Native", observation: "native", maturity: "partial" },
  webview: { label: "WebView", observation: "webview", maturity: "partial" },
};

export function detectAdapters(apk = {}) {
  const detected = new Set(["android"]);
  const framework = String(apk?.framework_profile?.primary?.id || "").toLowerCase();
  if (framework === "flutter" || /flutter|libapp\.so/i.test(JSON.stringify(apk?.framework_profile || {}))) detected.add("flutter");
  if (/react.?native|hermes/i.test(`${framework} ${JSON.stringify(apk?.framework_profile || {})}`)) detected.add("react-native");
  if (/unity|mono|xamarin|il2cpp/i.test(`${framework} ${JSON.stringify(apk?.framework_profile || {})}`)) detected.add("unity");
  const abis = Array.isArray(apk?.native_abis) ? apk.native_abis : [];
  const libs = Array.isArray(apk?.native_libraries) ? apk.native_libraries : [];
  if (abis.length || libs.some((item) => /\.so$/i.test(String(item)))) detected.add("native");
  if (apk?.dex?.api_hits?.webview_javascript || apk?.dex?.api_hits?.javascript_interface || apk?.dex?.api_hits?.webview_debugging) detected.add("webview");
  return [...detected].map((id) => ({
    id,
    ...ADAPTERS[id],
    hooks: id === "android" ? "java" : id === "unity" ? "mono" : id === "native" ? "native" : id === "webview" ? "java-webview" : "inventory",
  }));
}

export function adapterSupports(contract = {}, adapter = "android") {
  const adapters = Array.isArray(contract.adapters) ? contract.adapters : ["android"];
  return adapters.includes(adapter);
}

export function adapterCoverage(adapter = "android") {
  return ADAPTERS[adapter] || { label: adapter, observation: "unknown", maturity: "none" };
}
