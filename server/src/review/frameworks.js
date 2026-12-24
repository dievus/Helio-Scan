function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function entryPaths(apk) {
  return asArray(apk?.file_entries?.entries)
    .map((entry) => String(entry?.path || ""))
    .filter(Boolean);
}

function nativeLibraries(apk) {
  return asArray(apk?.native_libraries).map((item) => String(item || "")).filter(Boolean);
}

const RULES = [
  {
    id: "expo",
    label: "React Native (Expo)",
    shortLabel: "Expo",
    category: "cross-platform",
    priority: 8,
    files: [/libexpo/i, /expo[^/]*\.json$/i, /expo\.modules/i],
    classMarkers: [],
    summary: "Expo layers its module system over React Native. The JavaScript bundle and Expo modules carry most business logic.",
    staticFocus: ["Extract assets/index.android.bundle and any Expo config", "Review app.json/app.config.js if source is available", "Enumerate Expo modules and native packages"],
    dynamicFocus: ["Hook the React Native bridge and Expo module registry", "Use Hermes bytecode tooling when libhermes.so is present", "Capture network calls from the JS runtime"],
    limitations: ["Expo Go and development builds behave differently from a release build", "Bundle minification can hide route and API names"],
  },
  {
    id: "flutter",
    label: "Flutter (Dart)",
    shortLabel: "Flutter",
    category: "cross-platform",
    priority: 10,
    files: [/libflutter\.so$/i, /libapp\.so$/i, /flutter_assets\//i, /kernel_blob\.bin$/i, /isolate_snapshot_data$/i, /vm_snapshot_data$/i],
    classMarkers: ["flutter"],
    summary: "Dart AOT code in libapp.so carries the business logic; the Java/Kotlin layer is usually a thin embedding shell.",
    staticFocus: ["Inspect assets/flutter_assets and AssetManifest.json", "Run strings on libapp.so for Dart AOT literals", "Review libflutter.so version and platform-channel names"],
    dynamicFocus: ["Hook libflutter/libapp exports or use Dart-aware Frida tooling", "Java hooks reach platform channels, not Dart methods", "Use accessibility/semantics for UI automation"],
    limitations: ["Frida Java hooks will not see Dart business logic", "Dart AOT symbols are stripped unless a snapshot or debug metadata is present"],
  },
  {
    id: "react-native",
    label: "React Native",
    shortLabel: "React Native",
    category: "cross-platform",
    priority: 11,
    files: [/libhermes.*\.so$/i, /libjsc\.so$/i, /libreactnativejni\.so$/i, /libreact[_-]?nativemodule/i, /assets\/index\.android\.bundle$/i, /index\.android\.bundle$/i],
    classMarkers: ["react_native"],
    summary: "The JavaScript bundle and React Native bridge carry business logic. Hermes bytecode is common in release builds.",
    staticFocus: ["Extract assets/index.android.bundle and check for source maps", "Identify Hermes vs JSC and use the matching decompiler", "Review native modules and package autolinking"],
    dynamicFocus: ["Hook the React Native bridge, TurboModules, and native modules", "Use Hermes-aware tooling for bytecode and strings", "Capture fetch/OkHttp traffic from the JS runtime"],
    limitations: ["Hermes bytecode is not plain JavaScript", "Bridge hooks may miss code that runs entirely in native modules"],
  },
  {
    id: "cordova",
    label: "Apache Cordova",
    shortLabel: "Cordova",
    category: "cross-platform",
    priority: 12,
    files: [/assets\/www\/cordova\.js$/i, /assets\/www\/index\.html$/i, /assets\/www\/plugins\//i, /assets\/www\/config\.xml$/i],
    classMarkers: ["cordova"],
    summary: "The app is a WebView shell around assets/www. HTML, JavaScript, and Cordova plugins define most of the surface.",
    staticFocus: ["Review assets/www HTML and JavaScript", "Inspect config.xml allowlist and plugin set", "Look for addJavascriptInterface and file access"],
    dynamicFocus: ["Proxy the WebView and enable WebView debugging when authorized", "Hook Cordova plugin exec calls", "Inspect local storage, IndexedDB, and cache"],
    limitations: ["Release builds may minify or bundle JavaScript", "Plugin behavior can be implemented in native code"],
  },
  {
    id: "capacitor",
    label: "Capacitor / Ionic",
    shortLabel: "Capacitor",
    category: "cross-platform",
    priority: 12,
    files: [/assets\/public\//i, /capacitor\.config\.json$/i, /capacitor\.plugins\.json$/i, /libcapacitor/i],
    classMarkers: ["capacitor"],
    summary: "Capacitor serves a web bundle from assets/public and exposes native APIs through plugins. Ionic is a common UI layer on top.",
    staticFocus: ["Review assets/public JavaScript and source maps", "Inspect capacitor.config.json and plugin registration", "Check server.url and cleartext settings"],
    dynamicFocus: ["Proxy and instrument the WebView", "Hook Capacitor plugin calls and native bridges", "Inspect WebView storage and cookies"],
    limitations: ["The bundle is often minified", "A remote server.url changes the effective origin and trust boundary"],
  },
  {
    id: "xamarin",
    label: "Xamarin / .NET for Android",
    shortLabel: "Xamarin",
    category: "cross-platform",
    priority: 12,
    files: [/libmonodroid\.so$/i, /libxamarin-app\.so$/i, /assemblies\//i, /\.dll$/i],
    classMarkers: ["xamarin"],
    summary: "Managed .NET assemblies carry business logic. The Java layer hosts Mono and the Android runtime.",
    staticFocus: ["Extract assemblies/ and decompile with ILSpy or dnSpy", "Review Xamarin.AndroidX bindings and native libraries", "Search managed assemblies for secrets and endpoints"],
    dynamicFocus: ["Hook managed methods with .NET-aware tooling where available", "Hook Java/native bridges and the Mono runtime", "Capture network calls from HttpClient and native stacks"],
    limitations: ["Frida Java hooks see the Android host, not managed methods", "AOT builds move code into native libraries"],
  },
  {
    id: "maui",
    label: ".NET MAUI",
    shortLabel: ".NET MAUI",
    category: "cross-platform",
    priority: 10,
    files: [/assemblies\/microsoft\.maui/i, /microsoft\.maui/i],
    classMarkers: [],
    summary: ".NET MAUI uses the .NET Android host and managed assemblies for UI and logic.",
    staticFocus: ["Extract assemblies/ and decompile the managed code", "Review MAUI handlers and platform-specific code", "Check appsettings and embedded resources"],
    dynamicFocus: ["Hook managed methods where tooling permits", "Hook Java/native platform handlers", "Inspect WebView and HttpClient traffic"],
    limitations: ["Managed code and native handlers may split a single feature", "AOT publishing changes what is visible at runtime"],
  },
  {
    id: "unity",
    label: "Unity",
    shortLabel: "Unity",
    category: "cross-platform",
    priority: 10,
    files: [/libil2cpp\.so$/i, /libunity\.so$/i, /assets\/bin\/data\//i, /global-metadata\.dat$/i, /unityplayer/i],
    classMarkers: ["unity"],
    summary: "Unity games use il2cpp or Mono. Game logic, strings, and assets live in native code and Unity asset bundles.",
    staticFocus: ["Identify il2cpp vs Mono", "Dump il2cpp metadata and strings", "Extract Unity asset bundles and serialized data"],
    dynamicFocus: ["Hook il2cpp exports or use il2cpp-aware Frida tooling", "Trace native networking and asset loading", "Inspect PlayerPrefs and local save data"],
    limitations: ["il2cpp symbols are stripped; method names require metadata", "Asset bundles may be encrypted or compressed"],
  },
  {
    id: "unreal",
    label: "Unreal Engine",
    shortLabel: "Unreal",
    category: "cross-platform",
    priority: 11,
    files: [/libue4\.so$/i, /libunreal\.so$/i, /assets\/ue4game\//i, /\.pak$/i, /\.ucas$/i, /\.utoc$/i],
    summary: "Unreal apps ship native engine code and packaged assets. The Java layer is a launcher.",
    staticFocus: ["Identify UE version and native libraries", "Extract pak/ucas/utoc content where possible", "Search native strings for endpoints and config"],
    dynamicFocus: ["Hook native engine and networking functions", "Trace asset loading and encryption keys", "Inspect local config and save files"],
    limitations: ["Paks may be encrypted", "Native symbols are often stripped"],
  },
  {
    id: "godot",
    label: "Godot",
    shortLabel: "Godot",
    category: "cross-platform",
    priority: 12,
    files: [/libgodot_android\.so$/i, /assets\/godot\//i, /project\.binary$/i],
    summary: "Godot ships a native runtime with project assets. GDScript or C# logic is in the project bundle.",
    staticFocus: ["Extract project.binary and Godot assets", "Search for scripts and resource paths", "Review native export templates"],
    dynamicFocus: ["Hook native runtime functions", "Inspect save data and asset caches", "Trace network calls from scripts"],
    limitations: ["Scripts may be compiled or encrypted", "Native symbols depend on the export template"],
  },
  {
    id: "cocos",
    label: "Cocos2d-x",
    shortLabel: "Cocos2d-x",
    category: "cross-platform",
    priority: 12,
    files: [/libcocos2d(cpp|js)?\.so$/i, /cocos2d/i],
    summary: "Cocos2d-x uses a native C++ runtime, sometimes with a JavaScript binding.",
    staticFocus: ["Identify C++ vs JS bindings", "Extract assets and script bundles", "Search native strings for endpoints"],
    dynamicFocus: ["Hook native runtime and script bindings", "Trace asset loading and network calls", "Inspect local save data"],
    limitations: ["Native symbols may be stripped", "Script bundles may be compiled or encrypted"],
  },
  {
    id: "nativescript",
    label: "NativeScript",
    shortLabel: "NativeScript",
    category: "cross-platform",
    priority: 11,
    files: [/libnativescript\.so$/i, /tns_modules\//i, /assets\/app\//i],
    classMarkers: ["nativescript"],
    summary: "NativeScript runs JavaScript against native Android APIs through a runtime bridge.",
    staticFocus: ["Extract the JavaScript bundle and modules", "Review native API bindings", "Search for endpoints and secrets in the bundle"],
    dynamicFocus: ["Hook the JavaScript runtime and native bridges", "Proxy network calls", "Inspect app storage"],
    limitations: ["The bundle may be minified or snapshotted", "Native modules can bypass JavaScript hooks"],
  },
  {
    id: "compose",
    label: "Jetpack Compose",
    shortLabel: "Compose",
    category: "native-ui",
    priority: 40,
    classMarkers: ["compose"],
    summary: "Compose UI has no XML layouts; screens and state are Kotlin code. UI automation depends on semantics, not resource IDs.",
    staticFocus: ["Search Kotlin/Java for composables and state holders", "Review semantics/test tags and navigation", "Check for exported Compose activities"],
    dynamicFocus: ["Use accessibility semantics rather than resource IDs", "Hook Kotlin methods and state flows", "Expect fewer stable view IDs in UI automation"],
    limitations: ["R8 can rename composables and lambdas", "UI automator selectors may be unstable"],
  },
  {
    id: "kotlin",
    label: "Kotlin (native Android)",
    shortLabel: "Kotlin",
    category: "native",
    priority: 45,
    classMarkers: ["kotlin"],
    summary: "Kotlin is the primary language. Coroutines, flows, and extension functions change where hooks and data flow live.",
    staticFocus: ["Review Kotlin source or decompiled Java", "Look for coroutine and flow-based auth checks", "Check sealed classes and data models"],
    dynamicFocus: ["Hook Kotlin methods by signature", "Expect suspend functions and lambdas", "Trace coroutines and state flows"],
    limitations: ["R8 may inline or rename methods", "Suspend functions do not map cleanly to simple Java hooks"],
  },
  {
    id: "hybrid-webview",
    label: "Hybrid WebView",
    shortLabel: "Hybrid WebView",
    category: "hybrid",
    priority: 50,
    files: [/assets\/www\//i, /assets\/public\//i, /assets\/web\//i],
    classMarkers: ["cordova", "capacitor"],
    summary: "A WebView carries part of the UI or logic. The WebView origin, JavaScript bridge, and file access are the key boundaries.",
    staticFocus: ["Review HTML/JS assets and bridge interfaces", "Check WebView settings, allowlist, and file access", "Look for addJavascriptInterface and remote URLs"],
    dynamicFocus: ["Proxy the WebView and enable debugging when authorized", "Hook JavaScript bridges and native callbacks", "Inspect cookies, local storage, and cache"],
    limitations: ["Remote content may change outside the APK", "Bridge hooks may miss native-only paths"],
  },
  {
    id: "twa",
    label: "Trusted Web Activity / Custom Tabs",
    shortLabel: "TWA",
    category: "hybrid",
    priority: 46,
    files: [/assetlinks\.json$/i],
    classMarkers: ["twa", "custom_tabs"],
    summary: "The app wraps web content in a Custom Tab or Trusted Web Activity. The web origin and Digital Asset Links define trust.",
    staticFocus: ["Inspect the launch URL, scope, and assetlinks.json", "Review Custom Tabs configuration", "Check for exported browser entry points"],
    dynamicFocus: ["Test the web origin directly within scope", "Check cookie and storage sharing", "Verify Digital Asset Links and origin validation"],
    limitations: ["Most logic is server-side and outside the APK", "TWA trust depends on the website's assetlinks.json"],
  },
  {
    id: "native-jni",
    label: "Native libraries / JNI",
    shortLabel: "Native/JNI",
    category: "native",
    priority: 60,
    files: [/lib[^/]+\.so$/i],
    libs: [/lib[^/]+\.so$/i],
    summary: "Native code is present. Security checks, crypto, TLS, and anti-tamper logic may live outside the Java layer.",
    staticFocus: ["List lib/<abi>/ and identify third-party runtimes", "Run strings/readelf and inspect JNI entry points", "Look for native TLS and verification functions"],
    dynamicFocus: ["Hook JNI_OnLoad, RegisterNatives, and native exports", "Trace native crypto and TLS", "Check for anti-debug and anti-Frida checks"],
    limitations: ["Symbols may be stripped", "ABI-specific behavior can differ"],
  },
];

function ruleEvidence(rule, context) {
  const evidence = [];
  for (const pattern of rule.files || []) {
    const match = context.paths.find((item) => pattern.test(item));
    if (match) evidence.push(match);
  }
  for (const pattern of rule.libs || []) {
    const match = context.libs.find((item) => pattern.test(item));
    if (match) evidence.push(match);
  }
  for (const marker of rule.classMarkers || []) {
    if (context.markers.has(marker)) evidence.push(`class:${marker}`);
  }
  return [...new Set(evidence)].slice(0, 8);
}

function baseNativeProfile(apk) {
  const markers = new Set(asArray(apk?.dex?.api_hits?.class_markers));
  const language = markers.has("kotlin") ? "Kotlin" : "Java/Kotlin";
  return {
    id: "native-android",
    label: `Native Android (${language})`,
    shortLabel: language,
    category: "native",
    confidence: "high",
    evidence: ["AndroidManifest.xml", "classes.dex"],
    summary: "Standard Android components and Java/Kotlin code are the primary attack surface.",
    staticFocus: ["Review the manifest, exported components, and DEX code", "Inspect storage, crypto, network, and WebView usage", "Check signing, backup, and debuggable flags"],
    dynamicFocus: ["Use adb, logcat, the proxy, and Frida", "Hook Java/Kotlin methods and platform APIs", "Exercise exported components and deep links"],
    limitations: ["Obfuscation and packing can hide identifiers", "Native libraries may contain additional logic"],
    priority: 70,
  };
}

export function detectFrameworkProfile(apk) {
  if (!apk || typeof apk !== "object") return { primary: null, frameworks: [], notes: [] };
  const paths = entryPaths(apk);
  const libs = nativeLibraries(apk);
  const markers = new Set(asArray(apk?.dex?.api_hits?.class_markers));
  const context = { paths, libs, markers };

  const frameworks = [];
  for (const rule of RULES) {
    if (rule.id === "native-jni" && frameworks.some((item) => item.category === "cross-platform")) continue;
    const evidence = ruleEvidence(rule, context);
    if (!evidence.length) continue;
    frameworks.push({
      id: rule.id,
      label: rule.label,
      shortLabel: rule.shortLabel,
      category: rule.category,
      confidence: rule.confidence || "high",
      evidence,
      summary: rule.summary,
      staticFocus: rule.staticFocus || [],
      dynamicFocus: rule.dynamicFocus || [],
      limitations: rule.limitations || [],
      priority: rule.priority ?? 50,
    });
  }

  const hasCrossPlatform = frameworks.some((item) => item.category === "cross-platform");
  if (!hasCrossPlatform && !frameworks.some((item) => item.id === "compose")) {
    frameworks.push(baseNativeProfile(apk));
  }

  if (apk?.deobfuscation?.detected) {
    frameworks.push({
      id: "obfuscated",
      label: "Obfuscated / minified",
      shortLabel: "Obfuscated",
      category: "hardening",
      confidence: "high",
      evidence: [`${apk.deobfuscation.class_count || 0} short class names`],
      summary: "Class and method names are shortened. Use string, API, and behavior analysis instead of identifier names.",
      staticFocus: ["Use DEX strings, API calls, and manifest surface", "Map string references to classes", "Check for a mapping file or native metadata"],
      dynamicFocus: ["Hook by signature and behavior", "Use method overloads and stack traces", "Trace API calls rather than names"],
      limitations: ["Finding the right method can take longer", "String encryption may hide endpoints and secrets"],
      priority: 5,
    });
  }

  if (String(apk?.format || "apk").toLowerCase() !== "apk") {
    frameworks.push({
      id: "split-package",
      label: "Split APK / App Bundle",
      shortLabel: "Split package",
      category: "packaging",
      confidence: "high",
      evidence: [`format:${apk.format}`],
      summary: "The package is split across base and configuration modules. Install the complete set or the analysis may miss code and assets.",
      staticFocus: ["Enumerate every split and asset pack", "Check base vs feature manifests and resources", "Review dynamic feature modules and delivery conditions"],
      dynamicFocus: ["Install with install-multiple or the APKS/XAPK container", "Verify all splits are present on the device", "Test feature modules after download"],
      limitations: ["A base-only install can miss the vulnerable feature", "Split manifests may differ from the merged manifest"],
      priority: 6,
    });
  }

  frameworks.sort((a, b) => a.priority - b.priority || b.evidence.length - a.evidence.length);
  const primary = frameworks.find((item) => item.category !== "hardening" && item.category !== "packaging") || frameworks[0] || null;
  const notes = [];
  if (primary && primary.category === "cross-platform") {
    notes.push("Java/Kotlin hooks may only reach the host shell. Read the framework-specific dynamic focus before planning Frida work.");
  }
  if (frameworks.some((item) => item.id === "obfuscated")) {
    notes.push("Identifiers are obfuscated; rely on strings, API calls, and behavior rather than names.");
  }
  if (frameworks.some((item) => item.category === "packaging")) {
    notes.push("Analyze the complete split set, not a single base APK.");
  }
  return { primary, frameworks, notes };
}
