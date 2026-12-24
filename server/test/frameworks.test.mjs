import test from "node:test";
import assert from "node:assert/strict";
import { detectFrameworkProfile } from "../src/review/frameworks.js";
import { apkSummary } from "../src/review/apk.js";

function apk({ entries = [], libs = [], markers = [], format = "apk", deobfuscated = false } = {}) {
  return {
    format,
    file_entries: {
      entries: entries.map((path) => ({ path, directory: false })),
    },
    native_libraries: libs,
    dex: { api_hits: { class_markers: markers } },
    deobfuscation: deobfuscated ? { detected: true, class_count: 120 } : { detected: false },
  };
}

test("detects Flutter from engine and asset markers", () => {
  const profile = detectFrameworkProfile(apk({
    entries: ["lib/arm64-v8a/libflutter.so", "assets/flutter_assets/AssetManifest.json"],
    libs: ["lib/arm64-v8a/libflutter.so"],
    markers: ["flutter"],
  }));
  assert.equal(profile.primary.id, "flutter");
  assert.ok(profile.primary.evidence.some((item) => item.includes("libflutter.so")));
  assert.ok(profile.primary.dynamicFocus.some((item) => /Dart/.test(item)));
});

test("detects React Native with Hermes bytecode", () => {
  const profile = detectFrameworkProfile(apk({
    entries: ["lib/arm64-v8a/libhermes.so", "assets/index.android.bundle"],
    libs: ["lib/arm64-v8a/libhermes.so"],
    markers: ["react_native"],
  }));
  assert.equal(profile.primary.id, "react-native");
  assert.ok(profile.primary.limitations.some((item) => /Hermes/.test(item)));
});

test("detects Cordova and Capacitor web shells", () => {
  const cordova = detectFrameworkProfile(apk({
    entries: ["assets/www/cordova.js", "assets/www/index.html"],
    markers: ["cordova"],
  }));
  assert.equal(cordova.primary.id, "cordova");

  const capacitor = detectFrameworkProfile(apk({
    entries: ["assets/public/index.html", "assets/capacitor.config.json"],
    markers: ["capacitor"],
  }));
  assert.equal(capacitor.primary.id, "capacitor");
});

test("detects Xamarin, MAUI, Unity, and Unreal runtimes", () => {
  assert.equal(detectFrameworkProfile(apk({
    entries: ["assemblies/App.dll", "assemblies/Microsoft.Maui.dll"],
    libs: ["lib/arm64-v8a/libmonodroid.so"],
    markers: ["xamarin"],
  })).primary.id, "maui");

  assert.equal(detectFrameworkProfile(apk({
    entries: ["assemblies/App.dll"],
    libs: ["lib/arm64-v8a/libmonodroid.so"],
    markers: ["xamarin"],
  })).primary.id, "xamarin");

  assert.equal(detectFrameworkProfile(apk({
    entries: ["assets/bin/Data/global-metadata.dat"],
    libs: ["lib/arm64-v8a/libil2cpp.so", "lib/arm64-v8a/libunity.so"],
    markers: ["unity"],
  })).primary.id, "unity");

  assert.equal(detectFrameworkProfile(apk({
    entries: ["assets/UE4Game/Content.pak"],
    libs: ["lib/arm64-v8a/libUE4.so"],
  })).primary.id, "unreal");
});

test("detects Compose and Kotlin from class markers", () => {
  const profile = detectFrameworkProfile(apk({ markers: ["compose", "kotlin"] }));
  assert.equal(profile.primary.id, "compose");
  assert.ok(profile.frameworks.some((item) => item.id === "kotlin"));
});

test("falls back to native Android and native JNI profiles", () => {
  const native = detectFrameworkProfile(apk({ markers: ["kotlin"] }));
  assert.equal(native.primary.id, "kotlin");
  assert.ok(native.frameworks.some((item) => item.id === "native-android"));

  const jni = detectFrameworkProfile(apk({ libs: ["lib/arm64-v8a/libfoo.so"] }));
  assert.equal(jni.primary.id, "native-jni");
  assert.ok(jni.frameworks.some((item) => item.id === "native-android"));
});

test("adds obfuscation and split-package context without changing the primary runtime", () => {
  const profile = detectFrameworkProfile(apk({
    entries: ["lib/arm64-v8a/libflutter.so", "split_config.arm64_v8a.apk"],
    libs: ["lib/arm64-v8a/libflutter.so"],
    format: "apks",
    deobfuscated: true,
  }));
  assert.equal(profile.primary.id, "flutter");
  assert.ok(profile.frameworks.some((item) => item.id === "obfuscated"));
  assert.ok(profile.frameworks.some((item) => item.id === "split-package"));
  assert.ok(profile.notes.length >= 2);
});

test("apkSummary exposes the framework profile to the UI and report", () => {
  const summary = apkSummary({
    ...apk({
      entries: ["lib/arm64-v8a/libhermes.so", "assets/index.android.bundle"],
      libs: ["lib/arm64-v8a/libhermes.so"],
      markers: ["react_native"],
    }),
    package: "com.example.sample",
    app_name: "Sample",
    version_name: "1.0",
    version_code: "1",
    min_sdk: "24",
    target_sdk: "34",
    permissions: [],
    components: { activities: [], services: [], receivers: [], providers: [] },
    signing: {},
    flags: {},
    dex: {
      files: 1,
      strings: 10,
      secret_hits: [],
      urls: [],
      api_hits: { class_markers: ["react_native"], trackers: [], ip_addresses: [] },
    },
    errors: [],
  });
  assert.equal(summary.framework_profile.primary.id, "react-native");
  assert.equal(summary.frameworks[0].id, "react-native");
});
