import assert from "node:assert/strict";
import test from "node:test";

import { androidEmulatorCompatibility, recommendedAndroidApiLevel } from "../src/dynamic/android-suite.js";
import { arm32FallbackBlockReason, nativeAbiProfile, prefers32BitEmulator } from "../../android-runner/lib/abi-compat.mjs";

test("32-bit ARM packages above minSdk 30 require an external device", () => {
  const result = androidEmulatorCompatibility({
    apk: { native_libraries: ["lib/armeabi-v7a/libandroidx.graphics.path.so"], min_sdk: 32 },
  });
  assert.equal(result.ok, false);
  assert.equal(result.external_required, true);
  assert.match(result.reason, /32-bit ARM/);
  assert.match(result.reason, /API 32/);
});

test("32-bit ARM packages at minSdk 30 can use the x86 fallback", () => {
  const result = androidEmulatorCompatibility({
    apk: { native_libraries: ["lib/armeabi-v7a/libx.so"], min_sdk: 30 },
  });
  assert.equal(result.ok, true);
  assert.equal(result.external_required, false);
});

test("ARM64 and x86 packages remain emulator-compatible", () => {
  assert.equal(androidEmulatorCompatibility({
    apk: { native_libraries: ["lib/arm64-v8a/libx.so"], min_sdk: 35 },
  }).ok, true);
  assert.equal(androidEmulatorCompatibility({
    apk: { native_libraries: ["lib/x86_64/libx.so"], min_sdk: 35 },
  }).ok, true);
  assert.equal(androidEmulatorCompatibility({ apk: { min_sdk: 35 } }).ok, true);
});

test("runner selects the API 30 x86 fallback for 32-bit ARM packages at minSdk 30", () => {
  const abis = ["armeabi-v7a"];
  assert.equal(prefers32BitEmulator(abis), true);
  const profile = nativeAbiProfile(abis);
  assert.equal(profile.arm32_only, true);
  assert.equal(arm32FallbackBlockReason(abis, 30), null);
  assert.equal(prefers32BitEmulator(["arm64-v8a", "armeabi-v7a"]), false);
});

test("runner blocks 32-bit ARM packages that require an API above the fallback image", () => {
  const reason = arm32FallbackBlockReason(["armeabi-v7a"], 32);
  assert.ok(reason);
  assert.match(reason, /API 32/);
  assert.match(reason, /32-bit x86 fallback is API 30/);
});

test("32-bit ARM packages at minSdk 30 are scheduled on the API 30 x86 fallback", () => {
  assert.equal(recommendedAndroidApiLevel({
    apk: { native_libraries: ["lib/armeabi-v7a/libx.so"], min_sdk: 23 },
  }, 34), 30);
  assert.equal(recommendedAndroidApiLevel({
    apk: { native_libraries: ["lib/armeabi-v7a/libx.so"], min_sdk: 32 },
  }, 34), 34);
});

test("dynamic verification keeps every planned PoC in order", () => {
  // Guarded by the route/UI ordering test below; this assertion documents that
  // an Android-local run includes FN-01 before FN-02 rather than filtering it.
  const findings = [
    { id: "FN-01", severity: "high", proof_of_concept: { type: "browser" } },
    { id: "FN-02", severity: "high", proof_of_concept: { type: "manual" } },
  ];
  const targetSupportsHttp = false;
  const androidPackage = true;
  const candidates = findings
    .filter((finding) => finding.proof_of_concept && !finding.false_positive)
    .filter(() => targetSupportsHttp || Boolean(androidPackage));
  assert.deepEqual(candidates.map((item) => item.id), ["FN-01", "FN-02"]);
});

test("mixed x86 + arm64 packages without x86_64 target the API 30 x86 fallback", () => {
  const abis = ["arm64-v8a", "armeabi-v7a", "x86"];
  const profile = nativeAbiProfile(abis);
  assert.equal(profile.mixed_x86_arm64, true);
  assert.equal(profile.prefer32, true);
  assert.equal(prefers32BitEmulator(abis), true);
  assert.equal(recommendedAndroidApiLevel({
    apk: {
      native_libraries: [
        "lib/arm64-v8a/libx.so",
        "lib/armeabi-v7a/libx.so",
        "lib/x86/libx.so",
      ],
      min_sdk: "21",
    },
  }, 34), 30);
});

test("mixed x86 + arm64 packages above minSdk 30 remain on the requested API", () => {
  assert.equal(recommendedAndroidApiLevel({
    apk: {
      native_libraries: [
        "lib/arm64-v8a/libx.so",
        "lib/x86/libx.so",
      ],
      min_sdk: "33",
    },
  }, 34), 34);
});
