import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-native-gate-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-native-gate-ws-"));

const { nativeGateHints } = await import("../src/dynamic/android-suite.js");

function source(reviewId, relative, text) {
  const file = path.join(process.env.DATA_DIR, "reviews", reviewId, "_decompiled", "sources", relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

test("finds the JNI license method behind a native gate", () => {
  const reviewId = "gate-fixture";
  source(reviewId, "com/sample/mobile/NativeGate.java", `
    package com.sample.mobile;
    public final class NativeGate {
      static { System.loadLibrary("nativegate"); }
      private NativeGate() {}
      public static native boolean isLicensed();
    }`);
  const hints = nativeGateHints({ review: { id: reviewId }, context: { apk: { package: "com.sample.mobile" } } });
  assert.deepEqual(hints, [{
    className: "com.sample.mobile.NativeGate",
    method: "isLicensed",
    returns: "boolean",
    library: "nativegate",
  }]);
});

test("ignores native methods that are not gate or license checks", () => {
  const reviewId = "unrelated-native-fixture";
  source(reviewId, "com/example/Crypto.java", `
    package com.example;
    public final class Crypto {
      static { System.loadLibrary("crypto"); }
      public static native boolean isLicensed();
    }`);
  const hints = nativeGateHints({ review: { id: reviewId }, context: { apk: { package: "com.example" } } });
  assert.equal(hints, null);
});

test("gate hook installs before resume and credentialed access reuses it", { skip: !fs.existsSync(path.resolve(process.cwd(), "..", "android-runner", "server.mjs")) }, () => {
  const runner = fs.readFileSync(path.resolve(process.cwd(), "..", "android-runner", "server.mjs"), "utf8");
  // The hook must be synchronous; Java.perform is queued and loses the race
  // against Activity.onCreate on a fast host emulator.
  assert.match(runner, /Java\.performNow\(__helioNativeGateHook\)/);
  assert.match(runner, /Java\.perform\(__helioNativeGateHook\)/);
  // Credentialed access must relaunch under the same native gate script, not
  // force-stop and start unprotected.
  assert.match(runner, /state\.nativeGateBypassScript/);
  assert.match(runner, /if \(gateSpawned\) await stopFridaSessions/);
  // A native JNI gate must also be patchable in the uploaded build, not only
  // bypassed by a runtime hook.
  assert.match(runner, /NATIVE_GATE_PATCH/);
  assert.match(runner, /patchNativeGateApk\(candidate/);
  assert.match(runner, /Patched the native gate before install/);
});
