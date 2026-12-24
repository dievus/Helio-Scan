import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const source = fs.readFileSync(path.join(root, "android-runner", "frida", "pairipfix.js"), "utf8");
const runnerSource = fs.readFileSync(path.join(root, "android-runner", "server.mjs"), "utf8");

test("PairIP bypass hooks the whole V2/V3 client flow, not only the service response", () => {
  assert.match(source, /com\.pairip\.licensecheck\.LicenseResponseHelper/);
  assert.match(source, /hookLicenseClientFlow\("com\.pairip\.licensecheck\.LicenseClient", "V2"\)/);
  assert.match(source, /hookLicenseClientFlow\("com\.pairip\.licensecheck3\.LicenseClientV3", "V3"\)/);
  for (const method of [
    "checkLicense",
    "initializeLicenseCheck",
    "performLocalInstallerCheck",
    "handleError",
    "startErrorDialogActivity",
    "startPaywallActivity",
  ]) {
    assert.match(source, new RegExp(`hookMethod\\("${method}"`), `missing PairIP flow hook for ${method}`);
  }
});

test("suppressing a PairIP check emits an auditable runtime observation", () => {
  assert.match(source, /type:\s*"pairip\.licenseSuppressed"/);
});

test("PairIP hooks install synchronously before the spawned app resumes", () => {
  assert.match(source, /Java\.performNow\(installPairipfixHooks\)/);
  assert.match(source, /baseline skipped: application not attached yet/);
  assert.match(source, /post-hook check skipped: application not attached yet/);
});

test("a successful credentialed login does not arm a false PairIP gate from the hook script name", () => {
  assert.match(runnerSource, /loginResult\.status !== "confirmed"/);
  assert.match(runnerSource, /explicitPairipGate/);
  assert.doesNotMatch(runnerSource, /if \(\/pairip\/i\.test\(`\$\{loginResult\.reason/);
});

test("the runner preserves an instrumented process across per-module suite calls", () => {
  assert.match(runnerSource, /Packages with no ARM native libraries/);
  assert.match(runnerSource, /nativeAbis\.length > 0 && nativeAbis\.every/);
  assert.match(runnerSource, /stickyProcessAlive/);
  assert.match(runnerSource, /keeping instrumented app process/);
  assert.match(runnerSource, /payload\.pairip_preflight !== false && !stickyProcessAlive/);
  assert.match(runnerSource, /const abiProbe = stickyProcessAlive \? null : await arm64BridgeSmoke/);
  assert.match(runnerSource, /frida", "-U", "-p", String\(attachPid\)/);
});

test("emulator boot cancellation and self-heal recover stuck device starts", () => {
  const runner = fs.readFileSync(path.join(root, "android-runner", "server.mjs"), "utf8");
  assert.match(runner, /state\.bootAbort\?\.abort\(\)/);
  assert.match(runner, /wait-for-device"\], \{ timeoutMs: bootTimeout, signal: bootSignal \}/);
  assert.match(runner, /device start is wedged/);
  const selfheal = fs.readFileSync(path.join(root, "scripts", "selfheal.sh"), "utf8");
  assert.match(selfheal, /helioscan\.android_runner=true/);
  assert.match(selfheal, /is leased but neither ready nor booting/);
  assert.match(selfheal, /docker restart "\$runner"/);
});
