import assert from "node:assert/strict";
import test from "node:test";

const { buildAndroidSuite, expandAndroidAuthCoverage } = await import("../src/dynamic/android-suite.js");

test("defense preflight runs before UI and network modules", () => {
  const apk = {
    package: "com.example.app",
    app: { min_sdk: 24, target_sdk: 34 },
    components: { activities: [], services: [], receivers: [], providers: [] },
    permissions: [],
    dex: { content_uris: [], urls: [], hosts: [], api_hits: {} },
    native: { libraries: [] },
    signing: {},
    defenses: { certificate_pinning: true, root_detection: true },
  };
  const plan = buildAndroidSuite({
    context: { apk, stack: "Android (APK)" },
    requested: ["components", "network", "bypass"],
  });
  const ids = plan.modules.map((module) => module.id);
  assert.equal(ids[0], "bypass");
  assert.equal(ids[1], "ssl_pinning");
  assert.equal(plan.modules[0].preflight, true);
  assert.equal(plan.modules[1].preflight, true);
});

test("credentialed access runs after defense bypass and unpinning", () => {
  const apk = {
    package: "com.example.app",
    app: { min_sdk: 24, target_sdk: 34 },
    components: { activities: [], services: [], receivers: [], providers: [] },
    permissions: [],
    dex: { content_uris: [], urls: [], hosts: [], api_hits: {} },
    native: { libraries: [] },
    signing: {},
    defenses: { certificate_pinning: true, root_detection: true },
  };
  const plan = buildAndroidSuite({
    context: { apk, stack: "Android (APK)" },
    requested: ["login", "components"],
    hasCredentials: true,
  });
  assert.ok(plan.modules.some((module) => module.id === "bypass"), "login must pull in the defense bypass");
  const expanded = expandAndroidAuthCoverage(plan.modules, { hasCredentials: true });
  const ids = expanded.modules.map((module) => module.id);
  assert.equal(ids[0], "bypass");
  assert.equal(ids[1], "ssl_pinning");
  assert.equal(ids[2], "login");
  assert.ok(ids.indexOf("login") < ids.indexOf("components"));
});

test("does not schedule the Play requirements module after the bypass", () => {
  const apk = {
    package: "com.example.app",
    app: { min_sdk: 24, target_sdk: 34 },
    components: { activities: [], services: [], receivers: [], providers: [] },
    permissions: [],
    dex: { content_uris: [], urls: [], hosts: [], api_hits: {} },
    native: { libraries: [] },
    signing: {},
    defenses: {
      root_detection: true,
      play_integrity: true,
      play_installer: true,
      play_signature: true,
    },
  };
  const plan = buildAndroidSuite({
    context: { apk, stack: "Android (APK)" },
    requested: ["bypass"],
  });
  const ids = plan.modules.map((module) => module.id);
  assert.ok(ids.includes("bypass"));
  assert.equal(ids.includes("play_requirements"), false, "the bypass already loads the Play/PairIP hooks");
});

test("includes the M2 supply-chain inventory module", () => {
  const apk = {
    package: "com.example.app",
    app: { min_sdk: 24, target_sdk: 34 },
    components: { activities: [], services: [], receivers: [], providers: [] },
    permissions: [],
    dex: { content_uris: [], urls: [], hosts: [], api_hits: {} },
    native: { libraries: ["lib/arm64-v8a/libfoo.so"] },
    native_abis: ["arm64-v8a"],
    trackers: ["Adjust", "Firebase"],
    frameworks: [{ id: "kotlin", label: "Kotlin", category: "native" }],
    version_name: "1.2.3",
    version_code: "45",
    signing: { v1: true, v2: true, v3: false, debug_certificate: true, certificates: [{ subject: "CN=Android Debug", issuer: "CN=Android Debug", sha256: "abc123" }] },
    defenses: {},
  };
  const plan = buildAndroidSuite({
    context: { apk, stack: "Android (APK)" },
    requested: ["supply_chain"],
  });
  const module = plan.modules.find((item) => item.id === "supply_chain");
  assert.ok(module);
  assert.equal(module.owasp, "M2: Inadequate Supply Chain Security");
  assert.equal(module.kind, "inventory");
  assert.deepEqual(module.inventory.trackers, ["Adjust", "Firebase"]);
  assert.equal(module.inventory.version_name, "1.2.3");
  assert.equal(module.inventory.version_code, "45");
  assert.deepEqual(module.inventory.signing.schemes, ["v1", "v2"]);
  assert.equal(module.inventory.signing.debug_certificate, true);
  assert.equal(module.inventory.signing.sha256, "abc123");
});

test("MASTG catalog includes the current AUTH and RESILIENCE coverage", async () => {
  const { MASTG_TESTS } = await import("../src/dynamic/mastg.js");
  const ids = new Set(MASTG_TESTS.map((test) => test.id));
  for (const id of ["MASTG-TEST-0326", "MASTG-TEST-0327", "MASTG-TEST-0328", "MASTG-TEST-0329", "MASTG-TEST-0330", "MASTG-TEST-0224", "MASTG-TEST-0325", "MASTG-TEST-0206", "MASTG-TEST-0304", "MASTG-TEST-0319"]) {
    assert.ok(ids.has(id), `${id} missing`);
  }
  const groups = new Set(MASTG_TESTS.map((test) => test.masvs.split("-").slice(0, 2).join("-")));
  for (const group of ["MASVS-STORAGE", "MASVS-CRYPTO", "MASVS-AUTH", "MASVS-NETWORK", "MASVS-PLATFORM", "MASVS-CODE", "MASVS-RESILIENCE", "MASVS-PRIVACY"]) {
    assert.ok(groups.has(group), `${group} missing`);
  }
});
