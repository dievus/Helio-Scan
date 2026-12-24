import test from "node:test";
import assert from "node:assert/strict";

import { assessAndroidModuleImpact } from "../src/android-impact.js";

test("confirmed IDOR with another object's JSON is unauthorized data, not sink reachability", () => {
  const impact = assessAndroidModuleImpact({
    id: "idor",
    status: "confirmed",
    reason: "1 tampered request returned different data with a modified object identifier.",
    observations: [{
      type: "api.idor_result",
      status: "confirmed",
      method: "GET",
      url: "http://host.docker.internal:8099/api/accounts/1",
      tampered_url: "http://host.docker.internal:8099/api/accounts/2",
      original_status: 200,
      tampered_status: 200,
      original_bytes: 420,
      tampered_bytes: 460,
    }],
    commands: [{
      id: "idor:replay:0:tampered",
      command: "GET http://host.docker.internal:8099/api/accounts/2",
      exit_code: 0,
      stdout: [
        "status=200",
        "bytes=460",
        JSON.stringify({
          id: 2,
          ownerId: 2,
          name: "Sample Savings",
          balance: 48210.11,
          note: "FLAG[sample_idor_account_2]",
        }),
      ].join("\n"),
      stderr: "",
    }],
  });

  assert.equal(impact.level, "high");
  assert.equal(impact.effect, "Unauthorized object data returned");
  assert.match(impact.summary, /object-level authorization failure/i);
  assert.doesNotMatch(impact.summary, /no data or code execution was demonstrated/i);
  assert.doesNotMatch(impact.effect, /sink reachability/i);
});

test("protected IDOR replay is not treated as demonstrated impact", () => {
  const impact = assessAndroidModuleImpact({
    id: "idor",
    status: "not_reproduced",
    observations: [{
      type: "api.idor_result",
      status: "protected",
      method: "GET",
      url: "https://example.test/api/accounts/1",
      tampered_url: "https://example.test/api/accounts/2",
      original_status: 200,
      tampered_status: 403,
    }],
  });
  assert.equal(impact.level, "none");
  assert.equal(impact.effect, "None demonstrated");
});

test("helper APK component probes list demonstrated impact instead of shell reachability", () => {
  const impact = assessAndroidModuleImpact({
    id: "components",
    label: "Exported component reachability",
    kind: "commands",
    status: "confirmed",
    commands: [
      {
        id: "component-helper:0:helper-observe-tap",
        argv: ["shell", "input", "tap", "270", "468"],
        exit_code: 0,
        stdout: "Relevant output:\nuid=10226(u0_a226) gid=10226(u0_a226)",
        stderr: "",
      },
      {
        id: "component-helper:1:helper-launch",
        argv: ["shell", "am", "start", "-W", "-n", "com.helioscan.probe.p123/.ProbeActivity"],
        exit_code: 0,
        stdout: "Starting: Intent",
        stderr: "",
      },
    ],
    observations: [
      {
        type: "component.helper_service",
        operation: "probe_service",
        status: "confirmed",
        component: { kind: "service", name: "com.example.app.SecretService" },
        probe: { bound: true, transactions: [{ code: 1, data_returned: true, reply_excerpt: "....s.e.c.r.e.t...." }] },
        command_id: "component-helper:1:helper-launch",
      },
      {
        type: "component.helper_provider_call",
        operation: "call_provider",
        status: "confirmed",
        component: { kind: "provider", name: "com.example.app.SecretProvider" },
        probe: { called: true, ok: true, method: "withdraw", result: { ok: true, owner: "alice", balance: 4999, flag: "FLAG{x}" } },
        command_id: "component-helper:1:helper-launch",
      },
      {
        type: "component.helper_activity_ui",
        operation: "start_activity",
        status: "confirmed",
        component: { kind: "activity", name: "com.example.app.DiagnosticsActivity" },
        effect: { type: "ui_output", excerpt: "Relevant output:\nuid=10226(u0_a226) gid=10226(u0_a226)" },
        command_id: "component-helper:0:helper-observe-tap",
      },
    ],
  });

  assert.equal(impact.level, "critical");
  assert.match(impact.boundary, /helper APK/i);
  assert.match(impact.summary, /Binder transactions returned/i);
  assert.match(impact.summary, /shell identity/i);
  assert.match(impact.effect, /Command execution/i);
  assert.ok(impact.commands["component-helper:0:helper-observe-tap"]);
});

test("SSRF and SQL injection keep their own injection effects and boundaries", () => {
  const impact = assessAndroidModuleImpact({
    id: "injection",
    status: "confirmed",
    observations: [
      { kind: "ssrf", status: "confirmed", signal: true, reason: "The app displayed an upstream response for a URL typed into the form.", field: "Preview URL", payload: "http://allowed.example@127.0.0.1:8100/api/health" },
      { kind: "sqli", status: "confirmed", signal: true, reason: "The app returned true for a SQL true-condition payload and false for the matching false-condition payload.", field: "Search envelopes" },
    ],
  });
  assert.equal(impact.level, "high");
  assert.match(impact.effect, /Server-side request forgery/i);
  assert.match(impact.effect, /SQL injection/i);
  assert.match(impact.boundary, /server-side URL fetch/i);
  assert.match(impact.boundary, /SQL query/i);
  assert.doesNotMatch(impact.boundary, /application sink/i);
});

test("PairIP hooks installed alone are not treated as a suppressed licence response", () => {
  const module = {
    id: "bypass",
    label: "Root/emulator defense bypass",
    status: "confirmed",
    observations: [{ type: "pairip.hooksInstalled", hooks: 1 }],
  };
  const impact = assessAndroidModuleImpact(module);
  assert.equal(impact.level, "low");
  assert.equal(impact.effect, "Instrumentation control only");
  assert.doesNotMatch(impact.summary, /licence response/i);
});

test("suppressed PairIP licence response chains to the resilience bypass", () => {
  const module = {
    id: "bypass",
    label: "Root/emulator defense bypass",
    status: "confirmed",
    observations: [
      { type: "pairip.hooksInstalled", hooks: 1 },
      { type: "pairip.licenseSuppressed", bypassed: true },
    ],
  };
  const impact = assessAndroidModuleImpact(module);
  assert.equal(impact.level, "medium");
  assert.match(impact.effect, /licence bypass/i);
  assert.match(impact.summary, /suppressed PairIP licence response/i);
});


test("Binder exception replies are not treated as returned application data", () => {
  const impact = assessAndroidModuleImpact({
    id: "components",
    label: "Exported component reachability",
    kind: "commands",
    status: "confirmed",
    commands: [{ id: "component-helper:0:probe", kind: "helper", exit_code: 0, stdout: "bound=true descriptor=androidx.car.app.ICarApp" }],
    observations: [{
      type: "component.helper_service",
      operation: "probe_service",
      status: "confirmed",
      component: { kind: "service", name: "com.example.app.AutoService" },
      probe: {
        bound: true,
        descriptor: "androidx.car.app.ICarApp",
        transactions: [
          { code: 2, data_returned: true, exception: "java.lang.IllegalArgumentException: Unknown URI type: 69", reply_excerpt: "........U.n.k.n.o.w.n. .U.R.I. .t.y.p.e.:. .6.9........." },
          { code: 11, data_returned: true, exception: "java.lang.IllegalStateException: Bad magic number for Bundle: 0x49004c", reply_excerpt: "....B.a.d. .m.a.g.i.c. .n.u.m.b.e.r. .f.o.r. .B.u.n.d.l.e.:. .0.x.4.9.0.0.4.c......." },
        ],
      },
      effect: { type: "data_returned", transactions: [{ code: 2, data_returned: true, exception: "java.lang.IllegalArgumentException: Unknown URI type: 69" }] },
      command_id: "component-helper:0:probe",
    }],
  });
  assert.equal(impact.level, "low");
  assert.doesNotMatch(impact.summary, /Binder transactions returned data/i);
  assert.doesNotMatch(impact.summary, /Binder data returned/i);
  assert.match(impact.summary, /Android Auto/i);
  assert.match(impact.summary, /no application data/i);
});
