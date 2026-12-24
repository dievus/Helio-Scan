import test from "node:test";
import assert from "node:assert/strict";

import { webRunnerPlanPayload } from "../src/dynamic/web-runner.js";

test("serializes a normalized web plan for the web-runner API", () => {
  const payload = webRunnerPlanPayload({
    target: {
      href: "http://host.docker.internal:3000",
      origin: "http://host.docker.internal:3000",
      host: "host.docker.internal",
      basePath: "",
    },
    modules: [{ id: "info" }, { id: "access" }],
    auth: { mode: "none" },
    allowStateChanging: true,
    allowedHosts: ["host.docker.internal"],
    maxRequests: 800,
    staticHints: ["/rest/user/login"],
  }, "run-123");

  assert.equal(payload.target, "http://host.docker.internal:3000");
  assert.deepEqual(payload.modules, [{ id: "info" }, { id: "access" }]);
  assert.equal(payload.allow_state_changing, true);
  assert.deepEqual(payload.allowed_hosts, ["host.docker.internal"]);
  assert.equal(payload.max_requests, 800);
  assert.deepEqual(payload.static_hints, ["/rest/user/login"]);
  assert.equal(payload.run_id, "run-123");
});

test("accepts an already-string target and defaults optional fields", () => {
  const payload = webRunnerPlanPayload({ target: "https://example.com", modules: [] });

  assert.equal(payload.target, "https://example.com");
  assert.equal(payload.allow_state_changing, false);
  assert.deepEqual(payload.allowed_hosts, []);
  assert.deepEqual(payload.static_hints, []);
  assert.equal(payload.run_id, undefined);
});

test("preserves snake_case options used by the per-module route", () => {
  const payload = webRunnerPlanPayload({
    target: "http://host.docker.internal:3000",
    modules: ["info"],
    auth: { mode: "none" },
    allow_state_changing: true,
    allowed_hosts: ["host.docker.internal", "web"],
    max_requests: 25,
    static_hints: ["/rest/user/login"],
  });

  assert.equal(payload.target, "http://host.docker.internal:3000");
  assert.deepEqual(payload.modules, ["info"]);
  assert.equal(payload.allow_state_changing, true);
  assert.deepEqual(payload.allowed_hosts, ["host.docker.internal", "web"]);
  assert.equal(payload.max_requests, 25);
  assert.deepEqual(payload.static_hints, ["/rest/user/login"]);
});
