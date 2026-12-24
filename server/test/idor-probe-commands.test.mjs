import test from "node:test";
import assert from "node:assert/strict";

import { deriveIdorModule } from "../src/dynamic/android-suite.js";

test("deriveIdorModule exposes HTTP replay probes in commands for check log", () => {
  const module = deriveIdorModule(
    { id: "idor", label: "IDOR replay", auth_context: "unauthenticated" },
    [{
      id: "api_calls",
      auth_context: "unauthenticated",
      status: "confirmed",
      observations: [{
        type: "api.idor_result",
        status: "confirmed",
        method: "GET",
        url: "http://host.docker.internal:8089/api/accounts/1",
        tampered_url: "http://host.docker.internal:8089/api/accounts/2",
        original_status: 200,
        tampered_status: 200,
        original_bytes: 1095,
        tampered_bytes: 923,
        different: true,
        original_excerpt: "{\"name\":\"Current\"}",
        tampered_excerpt: "{\"name\":\"Savings\"}",
      }],
      commands: [],
    }],
  );
  assert.equal(module.status, "confirmed");
  assert.ok(Array.isArray(module.commands) && module.commands.length >= 2);
  assert.ok(module.commands.every((item) => item.exit_code !== null && item.exit_code !== undefined));
  assert.match(module.commands[0].command, /^GET http/);
});

test("deriveIdorModule prefers recorded idor:replay commands from api_calls", () => {
  const module = deriveIdorModule(
    { id: "idor", label: "IDOR replay" },
    [{
      id: "api_calls",
      status: "confirmed",
      observations: [{ type: "api.idor_result", status: "confirmed", method: "GET", url: "http://x/1", tampered_url: "http://x/2", original_status: 200, tampered_status: 200, different: true }],
      commands: [{
        id: "idor:replay:0:original",
        kind: "http",
        command: "GET http://x/1",
        exit_code: 0,
        stdout: "status=200",
        stderr: "",
      }],
    }],
  );
  assert.equal(module.commands.length, 1);
  assert.equal(module.commands[0].id, "idor:replay:0:original");
});
