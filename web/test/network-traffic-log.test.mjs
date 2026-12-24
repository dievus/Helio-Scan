import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { formatNetworkExchanges } from "../src/network-traffic.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const app = fs.readFileSync(path.join(here, "../src/App.jsx"), "utf8");

test("formats captured HTTP exchanges with request, response, and credential context", () => {
  const text = formatNetworkExchanges([{
    method: "GET",
    url: "http://host.docker.internal:8099/api/accounts",
    status: 200,
    request_headers: { Host: "host.docker.internal:8099", Authorization: "<redacted>", Accept: "application/json" },
    response_headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
    request_body: "",
    response_body: "{\"id\":1,\"name\":\"Sample Current Account\"}",
    request_bytes: 0,
    response_bytes: 176,
  }]);
  assert.match(text, /Captured traffic \(1 request\)/);
  assert.match(text, /GET http:\/\/host\.docker\.internal:8099\/api\/accounts -> HTTP 200 · cleartext HTTP · Authorization header captured · 176 B response/);
  assert.match(text, /Request headers: Authorization: <redacted>; Accept: application\/json/);
  assert.match(text, /Response headers: Content-Type: application\/json; charset=utf-8; Cache-Control: no-store/);
  assert.match(text, /Response body:\n\s+\{\n\s+"id": 1/);
});

test("Android scan check log includes captured traffic and hides internal unpinning setup commands", () => {
  assert.match(app, /formatNetworkExchanges/);
  assert.match(app, /network-unpin/);
  const helper = fs.readFileSync(path.join(here, "../src/network-traffic.js"), "utf8");
  assert.match(helper, /Captured traffic/);
  assert.match(app, /const checkLogText = \[trafficLog, commandLog\]/);
  assert.match(app, /displayCommands/);
});
