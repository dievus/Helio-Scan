import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildRequestMap, mergeRequestMapDynamic } from "../src/review/request-map.js";

const baseMap = {
  schema_version: "1.0",
  generated_at: new Date().toISOString(),
  summary: { routes: 0, headers: 0, cookies: 0, parameters: 0, flows: 0, nodes: 1, edges: 0 },
  nodes: [{
    id: "endpoint:https://api.example.com/users",
    type: "endpoint",
    label: "api.example.com/users",
    data: { kind: "endpoint", url: "https://api.example.com/users" },
  }],
  edges: [],
  flows: [],
};

test("attaches captured exchanges to matching endpoints", () => {
  const review = {
    android_scan: {
      modules: [{
        id: "network",
        exchanges: [{
          id: "exchange-1",
          source: "android-network",
          method: "GET",
          url: "https://api.example.com/users?id=42",
          status: 200,
          request_headers: { Authorization: "Bearer secret", Accept: "application/json" },
          request_body: "",
          response_headers: { "Content-Type": "application/json" },
          response_body: "{\"ok\":true}",
        }],
      }],
    },
  };
  const result = mergeRequestMapDynamic(baseMap, review, {});
  assert.equal(result.exchanges.length, 1);
  assert.equal(result.exchanges[0].request_headers.Authorization, "<redacted>");
  assert.equal(result.exchanges[0].response_body, "{\"ok\":true}");
  assert.equal(result.summary.exchanges, 1);
  const endpoint = result.nodes.find((node) => node.type === "endpoint");
  assert.deepEqual(endpoint.data.exchange_ids, ["exchange-1"]);
  const route = result.nodes.find((node) => node.type === "route");
  assert.ok(route);
  assert.deepEqual(route.data.exchange_ids, ["exchange-1"]);
});

test("keeps static endpoints without inventing traffic", () => {
  const result = mergeRequestMapDynamic(baseMap, {}, {});
  assert.equal(result.exchanges.length, 0);
  const endpoint = result.nodes.find((node) => node.type === "endpoint");
  assert.equal(endpoint.data.exchange_ids, undefined);
});

test("collects source URL literals and redacts sensitive query values", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "url-inventory-test-"));
  try {
    fs.writeFileSync(path.join(repo, "client.js"), 'const base = "https://api.example.com/v1/users?token=secret&page=1";\n', "utf8");
    const map = buildRequestMap({ repo });
    const endpoint = map.nodes.find((node) => node.type === "endpoint" && /api\.example\.com/.test(node.data?.url || ""));
    assert.ok(endpoint);
    assert.match(endpoint.data.url, /token=REDACTED/);
    assert.match(endpoint.data.url, /page=1/);
    assert.equal(endpoint.data.source, "source");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
