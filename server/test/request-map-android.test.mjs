import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { buildRequestMap, mergeRequestMapDynamic } from "../src/review/request-map.js";

function fixture(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-request-map-android-"));
  for (const [name, content] of Object.entries(files)) {
    const target = path.join(root, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
  }
  return root;
}

const context = {
  apk: {
    package: "com.example.app",
    components: {
      activities: [
        { name: "com.example.app.MainActivity", exported: true, intent_filters: [] },
        { name: "com.example.app.HiddenActivity", exported: false, intent_filters: [] },
        {
          name: "com.example.app.LinkActivity",
          exported: true,
          intent_filters: [{ data: [{ scheme: "demo", host: "open", path: "/item/:id" }] }],
        },
      ],
      services: [],
      receivers: [{ name: "com.example.app.BootReceiver", exported: true, intent_filters: [] }],
      providers: [{ name: "com.example.app.DataProvider", exported: true, authorities: ["com.example.app.data"] }],
    },
    dex: {
      urls: [
        { scheme: "https", host: "api.example.com", path: "/v1/items" },
        "https://cdn.example.com/app.js",
      ],
    },
  },
  dynamic_history: [
    {
      url: "https://api.example.com/v1/items?limit=10",
      method: "GET",
      inputs: ["header:authorization"],
      mutations: [{ location: "query", name: "limit" }],
    },
    {
      url: "http://connectivitycheck.gstatic.com/generate_204",
      method: "GET",
      inputs: ["header:user-agent"],
    },
    {
      url: "https://android.googleapis.com/auth/devicekey",
      method: "POST",
      inputs: ["header:authorization"],
    },
  ],
};

test("android request map includes exported components and embedded endpoints", () => {
  const out = mergeRequestMapDynamic({ schema_version: "1.0", summary: {}, nodes: [], edges: [], flows: [] }, null, context);
  const routes = out.nodes.filter((node) => node.type === "route");
  const paths = routes.map((node) => node.data.path);

  assert.ok(paths.includes("android://com.example.app/.MainActivity"), JSON.stringify(paths));
  assert.ok(paths.includes("android://com.example.app/.BootReceiver"), JSON.stringify(paths));
  assert.ok(paths.includes("android://com.example.app/.LinkActivity"), JSON.stringify(paths));
  assert.ok(paths.includes("demo://open/item/:id"), JSON.stringify(paths));
  assert.ok(paths.includes("content://com.example.app.data"), JSON.stringify(paths));
  assert.ok(!paths.some((path) => path.includes("HiddenActivity")), "non-exported components are not request surfaces");

  const endpoints = out.nodes.filter((node) => node.type === "endpoint").map((node) => node.data.url);
  assert.ok(endpoints.includes("https://api.example.com/v1/items"), JSON.stringify(endpoints));
  assert.ok(endpoints.includes("https://cdn.example.com/app.js"), JSON.stringify(endpoints));

  assert.ok(out.nodes.some((node) => node.type === "deeplink" && node.data.uri === "demo://open/item/:id"));
  assert.ok(out.nodes.some((node) => node.type === "provider" && node.data.uri === "content://com.example.app.data"));
});

test("android request map keeps archived observed requests and their inputs", () => {
  const out = mergeRequestMapDynamic({ schema_version: "1.0", summary: {}, nodes: [], edges: [], flows: [] }, null, context);
  const observed = out.nodes.filter((node) => node.type === "route" && node.data.observed);
  assert.ok(observed.some((node) => node.data.path === "/v1/items"), JSON.stringify(observed.map((node) => node.data.path)));

  const headers = out.nodes.filter((node) => node.type === "header").map((node) => node.data.name);
  assert.ok(headers.includes("authorization"), JSON.stringify(headers));
  assert.ok(out.nodes.some((node) => node.type === "input" && node.data.name === "limit" && node.data.kind === "query"));
  assert.ok(out.nodes.some((node) => node.type === "input" && node.data.name === "id" && node.data.kind === "path"));

  assert.ok(out.summary.routes >= 6, JSON.stringify(out.summary));
  assert.ok(out.summary.parameters >= 5, JSON.stringify(out.summary));
  assert.equal(out.summary.headers, 1);

  // Connectivity probes and Play services device-key provisioning are device
  // background traffic, not app request surfaces.
  assert.ok(!out.nodes.some((node) => node.data?.path === "/generate_204"));
  assert.ok(!out.nodes.some((node) => node.data?.path === "/auth/devicekey"));
});

test("does not turn response headers into request inputs and connects the observed host", () => {
  const review = {
    android_scan: {
      modules: [{
        id: "network",
        exchanges: [{
          id: "exchange-host",
          url: "https://api.example.com/v1/items?limit=10",
          method: "GET",
          status: 200,
          request_headers: { Authorization: "Bearer secret" },
          response_headers: { "Cache-Control": "no-store", "X-Frame-Options": "DENY" },
          response_body: "{\"ok\":true}",
        }],
      }],
    },
  };
  const out = mergeRequestMapDynamic({ schema_version: "1.0", summary: {}, nodes: [], edges: [], flows: [] }, review, {});
  const headerNames = out.nodes.filter((node) => node.type === "header").map((node) => String(node.data?.name || "").toLowerCase());
  assert.equal(headerNames.includes("cache-control"), false);
  assert.equal(headerNames.includes("x-frame-options"), false);
  const route = out.nodes.find((node) => node.type === "route" && node.data?.path === "/v1/items");
  const endpoint = out.nodes.find((node) => node.type === "endpoint" && /api\.example\.com/.test(node.data?.url || ""));
  assert.ok(route && endpoint);
  assert.ok(out.edges.some((edge) => edge.from === endpoint.id && edge.to === route.id));
});

test("traces Android Intent extras into WebView and SQL sinks from decompiled sources", () => {
  const repo = fixture({
    "com/example/app/DeepLinkActivity.java": `
package com.example.app;
public class DeepLinkActivity extends android.app.Activity {
  protected void onCreate(android.os.Bundle bundle) {
    android.net.Uri data = getIntent().getData();
    java.lang.String stringExtra = data == null ? getIntent().getStringExtra("url") : data.getQueryParameter("url");
    java.lang.String replace = stringExtra.replace("://host.docker.internal:", "://10.0.2.2:");
    this.webView.loadUrl(replace);
  }
}
`,
    "com/example/app/LabProvider.java": `
package com.example.app;
public class LabProvider extends android.content.ContentProvider {
  public android.database.Cursor query(android.net.Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
    java.lang.String owner = uri.getQueryParameter("owner");
    return this.db.getReadableDatabase().rawQuery("SELECT * FROM accounts WHERE owner LIKE '" + owner + "%'", null);
  }
}
`,
  });
  const map = buildRequestMap({
    repo,
    context: {
      apk: {
        package: "com.example.app",
        components: {
          activities: [{
            name: "com.example.app.DeepLinkActivity",
            exported: true,
            intent_filters: [{ data: [{ scheme: "demo", host: "open", path: "/" }] }],
          }],
          services: [],
          receivers: [],
          providers: [{ name: "com.example.app.LabProvider", exported: true, authorities: ["com.example.app.data"] }],
        },
        dex: { urls: ["https://example.com/"] },
      },
    },
  });

  const deepLink = map.nodes.find((node) => node.type === "route" && node.data?.component === "com.example.app.DeepLinkActivity" && node.data?.kind === "activity");
  assert.ok(deepLink, JSON.stringify(map.nodes.filter((node) => node.type === "route").map((node) => node.data)));
  assert.equal(deepLink.data.kind, "activity");
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data?.name === "url" && (node.data.kind === "extra" || node.data.kind === "query")));
  assert.ok(map.nodes.some((node) => node.type === "sink" && node.data?.kind === "webview"), JSON.stringify(map.nodes.filter((node) => node.type === "sink")));
  assert.ok(map.flows.some((flow) => /WebView/i.test(String(flow.destination || ""))), JSON.stringify(map.flows));
  assert.ok(map.nodes.some((node) => node.type === "sink" && node.data?.kind === "sql"));
  assert.ok(map.summary.flows >= 1);
  assert.ok(map.summary.mobile);
});

test("normalizes a nested absolute URL instead of creating a fake route", () => {
  const review = {
    android_scan: {
      modules: [{
        id: "network",
        observations: [{
          url: "https://api.example.com/accounts/https://example.invalid/redirect",
          method: "GET",
          request_headers: { Accept: "application/json" },
          response_body: "{\"ok\":true}",
        }],
      }],
    },
  };
  const out = mergeRequestMapDynamic({ schema_version: "1.0", summary: {}, nodes: [], edges: [], flows: [] }, review, {});
  assert.ok(out.nodes.some((node) => node.type === "route" && node.data?.path === "/accounts"));
  assert.equal(out.nodes.some((node) => String(node.data?.path || "").includes("example.invalid")), false);
  assert.ok(out.nodes.some((node) => node.type === "input" && node.data?.name === "redirect"));
  assert.ok(out.nodes.some((node) => node.type === "endpoint" && node.data?.redirect_target === true));
  assert.ok(out.edges.some((edge) => edge.label === "redirect target"));
});
