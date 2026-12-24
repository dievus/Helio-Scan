#!/usr/bin/env node
// Deterministic in-runner HTTP endpoint for the Android fixture. The app calls
// 127.0.0.1:18080 through the device proxy; mitmproxy resolves it inside the
// runner container, so the capture path and the endpoint stay local.
import http from "node:http";
import fs from "node:fs";

const PORT = Number(process.env.FIXTURE_PORT || 18080);
const LOG = process.env.FIXTURE_LOG || "/tmp/fixture-requests.jsonl";
const JWT = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiJ9.";
const users = {
  "1": { id: 1, name: "alice", token: JWT, email: "alice@fixture.invalid" },
  "2": { id: 2, name: "bob", token: JWT, email: "bob@fixture.invalid" },
};

function record(req, body, extra = {}) {
  const entry = {
    at: new Date().toISOString(),
    method: req.method,
    url: req.url,
    headers: req.headers,
    body: body.slice(0, 2000),
    ...extra,
  };
  fs.appendFileSync(LOG, `${JSON.stringify(entry)}\n`);
}

function send(res, status, payload, headers = {}) {
  const body = typeof payload === "string" ? payload : JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": typeof payload === "string" ? "text/plain" : "application/json",
    "set-cookie": "session=fixture-server-cookie; Path=/",
    "access-control-allow-origin": "*",
    "x-fixture-server": "helio",
    ...headers,
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => { body += chunk; });
  req.on("end", () => {
    const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
    record(req, body);
    if (url.pathname === "/api/health") return send(res, 200, { ok: true });
    if (url.pathname === "/api/me") return send(res, 200, { ...users["1"], authorization: req.headers.authorization || null });
    if (url.pathname.startsWith("/api/users/")) {
      const id = url.pathname.split("/").pop();
      const user = users[id] || users["1"];
      return send(res, 200, user);
    }
    if (url.pathname === "/api/login") {
      return send(res, 200, { token: JWT, user: users["1"] });
    }
    if (url.pathname === "/graphql") {
      return send(res, 200, { data: { me: { id: 1, name: "alice", token: JWT } } });
    }
    if (url.pathname === "/plain") {
      return send(res, 200, "fixture plaintext endpoint", { "content-type": "text/plain" });
    }
    return send(res, 404, { error: "not_found" });
  });
});

server.listen(PORT, "0.0.0.0", () => {
  fs.writeFileSync(LOG, "");
  console.log(`fixture server listening on ${PORT}`);
});

process.on("SIGTERM", () => server.close(() => process.exit(0)));
process.on("SIGINT", () => server.close(() => process.exit(0)));
