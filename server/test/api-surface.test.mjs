import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { apiSurfaceFindings } from "../src/review/api-surface.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-api-"));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function ids(findings) {
  return findings.map((finding) => finding.rule_id);
}

test("detects OpenAPI HTTP servers, query keys, unauthenticated operations, and mass assignment", () => {
  const repo = tempRepo();
  write(repo, "openapi.yaml", [
    "openapi: 3.0.0",
    "servers:",
    "  - url: http://api.example.com",
    "security: []",
    "paths:",
    "  /users:",
    "    get:",
    "      responses: {}",
    "    post:",
    "      requestBody:",
    "        content:",
    "          application/json:",
    "            schema:",
    "              type: object",
    "              additionalProperties: true",
    "      responses: {}",
    "components:",
    "  securitySchemes:",
    "    apiKey:",
    "      type: apiKey",
    "      in: query",
    "      name: api_key",
    "",
  ].join("\n"));
  const ruleIds = ids(apiSurfaceFindings(repo));
  assert.ok(ruleIds.includes("det.api.openapi_http_server"));
  assert.ok(ruleIds.includes("det.api.openapi_query_key"));
  assert.ok(ruleIds.includes("det.api.openapi_unauthenticated"));
  assert.ok(ruleIds.includes("det.api.openapi_mass_assignment"));
});

test("does not flag a secure OpenAPI operation", () => {
  const repo = tempRepo();
  write(repo, "openapi.yaml", [
    "openapi: 3.0.0",
    "servers:",
    "  - url: https://api.example.com",
    "security:",
    "  - bearerAuth: []",
    "paths:",
    "  /users:",
    "    get:",
    "      responses: {}",
    "components:",
    "  securitySchemes:",
    "    bearerAuth:",
    "      type: http",
    "      scheme: bearer",
    "",
  ].join("\n"));
  assert.deepEqual(apiSurfaceFindings(repo), []);
});

test("detects GraphQL mutations without authorization directives", () => {
  const repo = tempRepo();
  write(repo, "schema.graphql", [
    "type Mutation {",
    "  deleteUser(id: ID!): Boolean",
    "  updateRole(userId: ID!, role: String!): Boolean",
    "}",
    "",
  ].join("\n"));
  assert.ok(ids(apiSurfaceFindings(repo)).includes("det.api.graphql_mutation_auth"));
});

test("does not flag GraphQL mutations with an authorization directive", () => {
  const repo = tempRepo();
  write(repo, "schema.graphql", [
    "directive @auth on FIELD_DEFINITION",
    "type Mutation {",
    "  deleteUser(id: ID!): Boolean @auth",
    "}",
    "",
  ].join("\n"));
  assert.deepEqual(apiSurfaceFindings(repo), []);
});

test("detects GraphQL introspection enabled in code", () => {
  const repo = tempRepo();
  write(repo, "server.js", "const server = new ApolloServer({ typeDefs, resolvers, introspection: true });\n");
  assert.ok(ids(apiSurfaceFindings(repo)).includes("det.api.graphql_introspection"));
});

test("detects a WebSocket server without origin, auth, or size limits", () => {
  const repo = tempRepo();
  write(repo, "ws.js", [
    'const { WebSocketServer } = require("ws");',
    "const wss = new WebSocketServer({ port: 8080 });",
    "",
  ].join("\n"));
  const ruleIds = ids(apiSurfaceFindings(repo));
  assert.ok(ruleIds.includes("det.api.websocket_origin"));
  assert.ok(ruleIds.includes("det.api.websocket_auth"));
  assert.ok(ruleIds.includes("det.api.websocket_limit"));
});

test("credits WebSocket origin, auth, and size limits", () => {
  const repo = tempRepo();
  write(repo, "ws.js", [
    'const { WebSocketServer } = require("ws");',
    "const wss = new WebSocketServer({",
    "  port: 8080,",
    "  maxPayload: 64 * 1024,",
    "  verifyClient: (info, done) => done(allowedOrigins.includes(info.origin)),",
    "});",
    "wss.on(\"connection\", (socket, req) => authenticate(req.headers.authorization));",
    "",
  ].join("\n"));
  assert.deepEqual(apiSurfaceFindings(repo), []);
});

test("detects plaintext and insecure gRPC configuration", () => {
  const repo = tempRepo();
  write(repo, "server.go", [
    "server := grpc.NewServer()",
    "reflection.Register(server)",
    "creds := insecure.NewCredentials()",
    "",
  ].join("\n"));
  const ruleIds = ids(apiSurfaceFindings(repo));
  assert.ok(ruleIds.includes("det.api.grpc_plaintext"));
  assert.ok(ruleIds.includes("det.api.grpc_reflection"));
  assert.ok(ruleIds.includes("det.api.grpc_insecure"));
});
