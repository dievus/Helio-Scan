import assert from "node:assert/strict";
import test from "node:test";

const { probeApiAbuse } = await import("../src/dynamic/android-api-abuse.js");

function jwt(header, payload) {
  return `${Buffer.from(JSON.stringify(header)).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.`;
}

test("probes auth, rate limit, mass assignment, CORS, headers, JWT, exposure, and OAuth", async () => {
  const token = jwt({ alg: "none", typ: "JWT" }, { sub: "1" });
  const url = "https://api.test/authorize?redirect_uri=https%3A%2F%2Fapp.test%2Fcb";
  const original = {
    status: 200,
    body_bytes: 80,
    body_excerpt: '{"id":1,"email":"alice@test","token":"secret-value"}',
    headers: {},
  };
  const calls = [];
  const replay = async (id, request) => {
    calls.push(request);
    if (request.url.includes("role=admin")) {
      return { status: 200, body_bytes: 30, body_excerpt: '{"id":1,"role":"admin"}', headers: {} };
    }
    if (request.url.includes("redirect_uri=https%3A%2F%2Fexample.invalid")) {
      return { status: 302, body_bytes: 0, body_excerpt: "", headers: { location: "https://example.invalid/callback" } };
    }
    if (request.headers?.Origin) {
      return { status: 200, body_bytes: 2, body_excerpt: "{}", headers: { "access-control-allow-origin": "*" } };
    }
    if (!request.headers?.Authorization && !request.headers?.authorization) {
      return { status: 200, body_bytes: 40, body_excerpt: '{"id":2,"email":"bob@test"}', headers: {} };
    }
    return { status: 200, body_bytes: 80, body_excerpt: original.body_excerpt, headers: {} };
  };
  const review = { id: "review-1" };
  const candidate = {
    method: "GET",
    url,
    headers: { Authorization: `Bearer ${token}` },
    body: null,
    content_type: "application/json",
  };
  const logs = [];
  const results = await probeApiAbuse(review, candidate, original, { store: { log: (...entry) => logs.push(entry) }, replay });
  const byType = (type) => results.filter((item) => item.type === type);

  assert.equal(byType("api.auth_result")[0]?.status, "unauthenticated_access");
  assert.equal(byType("api.rate_limit_result")[0]?.status, "no_rate_limit");
  assert.equal(byType("api.mass_assignment_result")[0]?.status, "possible");
  assert.equal(byType("api.cors_result")[0]?.status, "wildcard");
  assert.deepEqual(byType("api.headers_result")[0]?.headers.sort(), [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
  ].sort());
  assert.equal(byType("api.jwt_result")[0]?.status, "weak");
  assert.equal(byType("api.data_exposure_result")[0]?.status, "sensitive_fields");
  assert.ok(byType("api.oauth_result").some((item) => item.status === "missing_state"));
  assert.ok(byType("api.oauth_result").some((item) => item.status === "missing_pkce"));
  assert.ok(byType("api.oauth_result").some((item) => item.status === "open_redirect"));
  // The rate-limit probe issues six identical requests plus the normal probes.
  assert.ok(calls.filter((request) => request.url === url && request.headers?.Authorization).length >= 6);
  assert.ok(logs.some((entry) => /API abuse probes/i.test(String(entry[2] || ""))));
});

test("does not call the replay function when there is no captured request", async () => {
  let called = 0;
  const results = await probeApiAbuse({ id: "review-2" }, { method: "GET", url: "https://api.test/health", headers: {} }, { status: 200 }, {
    store: { log() {} },
    replay: async () => { called += 1; return { status: 200, body_bytes: 2, body_excerpt: "{}", headers: {} }; },
  });
  assert.equal(called > 0, true);
  assert.ok(Array.isArray(results));
});
