import assert from "node:assert/strict";
import test from "node:test";

import { normalizeNetworkModuleResult } from "../src/dynamic/android-network.js";

function networkModule(observations, extra = {}) {
  return {
    id: "network",
    label: "Network and TLS interception",
    status: "confirmed",
    reason: "Captured 2 requests across 1 host; 1 cleartext; 0 HTTPS requests with authorization headers; 0 URL-embedded secrets; 0 TLS handshake failures.",
    cleartext_count: 1,
    auth_https_count: 0,
    url_secret_count: 0,
    tls_failures: 0,
    observations,
    ...extra,
  };
}

test("connectivity checks cannot confirm the network module", () => {
  const normalized = normalizeNetworkModuleResult(networkModule([
    { url: "http://connectivitycheck.gstatic.com/generate_204", host: "connectivitycheck.gstatic.com", cleartext: true, auth: false },
    { url: "https://connectivitycheck.gstatic.com/generate_204", host: "connectivitycheck.gstatic.com", cleartext: false, auth: false },
  ]));
  assert.equal(normalized.status, "inconclusive");
  assert.equal(normalized.cleartext_count, 0);
  assert.equal(normalized.system_noise_count, 2);
  assert.deepEqual(normalized.observations, []);
  assert.match(normalized.reason, /No application traffic was captured/);
});

test("app traffic is kept while device background traffic is removed", () => {
  const normalized = normalizeNetworkModuleResult(networkModule([
    { url: "http://api.example.test/items", host: "api.example.test", cleartext: true, auth: false },
    { url: "https://api.example.test/secure", host: "api.example.test", cleartext: false, auth: true },
    { url: "https://android.googleapis.com/auth/devicekey", host: "android.googleapis.com", cleartext: false, auth: true },
  ], { auth_https_count: 2 }));
  assert.equal(normalized.status, "confirmed");
  assert.equal(normalized.cleartext_count, 1);
  assert.equal(normalized.auth_https_count, 1);
  assert.equal(normalized.system_noise_count, 1);
  assert.equal(normalized.observations.length, 2);
});

test("HTTPS-only app traffic is not a confirmed exposure", () => {
  const normalized = normalizeNetworkModuleResult(networkModule([
    { url: "https://api.example.test/secure", host: "api.example.test", cleartext: false, auth: true },
    { url: "http://connectivitycheck.gstatic.com/generate_204", host: "connectivitycheck.gstatic.com", cleartext: true, auth: false },
  ], { cleartext_count: 1, auth_https_count: 1 }));
  assert.equal(normalized.status, "not_reproduced");
  assert.equal(normalized.cleartext_count, 0);
  assert.equal(normalized.auth_https_count, 1);
});

test("leaves non-network modules unchanged", () => {
  const module = { id: "components", status: "confirmed", observations: [] };
  assert.equal(normalizeNetworkModuleResult(module), module);
});

test("classifies read-only CMS delivery credentials separately from app session auth", () => {
  const normalized = normalizeNetworkModuleResult(networkModule([
    {
      url: "https://graphql.contentful.com/content/v1/spaces/space/environments/master?access_token=[VAULT:SEC-12]&operation=getAppIcon",
      host: "graphql.contentful.com",
      cleartext: false,
      auth: true,
    },
  ], {
    auth_https_count: 1,
    url_secret_count: 1,
    sensitive: [
      {
        kind: "authorization",
        label: "authorization in request header POST https://graphql.contentful.com/content/v1/spaces/space/environments/master",
        metadata: { host: "graphql.contentful.com", path: "authorization", location: "request header" },
        fingerprint: "authorization:[VAULT:SEC-11]",
      },
      {
        kind: "access-token",
        label: "access_token in URL parameter POST https://graphql.contentful.com/content/v1/spaces/space/environments/master",
        metadata: { host: "graphql.contentful.com", path: "access_token", location: "URL parameter" },
        fingerprint: "access-token:[VAULT:SEC-12]",
      },
      {
        kind: "key",
        label: "key in response body POST https://graphql.contentful.com/content/v1/spaces/space/environments/master",
        metadata: { host: "graphql.contentful.com", path: "data.appIcon.items.0.key", location: "response body" },
        fingerprint: "key:Default",
      },
    ],
  }));
  assert.equal(normalized.auth_https_count, 1);
  assert.equal(normalized.session_auth_https_count, 0);
  assert.equal(normalized.cms_delivery_auth_count, 1);
  assert.equal(normalized.url_secret_count, 1);
  assert.equal(normalized.cms_url_secret_count, 1);
});

test("keeps non-CMS authorization headers as session authentication evidence", () => {
  const normalized = normalizeNetworkModuleResult(networkModule([
    { url: "https://api.example.test/secure", host: "api.example.test", cleartext: false, auth: true },
  ], { auth_https_count: 1 }));
  assert.equal(normalized.session_auth_https_count, 1);
  assert.equal(normalized.cms_delivery_auth_count, 0);
  assert.equal(normalized.cms_url_secret_count, 0);
});
