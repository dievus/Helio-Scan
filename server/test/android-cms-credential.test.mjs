import assert from "node:assert/strict";
import test from "node:test";

import { applyAndroidScanResults } from "../src/dynamic/android-suite.js";

function contentfulNetworkModule() {
  return {
    id: "network",
    label: "Network and TLS interception",
    kind: "network",
    status: "confirmed",
    reason: "Captured 2 requests from the app across 1 host; 0 cleartext; 2 HTTPS requests with authorization headers; 1 URL-embedded secret; 0 TLS handshake failures.",
    cleartext_count: 0,
    auth_https_count: 2,
    url_secret_count: 1,
    tls_failures: 0,
    impact: [],
    commands: [],
    observations: [
      {
        method: "POST",
        url: "https://graphql.contentful.com/content/v1/spaces/space/environments/master?access_token=[VAULT:SEC-12]&operation=getAppIcon",
        host: "graphql.contentful.com",
        status: 200,
        cleartext: false,
        auth: true,
      },
      {
        method: "POST",
        url: "https://graphql.contentful.com/content/v1/spaces/space/environments/master?access_token=[VAULT:SEC-12]&operation=getGlobalSettings",
        host: "graphql.contentful.com",
        status: 200,
        cleartext: false,
        auth: true,
      },
    ],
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
  };
}

test("CMS delivery tokens are reported as read-only content exposure, not mobile auth compromise", () => {
  const doc = {
    findings: [{
      id: "LO-01",
      severity: "low",
      category: "security",
      title: "Sensitive value is placed in a URL query",
      impact: "A URL query contains a token or PII.",
      evidence: [{ path: "upload.zip", line_start: 1, line_end: 1, excerpt: "URL query", claim: "Token in URL." }],
      status: "needs_validation",
      severity_original: "medium",
      severity_rule: "medium",
      severity_capped: true,
    }],
  };
  applyAndroidScanResults({
    document: doc,
    modules: [contentfulNetworkModule()],
    target: "android://local-emulator",
  });
  assert.equal(doc.findings.some((item) => /Authorization material is visible/i.test(item.title)), false);
  assert.equal(doc.findings.some((item) => /Network traffic exposes cleartext or URL-embedded secrets/i.test(item.title)), false);
  const cms = doc.findings.find((item) => /Contentful CMS delivery token exposed in client traffic/i.test(item.title));
  assert.ok(cms);
  assert.equal(cms.severity, "low");
  assert.match(cms.impact, /read-only Contentful/i);
  assert.match(cms.impact, /not a user session or mobile-app authentication token/i);
  assert.match(cms.impact, /cannot modify CMS content, access customer accounts/i);
  assert.match(cms.evidence[0].excerpt, /graphql\.contentful\.com/);
  assert.match(cms.evidence[0].excerpt, /\[VAULT:SEC-1[12]\]/);
  const urlFinding = doc.findings.find((item) => /Contentful CMS delivery token is placed in a URL query/i.test(item.title));
  assert.ok(urlFinding);
  assert.equal(urlFinding.severity, "low");
  assert.match(urlFinding.impact, /read-only Contentful CMS delivery token/i);
  assert.match(urlFinding.impact, /not|rather than/i);
});

test("non-CMS authorization and URL-token exposure keeps the generic session/auth findings", () => {
  const doc = { findings: [] };
  applyAndroidScanResults({
    document: doc,
    modules: [{
      id: "network",
      label: "Network and TLS interception",
      kind: "network",
      status: "confirmed",
      reason: "Captured 1 request.",
      cleartext_count: 0,
      auth_https_count: 1,
      url_secret_count: 1,
      tls_failures: 0,
      impact: [],
      commands: [],
      observations: [{
        method: "GET",
        url: "https://api.example.test/items?access_token=[VAULT:SEC-20]",
        host: "api.example.test",
        status: 200,
        cleartext: false,
        auth: true,
      }],
      sensitive: [
        {
          kind: "authorization",
          label: "authorization in request header GET https://api.example.test/items",
          metadata: { host: "api.example.test", path: "authorization", location: "request header" },
          fingerprint: "authorization:[VAULT:SEC-21]",
        },
        {
          kind: "access-token",
          label: "access_token in URL parameter GET https://api.example.test/items",
          metadata: { host: "api.example.test", path: "access_token", location: "URL parameter" },
          fingerprint: "access-token:[VAULT:SEC-20]",
        },
      ],
    }],
    target: "android://local-emulator",
  });
  assert.ok(doc.findings.some((item) => /Network traffic exposes cleartext or URL-embedded secrets/i.test(item.title)));
  assert.ok(doc.findings.some((item) => /Authorization material is visible to a local interception proxy/i.test(item.title)));
  assert.equal(doc.findings.some((item) => /CMS/i.test(item.title)), false);
});
