import assert from "node:assert/strict";
import test from "node:test";

import { extractAndroidScanSecrets } from "../src/dynamic/android-secrets.js";
import { parseCredentialToken } from "../src/dynamic/token-context.js";

const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
const payload = Buffer.from(JSON.stringify({
  sub: 1,
  username: "alex",
  role: "adjuster",
  iat: 1700000000,
  exp: 4102444800,
})).toString("base64url");
const jwt = `${header}.${payload}.signature`;

test("decodes account, role, algorithm, and expiry from a JWT", () => {
  const token = parseCredentialToken(jwt);
  assert.equal(token.account, "alex");
  assert.equal(token.role, "adjuster");
  assert.equal(token.algorithm, "HS256");
  assert.equal(token.expires_at, "2100-01-01T00:00:00.000Z");
  assert.equal(token.expired, false);
});

test("decodes Bearer and cookie wrappers", () => {
  assert.equal(parseCredentialToken(`Bearer ${jwt}`).account, "alex");
  assert.equal(parseCredentialToken(`session=${jwt}; theme=dark`).account, "alex");
});

test("leaves opaque tokens without JWT claims", () => {
  assert.equal(parseCredentialToken("SAMPLE-SYNC-7c2e9a1f"), null);
});

test("attaches token context to Vault entries", () => {
  const entries = extractAndroidScanSecrets([{
    id: "logging",
    label: "Insecure logging",
    observations: [{
      type: "logging.log",
      sensitive: true,
      key: "token",
      value: jwt,
    }],
  }]);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].kind, "jwt");
  assert.equal(entries[0].metadata.account, "alex");
  assert.equal(entries[0].metadata.role, "adjuster");
  assert.equal(entries[0].metadata.token.account, "alex");
  assert.equal(entries[0].metadata.expires_at, "2100-01-01T00:00:00.000Z");
});
