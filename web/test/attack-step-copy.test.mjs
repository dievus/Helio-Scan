import test from "node:test";
import assert from "node:assert/strict";

import { attackStepCopyText } from "../src/attack-step-copy.js";

const url = "http://host.docker.internal:8100/api/envelopes";

test("the unauthenticated control copies a request with no Authorization header", async () => {
  const command = await attackStepCopyText({
    kind: "http",
    target: url,
    action: "Request GET http://host.docker.internal:8100/api/envelopes without the captured credential.",
    omit_credential: true,
  });
  assert.equal(command, `curl -sS -i '${url}'`);
  assert.equal(command.includes("Authorization"), false);
});

test("the replay copies the same request with the vault Authorization header", async () => {
  const command = await attackStepCopyText({
    kind: "http",
    target: url,
    action: "Replay the captured GET request and compare the response with the baseline and the reported condition.",
    credential_binding: { source: "vault", id: "vault-jwt" },
  }, async (id) => {
    assert.equal(id, "vault-jwt");
    return { entry: { value: "fixture-token" } };
  });
  assert.equal(command, `curl -sS -i -H 'Authorization: Bearer fixture-token' '${url}'`);
});

test("a replay with no saved binding uses the vault auth token", async () => {
  const command = await attackStepCopyText({
    kind: "http",
    target: url,
    action: "Replay the captured GET request and compare the response with the baseline and the reported condition.",
  }, async (id) => {
    assert.equal(id, "jwt-entry");
    return { entry: { value: "fixture-token" } };
  }, async () => ({
    entries: [
      { id: "document-key", kind: "document_key", label: "Deep local storage — document_key" },
      { id: "probe-token", kind: "token", label: "Injection and OWASP probes — token" },
      { id: "jwt-entry", kind: "jwt", label: "auth token", source: "android-scan", metadata: { module: "auth_token", type: "auth.token" } },
    ],
  }));
  assert.equal(command, `curl -sS -i -H 'Authorization: Bearer fixture-token' '${url}'`);
});

test("a replay with no readable vault credential is not copied as the unauthenticated request", async () => {
  await assert.rejects(() => attackStepCopyText({
    kind: "http",
    target: url,
    action: "Replay the captured GET request.",
    credential_binding: { source: "vault", id: "missing" },
  }, async () => ({ entry: { value: "" } })));
});
