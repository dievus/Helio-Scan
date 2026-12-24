import assert from "node:assert/strict";
import test from "node:test";

import { buildStepRequest } from "../src/dynamic/http-runner.js";

test("rejects HTTP steps when the verification target is android:// without an HTTP origin", () => {
  const built = buildStepRequest(
    {
      id: "request",
      method: "GET",
      path: "http://host.docker.internal:8099/api/accounts/2",
      headers: {},
      body: null,
      expect: null,
      expect_fixed: null,
      extract: [],
      follow_redirects: false,
    },
    { href: "android://local-emulator", origin: null, basePath: "" },
    {},
    {},
    new Map(),
  );

  assert.match(built.skip, /No HTTP target origin/i);
  assert.equal(built.url, undefined);
});

test("still retargets internal URLs onto an http verification target", () => {
  const built = buildStepRequest(
    {
      id: "request",
      method: "GET",
      path: "http://host.docker.internal:8099/api/accounts/2",
      headers: {},
      body: null,
      expect: null,
      expect_fixed: null,
      extract: [],
      follow_redirects: false,
    },
    {
      href: "http://lab.example:8099",
      origin: "http://lab.example:8099",
      basePath: "",
    },
    {},
    {},
    new Map(),
  );

  assert.equal(built.skip, undefined);
  assert.equal(built.url.href, "http://lab.example:8099/api/accounts/2");
});
