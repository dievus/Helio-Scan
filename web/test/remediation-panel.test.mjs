import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import RemediationPanel from "../src/RemediationPanel.js";

test("config remediation renders guidance and verification, never a code change", () => {
  const html = renderToStaticMarkup(React.createElement(RemediationPanel, {
    remediation: {
      kind: "config",
      status: "needs_validation",
      summary: "Restrict the deep-link origin allowlist.",
      edits: [],
      commands: ["bundletool dump manifest --bundle <AAB> | grep -i pages.dev"],
    },
  }));
  assert.match(html, /Suggested configuration change/);
  assert.match(html, /Commands to verify/);
  assert.match(html, /No code diff was generated/);
  assert.doesNotMatch(html, /Suggested code change/);
  assert.doesNotMatch(html, />Patch</);
});

test("a validated patch renders the diff as a code change", () => {
  const html = renderToStaticMarkup(React.createElement(RemediationPanel, {
    remediation: {
      kind: "patch",
      status: "validated",
      summary: "Validate the origin.",
      diff: "--- a/x.js\n+++ b/x.js\n",
      commands: ["node test.mjs"],
      tests: ["rejects a foreign origin"],
    },
  }));
  assert.match(html, /Suggested code change/);
  assert.match(html, /Verification commands/);
  assert.match(html, /Patch/);
  assert.doesNotMatch(html, /No code diff was generated/);
});

test("no remediation summary renders nothing", () => {
  assert.equal(renderToStaticMarkup(React.createElement(RemediationPanel, { remediation: null })), "");
});
