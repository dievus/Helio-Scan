import test from "node:test";
import assert from "node:assert/strict";

process.env.DATA_DIR = "/tmp/helio-scan-revalidate-intent";
process.env.WORKSPACES_DIR = "/tmp/helio-scan-revalidate-intent-ws";

const { isExplicitRevalidation, isVerificationRequest } = await import("../src/agent/project-agent.js");

test("explicit revalidation is recognized with and without a hyphen", () => {
  assert.equal(isExplicitRevalidation("revalidate FN-26"), true);
  assert.equal(isExplicitRevalidation("re-validate FN-26"), true);
  assert.equal(isExplicitRevalidation("please revalidate finding FN-06"), true);
  assert.equal(isExplicitRevalidation("validate FN-26"), false);
});

test("revalidation is not reduced to a confirm-only request", () => {
  // isVerificationRequest is still true because the word contains "validate",
  // but the agent uses isExplicitRevalidation to keep the revalidate action.
  assert.equal(isVerificationRequest("re-validate FN-26"), true);
  assert.equal(isExplicitRevalidation("re-validate FN-26"), true);
});
