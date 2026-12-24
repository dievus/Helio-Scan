import assert from "node:assert/strict";
import test from "node:test";
import { assertRunnerTokens, missingRunnerToken } from "../src/runner-tokens.js";

test("missingRunnerToken ignores empty URLs", () => {
  assert.equal(missingRunnerToken("ANDROID_RUNNER", "", ""), null);
  assert.equal(missingRunnerToken("ANDROID_RUNNER", null, null), null);
});

test("missingRunnerToken passes when token is present", () => {
  assert.equal(missingRunnerToken("WEB_RUNNER", "http://web-runner:8080", "secret"), null);
});

test("missingRunnerToken fails closed when URL is set without a token", () => {
  const message = missingRunnerToken("BROWSER_RUNNER", "http://browser-runner:8080", "  ");
  assert.match(message, /BROWSER_RUNNER_TOKEN is empty/);
});

test("assertRunnerTokens reports every missing runner token", () => {
  const errors = assertRunnerTokens({
    androidRunnerUrl: "http://android-runner:8080",
    androidRunnerToken: "",
    browserRunnerUrl: "http://browser-runner:8080",
    browserRunnerToken: "ok",
    webRunnerUrl: "http://web-runner:8080",
    webRunnerToken: "",
  });
  assert.equal(errors.length, 2);
  assert.match(errors[0], /ANDROID_RUNNER_TOKEN/);
  assert.match(errors[1], /WEB_RUNNER_TOKEN/);
});
