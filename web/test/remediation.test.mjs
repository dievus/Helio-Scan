import test from "node:test";
import assert from "node:assert/strict";
import { hasCodePatch, remediationCommandsHeading, remediationHeading, showsNoPatchNote } from "../src/remediation.js";

test("a config remediation with only a verification command is not a code change", () => {
  const remediation = {
    kind: "config",
    status: "needs_validation",
    summary: "Restrict the deep-link allowlist.",
    edits: [],
    commands: ["bundletool dump manifest --bundle <AAB> | grep -i pages.dev"],
  };
  assert.equal(hasCodePatch(remediation), false);
  assert.equal(remediationHeading(remediation), "Suggested configuration change");
  assert.equal(remediationCommandsHeading(remediation), "Commands to verify");
  assert.equal(showsNoPatchNote(remediation), true);
});

test("a validated patch is the only case labelled a code change", () => {
  const remediation = { kind: "patch", status: "validated", summary: "Validate origin.", diff: "--- a/x\n+++ b/x\n" };
  assert.equal(hasCodePatch(remediation), true);
  assert.equal(remediationHeading(remediation), "Suggested code change");
  assert.equal(remediationCommandsHeading(remediation), "Verification commands");
  assert.equal(showsNoPatchNote(remediation), false);
});

test("manual remediation stays generic guidance", () => {
  const remediation = { kind: "manual", summary: "Rotate the key." };
  assert.equal(remediationHeading(remediation), "Suggested remediation");
  assert.equal(showsNoPatchNote(remediation), true);
});
