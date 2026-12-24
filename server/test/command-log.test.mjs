import test from "node:test";
import assert from "node:assert/strict";
import { commandFinishPresentation } from "../src/review/command-log.js";

test("an audit that exits 0 is not an error", () => {
  const line = commandFinishPresentation({
    kind: "audit",
    command: "osv-scanner scan source .",
    status: "completed",
    exit_code: 0,
    duration_ms: 188,
  });
  assert.equal(line.level, "command");
  assert.equal(line.mark, "↳");
  assert.equal(line.outcome, "completed");
});

test("a failed command stays an error", () => {
  const line = commandFinishPresentation({
    kind: "audit",
    command: "osv-scanner scan source .",
    status: "failed",
    exit_code: 2,
    duration_ms: 188,
  });
  assert.equal(line.level, "error");
  assert.equal(line.mark, "✗");
});
