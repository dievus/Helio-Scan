import test from "node:test";
import assert from "node:assert/strict";
import { publicReview } from "../src/store.js";

test("collapses repeated Android finding logs by title", () => {
  const out = publicReview({
    id: "review-test",
    status: "completed",
    logs: [
      { level: "finding", message: "Android finding [CRITICAL] CR-02 — Client-side authentication bypass" },
      { level: "info", message: "Android scan module starting: Method value tampering." },
      { level: "finding", message: "Android finding [CRITICAL] CR-03 — Client-side authentication bypass" },
      { level: "finding", message: "Android finding [HIGH] HI-14 — Sensitive data written to logs" },
      { level: "finding", message: "Android finding [HIGH] HI-15 — Sensitive data written to logs" },
      { level: "info", message: "keep me" },
    ],
  });

  const androidFindings = out.logs.filter((entry) => entry.level === "finding");
  assert.equal(androidFindings.length, 2);
  assert.equal(androidFindings.filter((entry) => entry.message.includes("Client-side authentication bypass")).length, 1);
  assert.equal(androidFindings.filter((entry) => entry.message.includes("Sensitive data written to logs")).length, 1);
  assert.ok(out.logs.some((entry) => entry.message === "keep me"));
});
