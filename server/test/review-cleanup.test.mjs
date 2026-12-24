import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const { safeRemoveDir } = await import("../src/review/cleanup.js");

test("removes a review directory tree", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-cleanup-"));
  const nested = path.join(root, "android-evidence");
  fs.mkdirSync(nested);
  fs.writeFileSync(path.join(nested, "backup.ab"), "evidence");
  assert.equal(safeRemoveDir(root), true);
  assert.equal(fs.existsSync(root), false);
});

test("a permission failure is reported without throwing", () => {
  const calls = [];
  const result = safeRemoveDir("/app/data/reviews/example", {
    remove(target, options) {
      calls.push({ target, options });
      const error = new Error("EACCES: permission denied, unlink 'backup.ab'");
      error.code = "EACCES";
      throw error;
    },
  });
  assert.equal(result, false);
  assert.deepEqual(calls, [{ target: "/app/data/reviews/example", options: { recursive: true, force: true } }]);
});

test("a missing path is a harmless success", () => {
  const root = path.join(os.tmpdir(), `helio-cleanup-missing-${process.pid}-${Date.now()}`);
  assert.equal(safeRemoveDir(root), true);
});
