import assert from "node:assert/strict";
import test from "node:test";
import { reconcileInterruptedScanRuns } from "../src/dynamic/scan-queue-reconcile.js";

function mockStore(reviews) {
  const byId = new Map(reviews.map((review) => [review.id, { ...review }]));
  const logs = [];
  return {
    list: () => [...byId.values()],
    get: (id) => byId.get(id),
    update: (id, patch) => {
      const current = byId.get(id);
      byId.set(id, { ...current, ...patch });
      return byId.get(id);
    },
    log: (id, level, message) => logs.push({ id, level, message }),
    logs,
  };
}

test("reconcileInterruptedScanRuns pauses queued running and paused scans", () => {
  const store = mockStore([
    { id: "a", android_scan: { status: "running", modules: [] } },
    { id: "b", android_scan: { status: "completed", modules: [] } },
    { id: "c", android_scan: { status: "queued" } },
  ]);
  reconcileInterruptedScanRuns(store, "android_scan", "Android scan");
  assert.equal(store.get("a").android_scan.status, "paused");
  assert.match(store.get("a").android_scan.error, /API restart/);
  assert.equal(store.get("b").android_scan.status, "completed");
  assert.equal(store.get("c").android_scan.status, "paused");
  assert.ok(store.logs.some((entry) => entry.id === "a" && /interrupted/.test(entry.message)));
});
