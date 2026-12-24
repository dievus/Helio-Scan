import assert from "node:assert/strict";
import test from "node:test";
import { reconcilePausedScans } from "../src/dynamic/android-scan-controller.js";
import {
  deviceSessionIsLive,
  leaseIsStaleReview,
  planSuiteAdoption,
  resetIdleRunningModules,
} from "../src/dynamic/android-scan-adopt.js";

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

test("a completed static review keeps its device while the Android scan is live", () => {
  const completed = { status: "completed" };
  assert.equal(leaseIsStaleReview({ ...completed, android_scan: { status: "running" } }), false);
  assert.equal(leaseIsStaleReview({ ...completed, android_scan: { status: "paused" } }), false);
  assert.equal(leaseIsStaleReview({ ...completed, android_scan: { status: "queued" } }), false);
  assert.equal(leaseIsStaleReview({ ...completed, dynamic: { status: "paused" } }), false);
  assert.equal(deviceSessionIsLive({ ...completed, android_scan: { status: "completed" } }), false);
  assert.equal(leaseIsStaleReview(null), true);
  assert.equal(leaseIsStaleReview({ status: "completed" }), true);
});

test("startup reconcile leaves an Android scan running without pause_requested", () => {
  const store = mockStore([
    {
      id: "running",
      android_scan: {
        status: "running",
        pause_requested: false,
        modules: [{ id: "bypass", status: "running" }],
      },
    },
    {
      id: "pausing",
      android_scan: {
        status: "running",
        pause_requested: true,
        modules: [{ id: "bypass", status: "running" }, { id: "login", status: "queued" }],
      },
    },
    {
      id: "queued",
      android_scan: { status: "queued", pause_requested: false, modules: [] },
    },
    {
      id: "done",
      android_scan: { status: "completed", modules: [] },
    },
    {
      id: "operator-paused",
      android_scan: { status: "paused", pause_requested: false, modules: [] },
    },
    {
      id: "cancel",
      android_scan: { status: "running", cancel_requested: true, pause_requested: false },
    },
  ]);
  reconcilePausedScans(store);
  assert.equal(store.get("running").android_scan.status, "running");
  assert.equal(store.get("running").android_scan.pause_requested, false);
  assert.equal(store.get("running").android_scan.modules[0].status, "running");
  assert.equal(store.get("pausing").android_scan.status, "paused");
  assert.equal(store.get("pausing").android_scan.pause_requested, false);
  assert.equal(store.get("pausing").android_scan.modules[0].status, "queued");
  assert.equal(store.get("queued").android_scan.status, "queued");
  assert.equal(store.get("queued").android_scan.pause_requested, false);
  assert.equal(store.get("done").android_scan.status, "completed");
  assert.equal(store.get("operator-paused").android_scan.status, "paused");
  assert.equal(store.get("cancel").android_scan.cancel_requested, true);
  assert.equal(store.get("cancel").android_scan.pause_requested, false);
});

test("a running suite is adopted and does not enqueue a second suite", () => {
  const decision = planSuiteAdoption({
    reviewId: "review-1",
    moduleId: "bypass",
    suiteStatus: {
      reviewId: "review-1",
      status: "running",
      current: { id: "bypass" },
      modules: [{ id: "bypass", status: "running" }],
    },
  });
  assert.equal(decision.action, "adopt");
  const finished = planSuiteAdoption({
    reviewId: "review-1",
    moduleId: "bypass",
    suiteStatus: {
      reviewId: "review-1",
      status: "completed",
      result: { status: "completed", modules: [{ id: "bypass", status: "confirmed" }] },
    },
  });
  assert.equal(finished.action, "adopt");
});

test("an idle runner resumes the module that was left running", () => {
  const decision = planSuiteAdoption({
    reviewId: "review-1",
    moduleId: "bypass",
    suiteStatus: { status: "idle" },
  });
  assert.equal(decision.action, "resume");
  const modules = resetIdleRunningModules([
    { id: "bypass", status: "running" },
    { id: "ssl_pinning", status: "queued" },
    { id: "login", status: "confirmed" },
  ]);
  assert.deepEqual(modules.map((module) => module.status), ["queued", "queued", "confirmed"]);
  assert.equal(planSuiteAdoption({
    reviewId: "review-1",
    moduleId: "bypass",
    suiteStatus: null,
  }).action, "resume");
});
