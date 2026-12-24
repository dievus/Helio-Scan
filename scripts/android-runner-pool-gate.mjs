#!/usr/bin/env node
// Verify the per-review runner pool can create a fresh runner container and
// reach health. Run inside the API container.
const reviewId = process.env.POOL_GATE_REVIEW || "runner-pool-gate";
const { ensureReviewRunner, removeReviewRunner } = await import("/app/server/src/dynamic/android-runner-pool.js");

let runner = null;
try {
  console.log(`[pool] creating ${reviewId}`);
  runner = await ensureReviewRunner({ reviewId, mode: process.env.POOL_GATE_MODE || "emulator", apiLevel: Number(process.env.POOL_GATE_API || 34) });
  if (!runner) throw new Error("ensureReviewRunner returned no runner");
  const response = await fetch(`http://${runner.containerName}:8080/health`, {
    headers: runner.token ? { Authorization: `Bearer ${runner.token}` } : {},
    signal: AbortSignal.timeout(10000),
  });
  const health = await response.json().catch(() => ({}));
  console.log(JSON.stringify({ container: runner.containerName, status: response.status, ready: health.ready, booting: health.booting, mode: health.mode, api_level: health.api_level, detail: health.detail }, null, 2));
  if (!response.ok) throw new Error(`health returned HTTP ${response.status}`);
  console.log("[pool] gate passed");
} finally {
  if (runner) await removeReviewRunner(reviewId).catch(() => null);
}
