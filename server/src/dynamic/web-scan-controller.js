import { reconcileInterruptedScanRuns } from "./scan-queue-reconcile.js";

const inFlight = new Set();

export const webScanQueue = {
  add(reviewId) {
    inFlight.add(reviewId);
  },
  delete(reviewId) {
    inFlight.delete(reviewId);
  },
  has(reviewId) {
    return inFlight.has(reviewId);
  },
};

export function reconcilePausedScans(store) {
  reconcileInterruptedScanRuns(store, "web_scan", "Web scan");
}