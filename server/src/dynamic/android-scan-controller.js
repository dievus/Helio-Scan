const inFlight = new Set();

export const androidScanQueue = {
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

/**
 * An API restart loses the in-process scan task, but the dedicated emulator
 * keeps running the suite. Leave queued and running scans in place so startup
 * can adopt that suite. Operator pause and cancel are left alone.
 */
export function reconcilePausedScans(store) {
  for (const review of store.list()) {
    const state = review.android_scan;
    if (!state || !["queued", "running"].includes(state.status)) continue;
    if (state.cancel_requested) continue;
    if (state.pause_requested) {
      const modules = (Array.isArray(state.modules) ? state.modules : []).map((module) => (
        module?.status === "running" ? { ...module, status: "queued" } : module
      ));
      store.update(review.id, {
        android_scan: {
          ...state,
          status: "paused",
          modules,
          pause_requested: false,
          restart_requested: false,
          error: null,
        },
      });
      store.log(review.id, "warn", "Android scan paused before the service restarted. Resume to continue.");
      continue;
    }
    store.update(review.id, {
      android_scan: {
        ...state,
        status: state.status,
        pause_requested: false,
        restart_requested: false,
      },
    });
    store.log(review.id, "warn", "Android scan was interrupted by an API restart. Adopting the in-flight suite or resuming on the existing device.");
  }
}