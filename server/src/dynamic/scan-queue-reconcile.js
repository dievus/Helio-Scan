import { archiveRun } from "../review/run-history.js";

/**
 * In-process scan tasks are lost on API restart. Mark interrupted runs paused
 * and archive them so operators can resume.
 */
export function reconcileInterruptedScanRuns(store, scanField, label) {
  for (const review of store.list()) {
    const state = review[scanField];
    if (!state || !["queued", "running", "paused"].includes(state.status)) continue;
    const interrupted = {
      ...state,
      status: "paused",
      cancel_requested: false,
      pause_requested: true,
      restart_requested: false,
      error: `${label} was interrupted by an API restart. Resume to continue from the completed modules.`,
    };
    store.update(review.id, { [scanField]: interrupted });
    store.log(review.id, "warn", `${label} interrupted by an API restart. Run marked paused; resume to continue.`);
    try {
      archiveRun({ store, review: store.get(review.id), type: scanField });
    } catch (error) {
      store.log(review.id, "warn", `Could not archive the interrupted ${label}: ${String(error?.message || error).slice(0, 300)}`);
    }
  }
}

/**
 * Dynamic verification used to be marked failed on API restart. Align with
 * Android/web scans: pause so the operator can resume from stored evidence.
 */
export function reconcileInterruptedDynamicVerify(store) {
  for (const review of store.list()) {
    const state = review.dynamic;
    if (!state || !["queued", "running"].includes(state.status)) continue;
    const interrupted = {
      ...state,
      status: "paused",
      cancel_requested: false,
      pause_requested: true,
      restart_requested: false,
      error: "Dynamic verification was interrupted by an API restart. Resume or start verification again.",
      completed_at: undefined,
    };
    store.update(review.id, { dynamic: interrupted });
    store.log(review.id, "warn", "API restarted during dynamic verification. Run marked paused; resume to continue.");
    try {
      archiveRun({ store, review: store.get(review.id), type: "dynamic" });
    } catch (error) {
      store.log(review.id, "warn", `Could not archive the interrupted dynamic verification: ${String(error?.message || error).slice(0, 300)}`);
    }
  }
}