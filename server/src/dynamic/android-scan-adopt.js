const LIVE_SESSION = new Set(["queued", "running", "paused"]);

/**
 * A completed static review still owns its emulator while an Android scan or
 * dynamic verification is queued, running, or paused.
 */
export function deviceSessionIsLive(review) {
  if (!review) return false;
  if (LIVE_SESSION.has(review.status)) return true;
  if (LIVE_SESSION.has(review.android_scan?.status)) return true;
  if (LIVE_SESSION.has(review.dynamic?.status)) return true;
  return false;
}

export function leaseIsStaleReview(review) {
  return !deviceSessionIsLive(review);
}

function suiteModuleIds(suiteStatus) {
  const ids = new Set();
  const currentId = suiteStatus?.current?.id;
  if (currentId) ids.add(String(currentId));
  for (const item of suiteStatus?.modules || []) {
    if (item?.id) ids.add(String(item.id));
  }
  for (const item of suiteStatus?.result?.modules || []) {
    if (item?.id) ids.add(String(item.id));
  }
  return ids;
}

/**
 * Decide whether an API restart should wait for the suite already running on
 * the review's emulator, or resume by starting the module again.
 * "adopt" must not POST /suite. "resume" resets a module left at running.
 */
export function planSuiteAdoption({ reviewId, moduleId, suiteStatus }) {
  const status = String(suiteStatus?.status || "idle");
  if (!suiteStatus || status === "idle") return { action: "resume" };
  const sameReview = !suiteStatus.reviewId || String(suiteStatus.reviewId) === String(reviewId || "");
  if (!sameReview) return { action: "resume" };
  const ids = suiteModuleIds(suiteStatus);
  const moduleMatches = !moduleId || ids.size === 0 || ids.has(String(moduleId));
  if (!moduleMatches) return { action: "resume" };
  if (status === "running" || suiteStatus.result) return { action: "adopt" };
  return { action: "resume" };
}

export function resetIdleRunningModules(modules) {
  return (Array.isArray(modules) ? modules : []).map((module) => (
    module?.status === "running" ? { ...module, status: "queued" } : module
  ));
}
