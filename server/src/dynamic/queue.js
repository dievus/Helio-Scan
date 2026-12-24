import { config } from "../config.js";
import { getResourceSettings } from "../settings.js";
import { runDynamicVerification } from "../review/verify.js";

export function createDynamicQueue({ store, logger = console }) {
  const pending = [];
  const jobs = new Map();
  let active = 0;

  function enqueue(id, jobConfig) {
    if (!id || jobs.has(id) || pending.includes(id)) return;
    jobs.set(id, {
      config: { ...jobConfig },
      controller: new AbortController(),
    });
    pending.push(id);
    setImmediate(pump);
  }

  function cancel(id) {
    const job = jobs.get(id);
    if (!job) return false;
    job.controller.abort();
    return true;
  }

  async function pump() {
    while (pending.length) {
      const resources = getResourceSettings();
      const dynamicConcurrency = Math.max(1, Math.min(16, Math.trunc(Number(resources.dynamic_concurrency)) || 1));
      if (active >= dynamicConcurrency) break;
      const timeoutMinutes = Math.max(1, Number(resources.dynamic_timeout_minutes) || 20);
      const id = pending.shift();
      const job = jobs.get(id);
      if (!job) continue;
      const review = store.get(id);
      if (!review) {
        jobs.delete(id);
        continue;
      }

      active += 1;
      const timeout = setTimeout(() => {
        const current = store.get(id);
        if (current?.dynamic && ["queued", "running"].includes(current.dynamic.status)) {
          store.update(id, {
            dynamic: {
              ...current.dynamic,
              timed_out: true,
              cancel_requested: true,
              error: `Dynamic verification exceeded the ${Math.round(timeoutMinutes)} minute limit.`,
            },
          });
          store.log(id, "error", "Dynamic verification exceeded the time limit and was cancelled.");
          job.controller.abort();
        }
      }, timeoutMinutes * 60 * 1000);
      timeout.unref?.();

      runDynamicVerification(id, { store, requestConfig: { ...job.config, signal: job.controller.signal } })
        .catch((error) => {
          if (error?.name !== "AbortError") logger.error(`[dynamic] ${id}: ${error?.stack || error}`);
          const current = store.get(id);
          if (current?.dynamic && ["queued", "running"].includes(current.dynamic.status)) {
            store.update(id, {
              dynamic: {
                ...current.dynamic,
                status: "failed",
                completed_at: new Date().toISOString(),
                error: String(error?.message || error).slice(0, 2000),
              },
            });
            store.log(id, "error", `Dynamic verification failed: ${String(error?.message || error).slice(0, 500)}`);
          }
        })
        .finally(() => {
          clearTimeout(timeout);
          active -= 1;
          jobs.delete(id);
          setImmediate(pump);
        });
    }
  }

  const pumpTimer = setInterval(() => {
    if (pending.length) void pump();
  }, 2000);
  pumpTimer.unref?.();

  return {
    enqueue,
    cancel,
    has(id) {
      return jobs.has(id) || pending.includes(id);
    },
    get active() {
      return active;
    },
    get pending() {
      return pending.length;
    },
  };
}
