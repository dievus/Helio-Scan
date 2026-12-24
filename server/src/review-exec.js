import fs from "node:fs";
import path from "node:path";

const id = process.argv[2];
if (!id) {
  console.error("[review-exec] missing review id");
  process.exit(2);
}
process.env.REVIEW_ID = id;

let killActiveOpenCodeProcesses = () => {};
let store = null;

async function bootstrapBroker() {
  const base = String(process.env.REVIEW_BROKER_URL || "").trim().replace(/\/+$/, "");
  const token = String(process.env.REVIEW_BROKER_TOKEN || "").trim();
  if (!base || !token) return;
  const response = await fetch(`${base}/v1/reviews/${encodeURIComponent(id)}/bootstrap`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    throw new Error(`Could not load the review broker bootstrap (HTTP ${response.status}).`);
  }
  const bootstrap = await response.json();
  const file = path.join("/tmp", `helioscan-review-bootstrap-${id}.json`);
  fs.writeFileSync(file, `${JSON.stringify(bootstrap)}\n`, { encoding: "utf8", mode: 0o600 });
  process.env.REVIEW_BOOTSTRAP_PATH = file;
}

let stopping = false;

function stop(signal) {
  if (stopping) return;
  stopping = true;
  console.error(`[review-exec] ${id}: ${signal} received; stopping review immediately`);
  try { killActiveOpenCodeProcesses(); } catch { /* ignore */ }
  // The worker already recorded the final state and owns workspace cleanup.
  process.exit(143);
}

process.on("SIGTERM", () => stop("SIGTERM"));
process.on("SIGINT", () => stop("SIGINT"));

try {
  await bootstrapBroker();
  const storeModule = await import("./store.js");
  store = storeModule.store;
  const runnerModule = await import("./review/runner.js");
  const opencodeModule = await import("./review/opencode.js");
  killActiveOpenCodeProcesses = opencodeModule.killActiveOpenCodeProcesses || killActiveOpenCodeProcesses;
  await runnerModule.runReview(id, { store });
  if (typeof store.flush === "function") await store.flush();
  process.exit(0);
} catch (error) {
  try { if (store && typeof store.flush === "function") await store.flush(); } catch { /* ignore */ }
  console.error(`[review-exec] ${id}: ${error?.stack || error}`);
  process.exit(1);
}
