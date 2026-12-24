import Docker from "dockerode";
import { config } from "./config.js";

let dockerClient = null;

function docker() {
  if (!dockerClient) dockerClient = new Docker({ socketPath: config.dockerSocket });
  return dockerClient;
}

async function removeTerminalContainers(predicate) {
  let removed = 0;
  try {
    const containers = await docker().listContainers({
      all: true,
      filters: { label: ["helioscan.terminal=true"] },
    });
    for (const item of containers) {
      const labels = item.Labels || {};
      if (!predicate(labels, item)) continue;
      try {
        await docker().getContainer(item.Id).remove({ force: true });
        removed += 1;
      } catch { /* best effort; TTL cleanup will retry */ }
    }
  } catch { /* Docker may be unavailable */ }
  return removed;
}

export function removeTerminalContainersForNetworkOwner(owner) {
  const ref = String(owner || "").trim();
  if (!ref) return Promise.resolve(0);
  return removeTerminalContainers((labels) => (
    labels["helioscan.network_owner"] === ref || labels["helioscan.network_owner_name"] === ref
  ));
}

export function removeTerminalContainersForScope(scope, scopeId) {
  const cleanScope = String(scope || "").trim();
  const id = String(scopeId || "").trim();
  if (!cleanScope || !id) return Promise.resolve(0);
  return removeTerminalContainers((labels) => (
    labels["helioscan.scope"] === cleanScope
    && (labels["helioscan.scope_id"] === id || labels[cleanScope === "review" ? "helioscan.review_id" : "helioscan.playground_id"] === id)
  ));
}
