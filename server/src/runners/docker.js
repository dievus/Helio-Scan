import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Docker from "dockerode";
import { config, reviewDir, workspaceDir } from "../config.js";
import { getResourceSettings } from "../settings.js";
import { issueReviewCapability, reviewBrokerPublicUrl, startReviewBroker } from "../review-broker.js";
import { highlightVaultMarkersAnsi } from "../present/vault-marker.js";

let client = null;
let selfInfo = null;

// The scan container never receives database credentials, the Vault master
// key, or LLM provider keys. Store, Vault, library, and model calls go through
// the per-review broker capability minted by the worker.
const SCAN_ENV_KEYS = [
  "DATA_DIR",
  "WORKSPACES_DIR",
  "REVIEW_KIT_DIR",
  "LLM_PROVIDER",
  "LLM_TIMEOUT_MS",
  "REVIEW_MODE",
  "REVIEW_MODEL",
  "REVIEW_AGENT",
  "OPENCODE_BIN",
  "OPENCODE_TIMEOUT_MS",
  "XAI_MODEL",
  "OPENAI_MODEL",
  "OLLAMA_MODEL",
  "OLLAMA_NUM_CTX",
  "OLLAMA_PROMPT_RESERVE_TOKENS",
  "OLLAMA_TIMEOUT_MS",
  "OLLAMA_AGENT_LOOP",
  "AGENT_MAX_STEPS",
  "AGENT_MAX_READ_BYTES",
  "AGENT_MAX_GREP_RESULTS",
  "LLM_MAX_FILES",
  "LLM_MAX_BYTES",
  "ENRICH_REPAIR",
  "ENRICH_REPAIR_MAX",
  "ENRICH_TIMEOUT_MS",
  "APK_TIMEOUT_MS",
  "APK_PYTHON_BIN",
  "BUNDLETOOL_JAR",
  "JAVA_BIN",
  "JADX_BIN",
  "APKTOOL_BIN",
  "APK_DECODE_TIMEOUT_MS",
  "APK_DECODE_STALL_MS",
  "APK_REVIEW_DECODE_TIMEOUT_MS",
  "APK_DECODE_XMX",
  "APK_JADX_THREADS",
  "APK_SCAN_CPUS",
  "APK_SCAN_MEMORY_BYTES",
  "ANDROID_COLLABORATOR_PORT",
  "OPENGREP_ENABLED",
  "OPENGREP_CONFIG",
  "OPENGREP_TIMEOUT_MS",
  "OPENGREP_JOBS",
  "OPENGREP_MAX_FINDINGS",
  "APK_SAST_DECOMPILE",
  "DISPOSITION_TIMEOUT_MS",
  "DISPOSITION_TOOL_BUDGET",
];

export { SCAN_ENV_KEYS };

export function assertScanContainerIsolation({ binds = [], scanNetwork = "" } = {}) {
  if ((Array.isArray(binds) ? binds : []).some((bind) => /(?:^|\/)docker\.sock(?:$|:)/i.test(String(bind)))) {
    throw new Error("Refusing to launch a review container with the host Docker socket mounted.");
  }
  const network = String(scanNetwork || "").trim().toLowerCase();
  if (!network) throw new Error("scan_network must be an isolated user-defined network.");
  if (["host", "bridge", "none", "default"].includes(network) || network.endsWith("_default") || network.startsWith("container:")) {
    throw new Error("scan_network must be an isolated user-defined network, not host, bridge, none, default, or another container namespace.");
  }
  const control = ["api", "web", "worker", "postgres", "android-runner", "browser-runner"];
  if (control.some((name) => network === name || network === `helio-scan_${name}`)) {
    throw new Error("scan_network cannot be the control-plane service network.");
  }
}

const OPENCODE_DIRS = [
  "/home/node/.local/share/opencode",
  "/home/node/.local/state/opencode",
  "/home/node/.config/opencode",
  "/home/node/.cache",
];

export function dockerRunnerEnabled() {
  return config.reviewRunner === "docker";
}

export async function dockerHostCapacity() {
  try {
    const info = await docker().info();
    return {
      cpus: Number(info?.NCPU) || null,
      memory_mb: Number(info?.MemTotal) ? Math.round(Number(info.MemTotal) / (1024 * 1024)) : null,
    };
  } catch {
    return null;
  }
}

function docker() {
  if (!client) client = new Docker({ socketPath: config.dockerSocket });
  return client;
}

async function inspectSelf() {
  if (selfInfo) return selfInfo;
  const info = await docker().getContainer(os.hostname()).inspect();
  const mounts = new Map((info.Mounts || []).map((mount) => [mount.Destination, mount]));
  const networks = Object.keys(info.NetworkSettings?.Networks || {});
  const secretMount = [...mounts.values()].find((mount) => mount.Destination === "/run/secrets/opencode-auth.json")
    || [...mounts.values()].find((mount) => String(mount.Destination || "").startsWith("/run/secrets/"));
  const sharedOpencode = OPENCODE_DIRS.map((destination) => mounts.get(destination)).filter(Boolean);

  selfInfo = {
    mounts,
    network: config.scanNetwork || networks[0] || "bridge",
    secretMount: secretMount || null,
    sharedOpencode,
    dataMount: mounts.get("/app/data") || null,
    workspaceMount: mounts.get("/app/workspaces") || null,
  };
  return selfInfo;
}

function mountBind(mount, readOnly = false) {
  const source = mount.Name || mount.Source;
  if (!source) return null;
  return `${source}:${mount.Destination}${readOnly || mount.RW === false ? ":ro" : ""}`;
}

function scanEnvironment(self, resources = null) {
  const env = {
    NODE_ENV: "production",
    HOME: "/home/node",
    TMPDIR: "/tmp",
    NO_COLOR: "1",
    FORCE_COLOR: "0",
    TERM: "dumb",
  };
  for (const key of SCAN_ENV_KEYS) {
    if (process.env[key] != null) env[key] = process.env[key];
  }
  if (resources) {
    env.APK_SCAN_CPUS = String(resources.apk_scan_cpus);
    env.APK_SCAN_MEMORY_BYTES = String(Math.round(resources.apk_scan_memory_mb * 1024 * 1024));
  }
  // With shared state the scan container already has the refreshed account.
  // Never re-import the static secret over it.
  env.SKIP_OPENCODE_IMPORT = "true";
  return Object.entries(env).map(([key, value]) => `${key}=${value}`);
}

function scopedHostPath(mount, ...parts) {
  const source = String(mount?.Source || "").replace(/\\/g, "/").replace(/\/+$/, "");
  if (!source || !source.startsWith("/")) {
    throw new Error("The orchestrator could not resolve a host path for per-review scratch storage.");
  }
  return path.posix.join(source, ...parts);
}

export async function launchReviewContainer({ reviewId, workerId, androidPackage = false }) {
  if (!/^[A-Za-z0-9_-]+$/.test(String(reviewId || ""))) {
    throw new Error("Invalid review id for scan container.");
  }
  const self = await inspectSelf();
  if (!self.dataMount || !self.workspaceMount) {
    throw new Error("The orchestrator cannot find its /app/data and /app/workspaces mounts. Run the worker with the shared volumes mounted.");
  }

  await startReviewBroker();
  const capability = issueReviewCapability(reviewId);
  fs.mkdirSync(reviewDir(reviewId), { recursive: true });
  fs.mkdirSync(workspaceDir(reviewId), { recursive: true });

  // Mount only this review's data directory and workspace. The rest of the
  // shared data/workspace volumes (other reviews, uploads, caches) and the
  // shared OpenCode auth state are not visible inside the scan container.
  const reviewSource = scopedHostPath(self.dataMount, "reviews", reviewId);
  const workspaceSource = scopedHostPath(self.workspaceMount, reviewId);
  const binds = [
    `${reviewSource}:/app/data/reviews/${reviewId}`,
    `${workspaceSource}:/app/workspaces/${reviewId}`,
  ];
  const resources = getResourceSettings();
  const scanMemory = Math.round((androidPackage ? resources.apk_scan_memory_mb : resources.scan_memory_mb) * 1024 * 1024);
  const scanCpus = androidPackage ? resources.apk_scan_cpus : resources.scan_cpus;
  const scanNetwork = String(resources.scan_network || "").trim()
    || String(config.scanNetwork || "").trim()
    || self.network;
  const tmpfs = {
    "/tmp": `rw,size=${androidPackage ? "1g" : "512m"}`,
    // Scratch root for per-review tooling (for example opengrep's extracted
    // binary). The review itself is bind-mounted below this directory.
    "/app/data": "rw,exec,size=1g,uid=1000,gid=1000,mode=0700",
    "/app/workspaces": "rw,size=64m,uid=1000,gid=1000,mode=0700",
  };
  // OpenCode state is ephemeral and per-review. No shared state volume and no
  // static auth secret are mounted into the scan container.
  for (const dir of OPENCODE_DIRS) tmpfs[dir] = "rw,size=256m,uid=1000,gid=1000,mode=0700";

  assertScanContainerIsolation({ binds, scanNetwork });
  const name = `helio-scan-review-${reviewId}`;
  try {
    await docker().getContainer(name).remove({ force: true });
  } catch {
    // No stale container.
  }

  const container = await docker().createContainer({
    Image: config.scanImage,
    name,
    Cmd: ["node", "src/review-exec.js", reviewId],
    Env: [
      ...scanEnvironment(self, resources),
      `REVIEW_BROKER_URL=${reviewBrokerPublicUrl()}`,
      `REVIEW_BROKER_TOKEN=${capability.token}`,
      "DATA_DIR=/app/data",
      "WORKSPACES_DIR=/app/workspaces",
    ],
    Labels: {
      "helioscan.managed": "true",
      "helioscan.review_id": reviewId,
      "helioscan.worker_id": workerId,
      "helioscan.created_at": new Date().toISOString(),
    },
    HostConfig: {
      Binds: binds,
      NetworkMode: scanNetwork,
      Memory: scanMemory,
      NanoCpus: Math.round(scanCpus * 1e9),
      PidsLimit: resources.scan_pids,
      ReadonlyRootfs: true,
      Tmpfs: tmpfs,
      CapDrop: ["ALL"],
      SecurityOpt: ["no-new-privileges"],
      AutoRemove: false,
    },
  });
  await container.start();
  return { container, name, network: scanNetwork };
}

export function streamContainerLogs(container, prefix = "") {
  container.logs({ follow: true, stdout: true, stderr: true, timestamps: false }, (error, stream) => {
    if (error || !stream) return;
    const forward = (target, lineBuffer) => ({
      write(chunk) {
        lineBuffer.buffer += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
        const parts = lineBuffer.buffer.split(/\r?\n/);
        lineBuffer.buffer = parts.pop() || "";
        for (const line of parts) {
          const text = line.includes("[VAULT:") ? highlightVaultMarkersAnsi(line, { tty: Boolean(target.isTTY) }) : line;
          target.write(`${text}\n`);
        }
        return true;
      },
      end() {
        if (lineBuffer.buffer) {
          const text = lineBuffer.buffer.includes("[VAULT:")
            ? highlightVaultMarkersAnsi(lineBuffer.buffer, { tty: Boolean(target.isTTY) })
            : lineBuffer.buffer;
          target.write(text);
          lineBuffer.buffer = "";
        }
      },
    });
    docker().modem.demuxStream(stream, forward(process.stdout, { buffer: "" }), forward(process.stderr, { buffer: "" }));
    stream.on("error", () => { /* container already gone */ });
  });
}

export async function stopContainer(container, { signal = "SIGTERM", graceSeconds = 2 } = {}) {
  if (!container) return;
  try {
    if (signal === "SIGKILL") {
      await container.kill({ signal: "SIGKILL" });
    } else {
      // Send SIGTERM immediately instead of waiting for Docker's stop grace
      // period. The orchestrator escalates to SIGKILL after a short delay.
      await container.kill({ signal: "SIGTERM" });
    }
  } catch (error) {
    if (![304, 404, 409].includes(error?.statusCode)) {
      // The container may already be gone; cleanup below handles it.
    }
  }
}

export async function removeContainer(container) {
  if (!container) return;
  try { await container.remove({ force: true }); } catch { /* ignore */ }
}

export async function listManagedContainers() {
  return docker().listContainers({
    all: true,
    filters: { label: ["helioscan.managed=true"] },
  });
}

export function getContainer(id) {
  return docker().getContainer(id);
}

export async function pingDocker() {
  await docker().ping();
}
