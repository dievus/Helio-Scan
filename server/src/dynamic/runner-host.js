import Docker from "dockerode";
import { config } from "../config.js";

let dockerClient = null;

function docker() {
  if (!dockerClient) dockerClient = new Docker({ socketPath: config.dockerSocket });
  return dockerClient;
}

async function findRunner(service) {
  const containers = await docker().listContainers({
    all: true,
    filters: { label: [`com.docker.compose.service=${service}`] },
  });
  const preferred = containers.find((item) => (item.Names || []).some((name) => name.includes(`helio-scan-${service}-1`)));
  const match = preferred || containers[0];
  if (!match) throw Object.assign(new Error(`No ${service} container was found.`), { status: 404 });
  return docker().getContainer(match.Id);
}

export async function controlRunnerHost(service, action) {
  if (!["android-runner", "web-runner"].includes(service)) {
    throw Object.assign(new Error("Unknown runner service."), { status: 400 });
  }
  if (!["start", "stop", "restart"].includes(action)) {
    throw Object.assign(new Error("Runner action must be start, stop, or restart."), { status: 400 });
  }
  const container = await findRunner(service);
  if (action === "start") {
    const info = await container.inspect();
    if (!info?.State?.Running) await container.start();
  } else if (action === "stop") {
    await container.stop({ t: 5 }).catch((error) => {
      if (!/not running|already stopped/i.test(String(error?.message || error))) throw error;
    });
  } else {
    await container.restart({ t: 5 });
  }
  const info = await container.inspect();
  return {
    service,
    action,
    running: Boolean(info?.State?.Running),
    state: info?.State?.Status || (info?.State?.Running ? "running" : "stopped"),
  };
}

function decodeDockerLogs(buffer) {
  if (!Buffer.isBuffer(buffer)) return String(buffer || "");
  let offset = 0;
  let text = "";
  while (offset + 8 <= buffer.length) {
    const stream = buffer[offset];
    const size = buffer.readUInt32BE(offset + 4);
    if (![0, 1, 2].includes(stream) || size < 0 || offset + 8 + size > buffer.length) break;
    text += buffer.subarray(offset + 8, offset + 8 + size).toString("utf8");
    offset += 8 + size;
  }
  return text || buffer.toString("utf8");
}

export async function runnerHostLogs(service, { tail = 200 } = {}) {
  if (!["android-runner", "web-runner"].includes(service)) {
    throw Object.assign(new Error("Unknown runner service."), { status: 400 });
  }
  const container = await findRunner(service);
  const limit = Math.min(1000, Math.max(20, Number(tail) || 200));
  const buffer = await container.logs({ stdout: true, stderr: true, tail: limit, timestamps: true, follow: false });
  return { service, tail: limit, logs: decodeDockerLogs(buffer) };
}
