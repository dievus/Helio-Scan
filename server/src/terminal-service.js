import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Docker from "dockerode";
import { WebSocketServer } from "ws";
import { config } from "./config.js";
import { currentUser } from "./auth.js";
import { store } from "./store.js";
import { canManageReview } from "./routes/reviews/route-helpers.js";
import { canAccessSession, getPlaygroundSession } from "./playground/manager.js";
import { reviewRunnerTarget } from "./dynamic/android-runner-pool.js";
import { recordAudit } from "./accounts.js";
import { runTerminalSlashCommand } from "./terminal-commands.js";

const MAX_INPUT_BYTES = 200000;
const BUFFER_BYTES = 512 * 1024;
const SESSION_TTL_MS = Math.max(60000, Number(process.env.TERMINAL_SESSION_TTL_MS || 4 * 60 * 60 * 1000));
const sessions = new Map();
const sessionsByCommandToken = new Map();
let dockerClient = null;
let selfInfoPromise = null;
let cleanupStarted = false;

function docker() {
  if (!dockerClient) dockerClient = new Docker({ socketPath: config.dockerSocket });
  return dockerClient;
}

function runId(value) {
  return crypto.createHash("sha1").update(String(value || "")).digest("hex").slice(0, 10);
}

function terminalContainerName(scope, scopeId, userId) {
  return `helio-scan-terminal-${scope}-${runId(`${scope}:${scopeId}:${userId}`)}`;
}

async function inspectSelf() {
  if (!selfInfoPromise) {
    selfInfoPromise = (async () => {
      const info = await docker().getContainer(os.hostname()).inspect();
      const mounts = new Map((info.Mounts || []).map((mount) => [mount.Destination, mount]));
      const networks = Object.keys(info.NetworkSettings?.Networks || {});
      const dataMount = mounts.get("/app/data") || null;
      const network = config.playgroundNetwork || config.scanNetwork || networks.find((name) => /playground/.test(name)) || networks[0] || "bridge";
      return { dataMount, network, containerId: info.Id };
    })().catch((error) => {
      selfInfoPromise = null;
      throw error;
    });
  }
  return selfInfoPromise;
}

function publicSession(session) {
  return { id: session.id, cwd: session.cwd, scope: session.scope, scope_id: session.scopeId, cols: session.cols, rows: session.rows, alive: session.alive };
}

function broadcast(session, payload) {
  for (const listener of [...session.listeners]) {
    try { listener(payload); } catch { /* ignore disconnected listener */ }
  }
}

function pushOutput(session, chunk) {
  const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk || ""));
  if (!buffer.length) return;
  session.lastActivity = Date.now();
  session.buffer.push(buffer);
  session.bufferBytes += buffer.length;
  while (session.bufferBytes > BUFFER_BYTES && session.buffer.length > 1) {
    const removed = session.buffer.shift();
    session.bufferBytes -= removed.length;
  }
  broadcast(session, { type: "output", data: buffer.toString("base64") });
}

function finalizeSession(session, { code = 0, removeContainer = null, eventType = "exit", notify = true } = {}) {
  if (!session) return Promise.resolve();
  const wasAlive = session.alive;
  session.alive = false;
  session.exitCode = code;
  sessions.delete(session.key);
  if (session.commandToken) {
    sessionsByCommandToken.delete(session.commandToken);
    session.commandToken = "";
  }
  const shouldRemove = removeContainer == null ? session.removeOnClose : removeContainer;
  try { session.stream.write("exit\r"); } catch { /* ignore */ }
  try { session.stream.end(); } catch { /* ignore */ }
  session.removal = shouldRemove && session.container
    ? session.container.remove({ force: true }).catch(() => null)
    : Promise.resolve();
  if (notify && wasAlive) broadcast(session, { type: eventType, code });
  setTimeout(() => session.listeners.clear(), 5000).unref?.();
  return session.removal;
}

function bufferFromSession(session) {
  return session.buffer;
}

function attachListener(session, listener) {
  session.listeners.add(listener);
  listener({ type: "ready", session_id: session.id, cwd: session.cwd, alive: session.alive, cols: session.cols, rows: session.rows });
  for (const chunk of bufferFromSession(session)) {
    listener({ type: "output", data: chunk.toString("base64") });
  }
  if (!session.alive) {
    listener({ type: "exit", code: session.exitCode ?? 0 });
    session.listeners.delete(listener);
  }
  return () => session.listeners.delete(listener);
}

async function startExec(container, { cmd, workingDir, env, cols, rows }) {
  const exec = await container.exec({
    Cmd: cmd,
    AttachStdin: true,
    AttachStdout: true,
    AttachStderr: true,
    Tty: true,
    WorkingDir: workingDir,
    Env: Object.entries(env || {}).filter(([, value]) => value != null && value !== "").map(([key, value]) => `${key}=${value}`),
    User: "root",
  });
  const stream = await new Promise((resolve, reject) => {
    exec.start({ hijack: true, stdin: true, Tty: true }, (error, output) => (error ? reject(error) : resolve(output)));
  });
  try { await exec.resize({ h: Math.max(5, Math.min(200, Number(rows) || 32)), w: Math.max(20, Math.min(500, Number(cols) || 120)) }); } catch { /* resize is best effort */ }
  return { exec, stream };
}

async function removeContainerIfPresent(name) {
  const existing = await docker().getContainer(name).inspect().catch(() => null);
  if (existing) await docker().getContainer(name).remove({ force: true }).catch(() => null);
}

async function findSharedRunnerContainer(hostname) {
  const host = String(hostname || "").trim();
  if (!host) return null;
  try {
    const items = await docker().listContainers({ all: true });
    for (const item of items) {
      const labels = item.Labels || {};
      const names = (item.Names || []).map((name) => String(name).replace(/^\//, ""));
      const matchingName = names.some((name) => name === host || name.includes(host));
      const matchingService = labels["com.docker.compose.service"] === host;
      if (!matchingName && !matchingService) continue;
      const info = await docker().getContainer(item.Id).inspect().catch(() => null);
      if (info?.State?.Running) return info;
    }
  } catch { /* fall back to the API network */ }
  return null;
}

async function createTerminalContainer({
  scope, scopeId, userId, reviewId = null, playgroundId = null,
  image, containerName, binds, workingDir, networkMode, networkOwner = null, networkOwnerName = null,
  extraHosts = [], env, cols, rows,
}) {
  await removeContainerIfPresent(containerName);
  const labels = {
    "helioscan.managed": "true",
    "helioscan.terminal": "true",
    "helioscan.user_id": userId,
    ...(reviewId ? { "helioscan.review_id": reviewId, "helioscan.scope": "review", "helioscan.scope_id": reviewId } : {}),
    ...(playgroundId ? { "helioscan.playground_id": playgroundId, "helioscan.scope": "playground", "helioscan.scope_id": playgroundId } : {}),
    ...(networkOwner ? {
      "helioscan.network_owner": networkOwner,
      ...(networkOwnerName ? { "helioscan.network_owner_name": networkOwnerName } : {}),
    } : {}),
  };
  const hostConfig = {
    Binds: binds,
    NetworkMode: networkMode,
    AutoRemove: false,
    SecurityOpt: ["no-new-privileges"],
  };
  if (!String(networkMode || "").startsWith("container:")) {
    hostConfig.ExtraHosts = ["host.docker.internal:host-gateway", ...extraHosts];
  }
  const container = await docker().createContainer({
    Image: image,
    name: containerName,
    Entrypoint: ["/bin/bash", "-c"],
    Cmd: ["trap 'exit 0' TERM INT; while true; do sleep 3600; done"],
    WorkingDir: workingDir,
    User: "root",
    Env: ["TERM=xterm-256color", "COLORTERM=truecolor", "LANG=C.UTF-8"],
    Labels: labels,
    HostConfig: hostConfig,
  });
  try {
    await container.start();
    const started = await startExec(container, { cmd: ["/bin/bash", "--rcfile", "/etc/helioscan-terminal.bash", "-i"], workingDir, env, cols, rows });
    return { container, removeOnClose: true, cwd: workingDir, exec: started.exec, stream: started.stream };
  } catch (error) {
    await container.remove({ force: true }).catch(() => null);
    throw error;
  }
}

async function createReviewSession({ scopeId, userId, cols, rows, review, commandToken }) {
  const self = await inspectSelf();
  if (!self.dataMount?.Source) throw Object.assign(new Error("The API cannot locate its review data volume."), { status: 503 });
  const reviewRoot = path.join(config.dataDir, "reviews", review.id);
  if (!fs.existsSync(reviewRoot)) throw Object.assign(new Error("The review data is no longer available."), { status: 404 });
  const hostReview = path.join(self.dataMount.Source, "reviews", review.id);
  let networkMode = self.network || "bridge";
  let networkOwner = null;
  let networkOwnerName = null;
  const runner = await reviewRunnerTarget(review.id, { create: false }).catch(() => null);
  if (runner?.runner?.containerName || runner?.containerName) {
    const runnerName = runner.runner?.containerName || runner.containerName;
    const runnerInfo = await docker().getContainer(runnerName).inspect().catch(() => null);
    if (runnerInfo?.State?.Running) {
      networkMode = `container:${runnerInfo.Id}`;
      networkOwner = runnerInfo.Id;
      networkOwnerName = runnerName;
    }
  }
  const packageName = review?.apk?.package || review?.partial?.apk?.package || "";
  const env = {
    HELIOSCAN_SCOPE: "review",
    HELIOSCAN_SCOPE_ID: review.id,
    REVIEW_ID: review.id,
    PROJECT_ID: review.project_id || "",
    PACKAGE_NAME: packageName,
    APK_PATH: "/workspace/upload.zip",
    HELIOSCAN_TERMINAL_TOKEN: commandToken || "",
    HELIOSCAN_TERMINAL_API: "http://api:3000",
    TERM: "xterm-256color",
    COLORTERM: "truecolor",
    LANG: "C.UTF-8",
  };
  return createTerminalContainer({
    scope: "review",
    scopeId,
    userId,
    reviewId: review.id,
    image: config.playgroundImage || "helio-scan-android-runner",
    containerName: terminalContainerName("review", scopeId, userId),
    binds: [`${hostReview}:/workspace:rw`],
    workingDir: "/workspace",
    networkMode,
    networkOwner,
    networkOwnerName,
    env,
    cols,
    rows,
  });
}

async function createPlaygroundSession({ scopeId, userId, cols, rows, playground, commandToken }) {
  const self = await inspectSelf();
  const env = {
    HELIOSCAN_SCOPE: "playground",
    HELIOSCAN_SCOPE_ID: playground.id,
    PLAYGROUND_ID: playground.id,
    PACKAGE_NAME: playground.package_name || "",
    ANDROID_SERIAL: playground.external_serial || "",
    HELIOSCAN_TERMINAL_TOKEN: commandToken || "",
    HELIOSCAN_TERMINAL_API: "http://api:3000",
    TERM: "xterm-256color",
    COLORTERM: "truecolor",
    LANG: "C.UTF-8",
  };
  if (playground.mode === "external" || !playground.container_name) {
    if (!self.dataMount?.Source) throw Object.assign(new Error("The API cannot locate its data volume."), { status: 503 });
    const localDir = path.join(config.dataDir, "playground", playground.id, "data");
    fs.mkdirSync(localDir, { recursive: true });
    const hostDir = path.join(self.dataMount.Source, "playground", playground.id, "data");
    if (playground.external_adb_server) {
      const [host, port] = String(playground.external_adb_server).split(":");
      env.ANDROID_ADB_SERVER_ADDRESS = host || "";
      env.ANDROID_ADB_SERVER_PORT = port || "";
    }
    let networkMode = self.network || "bridge";
    let networkOwner = null;
    let networkOwnerName = null;
    if (!playground.external_adb_server) {
      try {
        const runnerHost = new URL(String(playground.runner_base || config.androidRunnerUrl || "")).hostname;
        const runnerInfo = await findSharedRunnerContainer(runnerHost);
        if (runnerInfo?.State?.Running) {
          networkMode = `container:${runnerInfo.Id}`;
          networkOwner = runnerInfo.Id;
          networkOwnerName = String(runnerInfo.Name || "").replace(/^\//, "") || null;
        }
      } catch { /* use the API network if the external runner URL is not parseable */ }
    }
    return createTerminalContainer({
      scope: "playground",
      scopeId,
      userId,
      playgroundId: playground.id,
      image: config.playgroundImage || "helio-scan-android-runner",
      containerName: terminalContainerName("playground", scopeId, userId),
      binds: [`${hostDir}:/workspace:rw`],
      workingDir: "/workspace",
      networkMode,
      networkOwner,
      networkOwnerName,
      env,
      cols,
      rows,
    });
  }
  const info = await docker().getContainer(playground.container_name).inspect().catch(() => null);
  if (!info?.State?.Running) throw Object.assign(new Error("Start the Playground device before opening its terminal."), { status: 409 });
  if (!self.dataMount?.Source) throw Object.assign(new Error("The API cannot locate its data volume."), { status: 503 });
  const localScopedData = path.join(config.dataDir, "playground", playground.id, "data");
  const hostScopedData = path.join(self.dataMount.Source, "playground", playground.id, "data");
  if (!fs.existsSync(localScopedData)) throw Object.assign(new Error("The Playground data is no longer available."), { status: 404 });
  const workingDir = fs.existsSync(path.join(localScopedData, "playground", playground.id))
    ? `/data/playground/${playground.id}`
    : "/data";
  if (fs.existsSync(path.join(localScopedData, "playground", playground.id, "app.apk"))) {
    env.APK_PATH = `/data/playground/${playground.id}/app.apk`;
  }
  return createTerminalContainer({
    scope: "playground",
    scopeId,
    userId,
    playgroundId: playground.id,
    image: config.playgroundImage || "helio-scan-android-runner",
    containerName: terminalContainerName("playground", scopeId, userId),
    binds: [`${hostScopedData}:/data:rw`],
    workingDir,
    networkMode: `container:${info.Id}`,
    networkOwner: info.Id,
    networkOwnerName: playground.container_name,
    env,
    cols,
    rows,
  });
}

async function ensureSession({ scope, scopeId, userId, review, playground, cols, rows }) {
  const key = `${scope}:${scopeId}:${userId}`;
  const existing = sessions.get(key);
  if (existing?.alive) {
    const width = Math.max(20, Math.min(500, Number(cols) || existing.cols));
    const height = Math.max(5, Math.min(200, Number(rows) || existing.rows));
    existing.cols = width;
    existing.rows = height;
    existing.lastActivity = Date.now();
    try { await existing.exec.resize({ h: height, w: width }); } catch { /* ignore */ }
    return existing;
  }
  if (existing) {
    await existing.removal?.catch(() => null);
    finalizeSession(existing, { notify: false, removeContainer: true });
  }
  const commandToken = crypto.randomBytes(32).toString("base64url");
  const created = scope === "review"
    ? await createReviewSession({ scopeId, userId, cols, rows, review, commandToken })
    : await createPlaygroundSession({ scopeId, userId, cols, rows, playground, commandToken });
  const session = {
    id: `term-${Date.now().toString(36)}-${runId(`${key}:${Date.now()}:${Math.random()}`)}`,
    key, scope, scopeId, userId, cwd: created.cwd,
    container: created.container, removeOnClose: created.removeOnClose,
    exec: created.exec, stream: created.stream,
    alive: true, exitCode: null, commandToken, commandCookie: "",
    fridaPackage: "", fridaLogPath: "", fridaRunLabel: "", labelCache: new Map(),
    buffer: [], bufferBytes: 0, listeners: new Set(),
    cols: Math.max(20, Math.min(500, Number(cols) || 120)),
    rows: Math.max(5, Math.min(200, Number(rows) || 32)),
    createdAt: new Date().toISOString(), lastActivity: Date.now(),
  };
  sessions.set(key, session);
  sessionsByCommandToken.set(commandToken, session);
  session.stream.on("data", (chunk) => pushOutput(session, chunk));
  session.stream.on("error", () => {
    if (session.alive) finalizeSession(session, { code: 1, removeContainer: session.removeOnClose });
  });
  session.stream.on("close", () => {
    if (session.alive) finalizeSession(session, { code: session.exitCode ?? 0, removeContainer: session.removeOnClose });
  });
  session.stream.on("end", () => {
    if (session.alive) finalizeSession(session, { code: session.exitCode ?? 0, removeContainer: session.removeOnClose });
  });
  return session;
}

async function authorizeScope(req, url) {
  const user = currentUser(req);
  if (!user) throw Object.assign(new Error("Authentication required."), { status: 401 });
  const scope = String(url.searchParams.get("scope") || "").trim();
  const scopeId = String(url.searchParams.get("id") || "").trim();
  if (!["review", "playground"].includes(scope)) throw Object.assign(new Error("Invalid terminal scope."), { status: 400 });
  if (!/^[A-Za-z0-9_-]{1,100}$/.test(scopeId)) throw Object.assign(new Error("Invalid terminal scope id."), { status: 400 });
  if (scope === "review") {
    const review = store.get(scopeId);
    if (!review) throw Object.assign(new Error("Review not found."), { status: 404 });
    if (!canManageReview(user, review)) throw Object.assign(new Error("You do not have permission to open a terminal in this review."), { status: 403 });
    return { user, scope, scopeId, review, playground: null };
  }
  const playground = getPlaygroundSession(scopeId);
  if (!playground || !canAccessSession(playground, user)) throw Object.assign(new Error("Playground device not found."), { status: 404 });
  return { user, scope, scopeId, review: null, playground };
}

async function cleanupStaleTerminalContainers() {
  if (cleanupStarted) return;
  cleanupStarted = true;
  try {
    const containers = await docker().listContainers({ all: true, filters: { label: ["helioscan.terminal=true"] } });
    for (const item of containers) {
      await docker().getContainer(item.Id).remove({ force: true }).catch(() => null);
    }
  } catch { /* ignore cleanup errors */ }
}

export async function handleTerminalCommandRequest(req, res) {
  const header = String(req.headers.authorization || "");
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  const session = token ? sessionsByCommandToken.get(token) : null;
  if (!session || !session.alive) return res.status(401).json({ error: "Invalid or expired terminal session." });
  const command = String(req.body?.command || "").trim();
  const args = Array.isArray(req.body?.args) ? req.body.args.map((value) => String(value)) : [];
  if (!command || command.length > 200) return res.status(400).json({ error: "A slash command is required." });
  if (!session.commandCookie) return res.status(401).json({ error: "The terminal session is no longer authenticated. Reopen the terminal tray." });
  session.lastActivity = Date.now();
  try {
    const result = await runTerminalSlashCommand(session, { command, args });
    return res.json(result);
  } catch (error) {
    return res.status(Number(error?.status) || 400).json({ error: String(error?.message || error) });
  }
}

export function attachTerminalWebSocket(server) {
  const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false, maxPayload: MAX_INPUT_BYTES + 1024 });
  server.on("upgrade", (req, socket, head) => {
    let url;
    try { url = new URL(req.url, "http://localhost"); } catch { return; }
    if (url.pathname !== "/api/terminal/ws") return;
    wss.handleUpgrade(req, socket, head, (ws) => {
      void handleConnection(ws, req, url).catch((error) => {
        try { ws.send(JSON.stringify({ type: "error", message: String(error?.message || error) })); } catch { /* ignore */ }
        try { ws.close(); } catch { /* ignore */ }
      });
    });
  });
  void cleanupStaleTerminalContainers();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const session of [...sessions.values()]) {
      if (!session.alive) { sessions.delete(session.key); continue; }
      if (now - session.lastActivity > SESSION_TTL_MS && session.listeners.size === 0) {
        finalizeSession(session, { code: 0, removeContainer: true });
      }
    }
  }, 60000);
  timer.unref?.();
  return wss;
}

async function handleConnection(ws, req, url) {
  let auth;
  try {
    auth = await authorizeScope(req, url);
  } catch (error) {
    try { ws.send(JSON.stringify({ type: "error", message: String(error?.message || error), status: error?.status || 400 })); } catch { /* ignore */ }
    try { ws.close(); } catch { /* ignore */ }
    return;
  }
  const { user, scope, scopeId, review, playground } = auth;
  const session = await ensureSession({ scope, scopeId, userId: user.id, review, playground, cols: 120, rows: 32 });
  session.commandCookie = String(req.headers.cookie || "");
  recordAudit({
    orgId: playground?.org_id || review?.org_id || user.org_id || null,
    actorId: user.id,
    action: "terminal.open",
    targetType: scope,
    targetId: scopeId,
    metadata: { session_id: session.id },
    ip: req.socket?.remoteAddress || null,
  });
  let closed = false;
  let writeChain = Promise.resolve();
  const send = (payload) => {
    if (ws.readyState !== 1) return;
    try { ws.send(JSON.stringify(payload)); } catch { /* ignore */ }
  };
  let detachListener = () => {};
  const terminate = async () => {
    if (closed) return;
    closed = true;
    detachListener();
    await finalizeSession(session, { code: 0, removeContainer: session.removeOnClose, eventType: "closed" });
    recordAudit({
      orgId: playground?.org_id || review?.org_id || user.org_id || null,
      actorId: user.id,
      action: "terminal.close",
      targetType: scope,
      targetId: scopeId,
      metadata: { session_id: session.id },
      ip: req.socket?.remoteAddress || null,
    });
  };
  ws.on("message", (raw) => {
    let message;
    try { message = JSON.parse(String(raw)); } catch { return; }
    if (!message || typeof message !== "object") return;
    if (message.type === "input") {
      const data = String(message.data || "");
      if (!data || data.length > MAX_INPUT_BYTES || !session.alive) return;
      writeChain = writeChain.then(async () => {
        session.lastActivity = Date.now();
        try { session.stream.write(data); } catch { /* ignore */ }
      }).catch(() => null);
    } else if (message.type === "resize") {
      const cols = Math.max(20, Math.min(500, Number(message.cols) || session.cols));
      const rows = Math.max(5, Math.min(200, Number(message.rows) || session.rows));
      session.cols = cols;
      session.rows = rows;
      session.lastActivity = Date.now();
      writeChain = writeChain.then(() => session.exec.resize({ h: rows, w: cols })).catch(() => null);
    } else if (message.type === "close") {
      writeChain = writeChain.then(async () => {
        await terminate();
        send({ type: "closed" });
        try { ws.close(); } catch { /* ignore */ }
      });
    }
  });
  ws.on("close", () => {
    detachListener();
  });
  ws.on("error", () => {
    detachListener();
  });
  if (!session.alive) {
    send({ type: "ready", session_id: session.id, cwd: session.cwd, alive: false });
    send({ type: "exit", code: session.exitCode ?? 0 });
    return;
  }
  detachListener = attachListener(session, (event) => {
    if (event.type === "ready") send({ ...event, session_id: session.id, cwd: session.cwd });
    else if (event.type === "output") send(event);
    else if (event.type === "exit" || event.type === "closed") {
      send(event);
      try { ws.close(); } catch { /* ignore */ }
    }
  });
}
