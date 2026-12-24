import fs from "node:fs";
import { parentPort, workerData } from "node:worker_threads";
import pg from "pg";

const ready = new Int32Array(workerData.readyBuffer);
let client = null;

function sslConfig() {
  if (!workerData.ssl) return undefined;
  return {
    rejectUnauthorized: workerData.sslRejectUnauthorized !== false,
  };
}

async function connect() {
  client = new pg.Client({
    connectionString: workerData.connectionString,
    ssl: sslConfig(),
    application_name: workerData.applicationName || "helioscan",
  });
  client.on("error", (error) => {
    console.error(`[db] connection error: ${error?.message || error}`);
  });
  await client.connect();
}

function isConnectionError(error) {
  return ["ECONNRESET", "EPIPE", "57P01", "57P02", "57P03", "08006", "08003"].includes(error?.code);
}

async function handle(message) {
  const { id, text, params, resultFile, signal } = message;
  const signalView = new Int32Array(signal);
  try {
    if (!client) await connect();
    const result = await client.query({ text, values: params || [] });
    fs.writeFileSync(resultFile, JSON.stringify({
      ok: true,
      rows: result.rows || [],
      rowCount: result.rowCount || 0,
      command: result.command || null,
    }), "utf8");
  } catch (error) {
    fs.writeFileSync(resultFile, JSON.stringify({
      ok: false,
      error: error?.message || String(error),
      code: error?.code || null,
      detail: error?.detail || null,
    }), "utf8");
    if (isConnectionError(error)) {
      try { await client?.end(); } catch { /* ignore */ }
      client = null;
    }
  } finally {
    Atomics.store(signalView, 0, 1);
    Atomics.notify(signalView, 0);
  }
}

parentPort.on("message", (message) => {
  handle(message).catch((error) => {
    console.error(`[db] unhandled query failure: ${error?.message || error}`);
  });
});

connect()
  .then(() => {
    Atomics.store(ready, 0, 1);
    Atomics.notify(ready, 0);
  })
  .catch((error) => {
    console.error(`[db] failed to connect: ${error?.stack || error}`);
    Atomics.store(ready, 0, -1);
    Atomics.notify(ready, 0);
  });
