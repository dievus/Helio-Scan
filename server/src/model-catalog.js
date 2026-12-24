import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { config } from "./config.js";
import { databaseEnabled, initDatabase, readStateSync, writeStateSync } from "./db/index.js";

const CATALOG_FILE = path.join(config.dataDir, "opencode-models.json");
const REFRESH_FILE = path.join(config.dataDir, "opencode-models.refresh");
const CATALOG_TTL_MS = 6 * 60 * 60 * 1000;
const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._:/#-]*$/;

if (databaseEnabled()) initDatabase();

export function parseModelList(stdout) {
  const seen = new Set();
  const models = [];
  for (const line of String(stdout || "").split(/\r?\n/)) {
    const value = line.trim();
    if (!value || !MODEL_ID.test(value)) continue;
    if (seen.has(value)) continue;
    seen.add(value);
    const slash = value.indexOf("/");
    models.push({
      id: value,
      provider: value.slice(0, slash),
      name: value.slice(slash + 1),
    });
  }
  return models.sort((a, b) => a.id.localeCompare(b.id));
}

export function readModelCatalog() {
  try {
    const parsed = databaseEnabled()
      ? readStateSync("model_catalog")
      : JSON.parse(fs.readFileSync(CATALOG_FILE, "utf8"));
    const models = Array.isArray(parsed.models)
      ? parsed.models
        .filter((model) => model && typeof model.id === "string" && MODEL_ID.test(model.id))
        .map((model) => {
          const slash = model.id.indexOf("/");
          return { id: model.id, provider: model.id.slice(0, slash), name: model.id.slice(slash + 1) };
        })
      : [];
    const fetchedAt = typeof parsed.fetched_at === "string" ? parsed.fetched_at : null;
    const ageMs = fetchedAt ? Date.now() - new Date(fetchedAt).getTime() : null;
    return {
      models,
      fetched_at: fetchedAt,
      error: typeof parsed.error === "string" ? parsed.error : null,
      stale: !fetchedAt || !Number.isFinite(ageMs) || ageMs > CATALOG_TTL_MS,
    };
  } catch {
    return { models: [], fetched_at: null, error: null, stale: true };
  }
}

function writeCatalog(payload) {
  if (databaseEnabled()) {
    writeStateSync("model_catalog", payload);
    return;
  }
  fs.mkdirSync(path.dirname(CATALOG_FILE), { recursive: true });
  const temp = `${CATALOG_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
  fs.renameSync(temp, CATALOG_FILE);
}

let refreshPromise = null;

export function refreshModelCatalog({ force = false } = {}) {
  const current = readModelCatalog();
  if (!force && current.models.length && !current.stale) return Promise.resolve(current);
  if (refreshPromise) return refreshPromise;

  refreshPromise = new Promise((resolve) => {
    execFile(
      config.opencodeBin || "opencode",
      ["models"],
      {
        timeout: 60000,
        maxBuffer: 4 * 1024 * 1024,
        env: { ...process.env, NO_COLOR: "1", FORCE_COLOR: "0", TERM: "dumb" },
      },
      (error, stdout, stderr) => {
        const models = parseModelList(stdout);
        const detail = String(stderr || "").trim();
        const payload = {
          models,
          fetched_at: new Date().toISOString(),
          error: error
            ? (detail || String(error?.message || error)).slice(0, 600)
            : (models.length ? null : "The OpenCode CLI returned no models."),
        };
        try { writeCatalog(payload); } catch (writeError) {
          payload.error = `Could not save the model catalog: ${writeError?.message || writeError}`;
        }
        resolve({ ...payload, stale: false });
      },
    );
  }).finally(() => {
    refreshPromise = null;
  });

  return refreshPromise;
}

export function requestModelRefresh() {
  fs.mkdirSync(path.dirname(REFRESH_FILE), { recursive: true });
  fs.writeFileSync(REFRESH_FILE, `${new Date().toISOString()}\n`, "utf8");
}

export function consumeModelRefreshRequest() {
  try {
    if (!fs.existsSync(REFRESH_FILE)) return false;
    fs.rmSync(REFRESH_FILE, { force: true });
    return true;
  } catch {
    return false;
  }
}
