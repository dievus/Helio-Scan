import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import {
  databaseEnabled,
  initDatabase,
  readStateSync,
  writeStateSync,
} from "./db/index.js";
import { decryptVaultValue, encryptVaultValue } from "./vault.js";

const SECRET_FILE = path.join(config.dataDir, "llm-secret.json");

if (databaseEnabled()) initDatabase();

const ENCRYPTED_PREFIX = "v1:";

function normalizeProvider(provider) {
  return String(provider || "").trim().toLowerCase();
}

function encryptValue(value) {
  const payload = encryptVaultValue(String(value));
  return `${ENCRYPTED_PREFIX}${Buffer.from(JSON.stringify(payload), "utf8").toString("base64")}`;
}

function decryptValue(value) {
  if (typeof value !== "string" || !value) return "";
  if (!value.startsWith(ENCRYPTED_PREFIX)) return value;
  try {
    const payload = JSON.parse(Buffer.from(value.slice(ENCRYPTED_PREFIX.length), "base64").toString("utf8"));
    return decryptVaultValue(payload).toString("utf8");
  } catch {
    return "";
  }
}

function readStored() {
  if (databaseEnabled()) {
    const stored = readStateSync("llm_secret");
    return stored && typeof stored === "object" ? stored : {};
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(SECRET_FILE, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function persist(stored) {
  if (databaseEnabled()) {
    writeStateSync("llm_secret", stored);
    return;
  }
  fs.mkdirSync(path.dirname(SECRET_FILE), { recursive: true });
  fs.writeFileSync(SECRET_FILE, `${JSON.stringify(stored, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  try { fs.chmodSync(SECRET_FILE, 0o600); } catch { /* ignore */ }
}

export function readLlmSecret(provider = "") {
  const stored = readStored();
  const key = normalizeProvider(provider);
  if (key) {
    const scoped = stored?.providers?.[key];
    if (typeof scoped === "string" && scoped) return decryptValue(scoped);
  }
  return typeof stored?.api_key === "string" ? decryptValue(stored.api_key) : "";
}

export function writeLlmSecret(apiKey, provider = "") {
  const value = String(apiKey || "").trim();
  const stored = readStored();
  const key = normalizeProvider(provider);
  if (key) {
    const providers = stored?.providers && typeof stored.providers === "object" ? { ...stored.providers } : {};
    if (value) providers[key] = encryptValue(value);
    else delete providers[key];
    persist({ ...stored, providers });
    return;
  }
  persist({ ...stored, api_key: value ? encryptValue(value) : "" });
}

export function migrateLlmSecrets() {
  const stored = readStored();
  let changed = false;
  const providers = stored?.providers && typeof stored.providers === "object" ? { ...stored.providers } : {};
  for (const [key, value] of Object.entries(providers)) {
    if (typeof value === "string" && value && !value.startsWith(ENCRYPTED_PREFIX)) {
      providers[key] = encryptValue(value);
      changed = true;
    }
  }
  let apiKey = stored?.api_key;
  if (typeof apiKey === "string" && apiKey && !apiKey.startsWith(ENCRYPTED_PREFIX)) {
    apiKey = encryptValue(apiKey);
    changed = true;
  }
  if (changed) persist({ ...stored, providers, ...(apiKey !== undefined ? { api_key: apiKey } : {}) });
}

export function clearLlmSecret(provider = "") {
  const stored = readStored();
  const key = normalizeProvider(provider);
  if (key) {
    const providers = stored?.providers && typeof stored.providers === "object" ? { ...stored.providers } : {};
    delete providers[key];
    persist({ ...stored, providers });
    return;
  }
  persist({ api_key: "" });
}
