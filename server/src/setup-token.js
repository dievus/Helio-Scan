import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { hasUsers } from "./accounts.js";

// First-run setup is a one-time claim of the server. SETUP_TOKEN can pin the
// value explicitly; otherwise a random token is written to the data volume
// (mode 0600) and is NOT printed to API logs. Read it from dataDir/setup-token
// until the first administrator exists.
let cachedToken = null;

function tokenFile() {
  return path.join(config.dataDir, "setup-token");
}

function readStoredToken() {
  try {
    const value = fs.readFileSync(tokenFile(), "utf8").trim();
    return value || null;
  } catch {
    return null;
  }
}

function sameToken(left, right) {
  const a = Buffer.from(String(left || ""));
  const b = Buffer.from(String(right || ""));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function ensureSetupToken() {
  if (hasUsers()) {
    clearSetupToken();
    return null;
  }
  if (config.setupToken) return config.setupToken;
  if (cachedToken) return cachedToken;
  const stored = readStoredToken();
  if (stored) {
    cachedToken = stored;
    return cachedToken;
  }
  const token = crypto.randomBytes(32).toString("base64url");
  fs.mkdirSync(config.dataDir, { recursive: true });
  try {
    fs.writeFileSync(tokenFile(), `${token}\n`, { mode: 0o600, flag: "wx" });
  } catch (error) {
    if (error?.code !== "EEXIST") throw error;
    const raced = readStoredToken();
    if (!raced) throw error;
    cachedToken = raced;
    return cachedToken;
  }
  cachedToken = token;
  return cachedToken;
}

export function verifySetupToken(candidate) {
  const expected = ensureSetupToken();
  return Boolean(expected) && sameToken(candidate, expected);
}

export function clearSetupToken() {
  cachedToken = null;
  if (config.setupToken) return;
  try {
    fs.rmSync(tokenFile(), { force: true });
  } catch {
    // The token file is best-effort cleanup; setup completion is enforced by
    // the user table, not by file deletion.
  }
}
