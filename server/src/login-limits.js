import { databaseEnabled, querySync } from "./db/index.js";

const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 10;
const ACCOUNT_MAX_FAILURES = 10;

export function accountLoginKey(email) {
  return `account:${String(email || "").trim().toLowerCase()}`;
}

export function accountLoginBlocked(email) {
  return loginBlocked(accountLoginKey(email), ACCOUNT_MAX_FAILURES);
}

export function noteAccountLoginFailure(email) {
  return noteLoginFailure(accountLoginKey(email), ACCOUNT_MAX_FAILURES);
}

export function clearAccountLoginFailures(email) {
  return clearLoginFailures(accountLoginKey(email));
}
const memory = new Map();
let tableReady = false;

function ensureTable() {
  if (!databaseEnabled() || tableReady) return;
  tableReady = true;
  querySync(`CREATE TABLE IF NOT EXISTS login_failures (
    key text PRIMARY KEY,
    count integer NOT NULL DEFAULT 0,
    reset_at timestamptz NOT NULL
  )`);
}

export function loginBlocked(key, maxFailures = LOGIN_MAX_FAILURES) {
  ensureTable();
  if (!databaseEnabled()) {
    const entry = memory.get(key);
    if (!entry || entry.reset_at < Date.now()) return false;
    return entry.count >= maxFailures;
  }
  const row = querySync("SELECT count, reset_at FROM login_failures WHERE key = $1", [key]).rows[0];
  if (!row) return false;
  if (new Date(row.reset_at).getTime() <= Date.now()) {
    querySync("DELETE FROM login_failures WHERE key = $1", [key]);
    return false;
  }
  return Number(row.count) >= maxFailures;
}

export function noteLoginFailure(key) {
  ensureTable();
  if (!databaseEnabled()) {
    const now = Date.now();
    if (memory.size > 5000) {
      for (const [storedKey, stored] of memory) {
        if (stored.reset_at < now) memory.delete(storedKey);
      }
    }
    const entry = memory.get(key);
    if (!entry || entry.reset_at < now) memory.set(key, { count: 1, reset_at: now + LOGIN_WINDOW_MS });
    else entry.count += 1;
    return;
  }
  querySync(
    `INSERT INTO login_failures (key, count, reset_at)
     VALUES ($1, 1, now() + interval '15 minutes')
     ON CONFLICT (key) DO UPDATE SET
       count = CASE WHEN login_failures.reset_at <= now() THEN 1 ELSE login_failures.count + 1 END,
       reset_at = CASE WHEN login_failures.reset_at <= now() THEN now() + interval '15 minutes' ELSE login_failures.reset_at END`,
    [key],
  );
}

export function clearLoginFailures(key) {
  ensureTable();
  if (!databaseEnabled()) {
    memory.delete(key);
    return;
  }
  querySync("DELETE FROM login_failures WHERE key = $1", [key]);
}
