import fs from "node:fs";
import path from "node:path";
import { config } from "../config.js";
import { databaseEnabled, readStateSync, writeStateSync } from "../db/index.js";

const FILE = path.join(config.dataDir, "project-agent.json");
const STATE_KEY = "project_agent";
const MAX_MESSAGES = 60;

function readAll() {
  try {
    const value = databaseEnabled() ? readStateSync(STATE_KEY) : JSON.parse(fs.readFileSync(FILE, "utf8"));
    return value && typeof value === "object" && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}

function writeAll(value) {
  if (databaseEnabled()) {
    writeStateSync(STATE_KEY, value);
    return value;
  }
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  const temp = `${FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(value, null, 2)}\n`, "utf8");
  fs.renameSync(temp, FILE);
  return value;
}

function key(projectId, userId) {
  return `${String(projectId || "")}:${String(userId || "")}`;
}

export function getConversation(projectId, userId) {
  const all = readAll();
  const entry = all[key(projectId, userId)];
  return {
    messages: Array.isArray(entry?.messages) ? entry.messages.slice(-MAX_MESSAGES) : [],
    updated_at: entry?.updated_at || null,
  };
}

export function appendMessages(projectId, userId, messages) {
  const all = readAll();
  const entry = all[key(projectId, userId)] || { messages: [] };
  const next = [...(Array.isArray(entry.messages) ? entry.messages : []), ...(Array.isArray(messages) ? messages : [])]
    .slice(-MAX_MESSAGES);
  all[key(projectId, userId)] = { messages: next, updated_at: new Date().toISOString() };
  writeAll(all);
  return { messages: next, updated_at: all[key(projectId, userId)].updated_at };
}

export function clearConversation(projectId, userId) {
  const all = readAll();
  delete all[key(projectId, userId)];
  writeAll(all);
}
