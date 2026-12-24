import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { config } from "./config.js";
import { store } from "./store.js";
import { getGlobalSettings } from "./settings.js";
import { findProjectById } from "./accounts.js";
import { resolveLlmConfig, assertLlmTargetSafe } from "./llm.js";
import { readLlmSecret } from "./llm-secret.js";
import { readModelCatalog } from "./model-catalog.js";
import {
  decryptVaultValue,
  encryptVaultValue,
  listVaultEntryIndex,
  listVaultPlaceholderTokens,
  setVaultEntryPlaceholder,
  storeVaultEntries,
} from "./vault.js";
import { ingestReviewFindings } from "./library.js";
import { createEnvelopeKeyPair, openEnvelope, openEnvelopeString } from "./net/envelope.js";

const MAX_BODY_BYTES = 96 * 1024 * 1024;
const UPDATE_KEYS = new Set([
  "stage", "status", "partial", "stack", "resume_from", "interrupted_at", "interrupted_count",
  "error", "timeout_fallback", "ai_secret_access", "vault_secret_count", "review_provider",
  "review_model", "review_mode_requested", "review_mode", "review_degraded", "review_degraded_reason",
  "review_error", "llm_error", "counts", "confirmed_counts", "validation_counts",
  "requires_validation_count", "false_positive_count", "findings_preview", "provenance", "usage",
  "checkpoint_at", "ai_provider", "ai_model", "ai_run_provider", "ai_run_model", "ai_fallback",
  "ai_model_warning", "findings_path", "patches_path", "pocs_path", "sbom_path", "report_path",
  "completed_at", "report_updated_at", "source_sha256", "artifact_sha256", "source_hash_algorithm",
  "source_file_count", "source_hashed_at", "source_compare", "facts_reused_from_review_id",
  "facts_reused_at", "facts_reused_sha256", "facts_reused_steps",
]);

let server = null;
let started = null;
const capabilities = new Map();

function brokerStateDir() {
  return path.join(config.dataDir, ".review-broker");
}

function capabilityFile(reviewId) {
  const safe = String(reviewId || "");
  if (!/^[A-Za-z0-9_-]+$/.test(safe)) throw new Error("Invalid review id for broker capability.");
  return path.join(brokerStateDir(), `${safe}.json`);
}

function persistCapability(reviewId, capability) {
  try {
    fs.mkdirSync(brokerStateDir(), { recursive: true, mode: 0o700 });
    const payload = encryptVaultValue(Buffer.from(JSON.stringify({
      token: capability.token,
      publicKey: capability.publicKey,
      privateKey: capability.privateKey,
    }), "utf8"));
    fs.writeFileSync(capabilityFile(reviewId), `${JSON.stringify(payload)}\n`, { encoding: "utf8", mode: 0o600 });
  } catch (error) {
    console.error(`[broker] could not persist capability for ${reviewId}: ${error?.message || error}`);
  }
}

function readPersistedCapability(reviewId) {
  try {
    const file = capabilityFile(reviewId);
    if (!fs.existsSync(file)) return null;
    const payload = JSON.parse(fs.readFileSync(file, "utf8"));
    const decoded = decryptVaultValue(payload).toString("utf8");
    const parsed = JSON.parse(decoded);
    if (!parsed?.token || !parsed?.publicKey || !parsed?.privateKey) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function rehydrateReviewCapability(reviewId) {
  if (capabilities.has(reviewId)) return capabilities.get(reviewId);
  const persisted = readPersistedCapability(reviewId);
  if (!persisted) return null;
  const capability = { ...persisted, reviewId };
  capabilities.set(reviewId, capability);
  return capability;
}

function activeOpenCodeToken() {
  const secret = String(readLlmSecret("opencode") || process.env.OPENCODE_API_KEY || "").trim();
  if (secret) return secret;
  const file = process.env.OPENCODE_AUTH_FILE || "/run/secrets/opencode-auth.json";
  try {
    const list = JSON.parse(fs.readFileSync(file, "utf8"));
    const accounts = (Array.isArray(list) ? list : [])
      .filter((entry) => /opencode/i.test(String(entry?.integrationID || entry?.id || "")))
      .map((entry) => ({ entry, access: String(entry?.value?.access || "").trim(), expires: Number(entry?.value?.expires) || 0 }))
      .filter((item) => item.access);
    const active = accounts.find((item) => item.entry?.active === true)
      || accounts.sort((a, b) => b.expires - a.expires)[0];
    return active?.access || "";
  } catch {
    return "";
  }
}

function llmAvailability() {
  const availability = { opencode: Boolean(activeOpenCodeToken()), xai: false, openai: false, ollama: false };
  for (const provider of ["xai", "openai", "ollama"]) {
    try {
      const resolved = resolveLlmConfig({ provider });
      availability[provider] = Boolean(resolved);
    } catch {
      availability[provider] = false;
    }
  }
  return availability;
}

function buildBootstrap(reviewId, capability = null) {
  const review = store.get(reviewId);
  if (!review) throw Object.assign(new Error("Review not found."), { status: 404 });
  const settings = getGlobalSettings();
  let project = null;
  try {
    project = review.project_id ? findProjectById(review.project_id) : null;
  } catch {
    project = null;
  }
  let vaultIndex = [];
  let vaultPlaceholders = [];
  let modelCatalog = { models: [] };
  try { vaultIndex = listVaultEntryIndex([reviewId]); } catch { vaultIndex = []; }
  try { vaultPlaceholders = listVaultPlaceholderTokens(reviewId); } catch { vaultPlaceholders = []; }
  try { modelCatalog = readModelCatalog(); } catch { modelCatalog = { models: [] }; }
  return {
    review,
    settings,
    project,
    vault_index: vaultIndex,
    vault_placeholders: vaultPlaceholders,
    model_catalog: {
      models: Array.isArray(modelCatalog.models) ? modelCatalog.models : [],
      fetched_at: modelCatalog.fetched_at || null,
      stale: Boolean(modelCatalog.stale),
    },
    llm: { available: llmAvailability() },
    broker: capability ? { public_key: capability.publicKey } : null,
  };
}

export function issueReviewCapability(reviewId) {
  if (!reviewId) throw new Error("reviewId is required.");
  const { publicKey, privateKey } = createEnvelopeKeyPair();
  const token = crypto.randomBytes(32).toString("base64url");
  const capability = { reviewId, token, publicKey, privateKey };
  capability.bootstrap = buildBootstrap(reviewId, capability);
  capabilities.set(reviewId, capability);
  persistCapability(reviewId, capability);
  return { token, publicKey, bootstrap: capability.bootstrap };
}

export function revokeReviewCapability(reviewId) {
  capabilities.delete(reviewId);
  try { fs.rmSync(capabilityFile(reviewId), { force: true }); } catch { /* ignore */ }
}

function bearerToken(req) {
  const header = String(req.headers.authorization || "");
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

function tokenMatches(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));
  return left.length > 0 && left.length === right.length && crypto.timingSafeEqual(left, right);
}

function authenticate(req, reviewId) {
  const capability = rehydrateReviewCapability(reviewId);
  if (!capability) return null;
  if (!tokenMatches(bearerToken(req), capability.token)) return null;
  return capability;
}

function sendJson(res, status, payload) {
  if (res.writableEnded) return;
  const body = JSON.stringify(payload);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", Buffer.byteLength(body));
  res.end(body);
}

function readBody(req, limit = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(Object.assign(new Error("Request body is too large."), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

async function readJsonBody(req, limit = MAX_BODY_BYTES) {
  const raw = await readBody(req, limit);
  if (!raw.length) return {};
  try {
    return JSON.parse(raw.toString("utf8"));
  } catch {
    throw Object.assign(new Error("Request body must be valid JSON."), { status: 400 });
  }
}

function sanitizeUpdatePatch(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw Object.assign(new Error("Update payload must be an object."), { status: 400 });
  }
  const patch = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!UPDATE_KEYS.has(key)) continue;
    patch[key] = value;
  }
  return patch;
}

async function resolveLlmTarget(target, reviewId) {
  const key = String(target || "").toLowerCase();
  if (key === "opencode" || key === "opencode-go") {
    const apiKey = activeOpenCodeToken();
    if (!apiKey) throw Object.assign(new Error("OpenCode credentials are not configured on the server."), { status: 503 });
    return {
      baseUrl: String(process.env.OPENCODE_INFERENCE_URL || "https://opencode.ai/inference/openai/v1").replace(/\/+$/, ""),
      apiKey,
      ollama: false,
      provider: key,
    };
  }
  if (!["xai", "openai", "ollama"].includes(key)) {
    throw Object.assign(new Error("Unsupported LLM provider target."), { status: 404 });
  }
  const resolved = resolveLlmConfig({ provider: key });
  if (!resolved) throw Object.assign(new Error(`LLM provider ${key} is not configured.`), { status: 503 });
  await assertLlmTargetSafe(resolved);
  return {
    baseUrl: String(resolved.baseUrl || "").replace(/\/+$/, ""),
    apiKey: resolved.apiKey || "",
    ollama: resolved.provider === "ollama",
    provider: key,
    reviewId,
  };
}

async function proxyLlm(req, res, capability, target, suffix, query) {
  let targetConfig;
  try {
    targetConfig = await resolveLlmTarget(target, capability.reviewId);
  } catch (error) {
    return sendJson(res, error.status || 502, { error: String(error?.message || error) });
  }
  let cleanSuffix = String(suffix || "/");
  if (!cleanSuffix.startsWith("/")) cleanSuffix = `/${cleanSuffix}`;
  if (cleanSuffix.includes("..") || /[\r\n]/.test(cleanSuffix)) {
    return sendJson(res, 400, { error: "Invalid upstream path." });
  }
  if (!targetConfig.ollama && cleanSuffix.startsWith("/v1/")) cleanSuffix = cleanSuffix.slice(3);
  if (!targetConfig.ollama && cleanSuffix === "/v1") cleanSuffix = "/";
  const upstreamBase = targetConfig.ollama
    ? targetConfig.baseUrl
    : targetConfig.baseUrl.replace(/\/+$/, "");
  const upstreamUrl = `${upstreamBase}${cleanSuffix.startsWith("/") ? cleanSuffix : `/${cleanSuffix}`}${query || ""}`;
  let upstream;
  try {
    upstream = new URL(upstreamUrl);
  } catch {
    return sendJson(res, 400, { error: "Invalid upstream URL." });
  }
  if (!["http:", "https:"].includes(upstream.protocol)) {
    return sendJson(res, 400, { error: "Invalid upstream protocol." });
  }
  let body = null;
  if (!["GET", "HEAD"].includes(String(req.method || "GET").toUpperCase())) {
    body = await readBody(req);
  } else {
    await readBody(req).catch(() => Buffer.alloc(0));
  }
  const headers = { Accept: req.headers.accept || "application/json" };
  if (req.headers["content-type"]) headers["Content-Type"] = req.headers["content-type"];
  headers["Accept-Encoding"] = "identity";
  if (targetConfig.apiKey) headers.Authorization = `Bearer ${targetConfig.apiKey}`;

  const controller = new AbortController();
  res.on("close", () => {
    if (!res.writableEnded) controller.abort();
  });
  try {
    const response = await fetch(upstream, {
      method: String(req.method || "POST").toUpperCase(),
      headers,
      body: body && body.length ? body : undefined,
      redirect: "manual",
      signal: controller.signal,
    });
    res.statusCode = response.status;
    const contentType = response.headers.get("content-type");
    if (contentType) res.setHeader("Content-Type", contentType);
    const cacheControl = response.headers.get("cache-control");
    if (cacheControl) res.setHeader("Cache-Control", cacheControl);
    if (!response.body) {
      res.end();
      return;
    }
    const reader = response.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!res.write(Buffer.from(value))) {
        await new Promise((resolve) => res.once("drain", resolve));
      }
    }
    res.end();
  } catch (error) {
    if (!res.headersSent) {
      sendJson(res, error?.name === "AbortError" ? 499 : 502, { error: String(error?.message || error) });
    } else {
      try { res.end(); } catch { /* ignore */ }
    }
  }
}

async function handleRequest(req, res) {
  const rawUrl = String(req.url || "/");
  const parsedUrl = new URL(rawUrl, "http://review-broker.local");
  const match = parsedUrl.pathname.match(/^\/v1\/reviews\/([^/]+)(\/.*)?$/);
  if (!match) return sendJson(res, 404, { error: "Not found." });
  const reviewId = decodeURIComponent(match[1]);
  const rest = match[2] || "/";
  const capability = authenticate(req, reviewId);
  if (!capability) return sendJson(res, 401, { error: "Invalid or expired review broker capability." });

  if (req.method === "GET" && rest === "/bootstrap") {
    const bootstrap = buildBootstrap(reviewId, capability);
    return sendJson(res, 200, bootstrap);
  }
  if (req.method === "POST" && rest === "/update") {
    const body = await readJsonBody(req);
    const patch = sanitizeUpdatePatch(body.patch ?? body);
    const updated = store.update(reviewId, patch);
    return sendJson(res, 200, { ok: true, updated_at: updated?.updated_at || null });
  }
  if (req.method === "POST" && rest === "/log") {
    const body = await readJsonBody(req);
    const level = String(body.level || "info").slice(0, 32);
    const message = String(body.message || "").slice(0, 2000);
    store.log(reviewId, level, message);
    return sendJson(res, 200, { ok: true });
  }
  if (req.method === "POST" && rest === "/vault/entries") {
    const body = await readJsonBody(req);
    if (typeof body.sealed !== "string") return sendJson(res, 400, { error: "Sealed vault payload is required." });
    let decoded;
    try {
      decoded = JSON.parse(openEnvelopeString(capability.privateKey, body.sealed));
    } catch {
      return sendJson(res, 400, { error: "Vault payload could not be decrypted." });
    }
    const entries = Array.isArray(decoded?.entries) ? decoded.entries : [];
    const review = store.get(reviewId);
    if (!review) return sendJson(res, 404, { error: "Review not found." });
    const stored = storeVaultEntries({ review, entries });
    return sendJson(res, 200, {
      stored: stored.stored,
      entries: (stored.entries || []).map(({ value: _value, ...entry }) => entry),
    });
  }
  if (req.method === "POST" && rest === "/vault/placeholder") {
    const body = await readJsonBody(req);
    const ok = setVaultEntryPlaceholder({
      reviewId,
      vaultId: body.vaultId || null,
      fingerprint: body.fingerprint || null,
      placeholder: body.placeholder || "",
    });
    return sendJson(res, 200, { ok: Boolean(ok) });
  }
  if (req.method === "POST" && rest === "/library/ingest") {
    const body = await readJsonBody(req);
    const review = store.get(reviewId);
    if (!review) return sendJson(res, 404, { error: "Review not found." });
    const provenance = ingestReviewFindings({ review, document: body.document || { findings: [] } });
    return sendJson(res, 200, { provenance });
  }
  const llmMatch = rest.match(/^\/llm\/([^/]+)(\/.*)?$/);
  if (llmMatch) {
    return proxyLlm(req, res, capability, decodeURIComponent(llmMatch[1]), llmMatch[2] || "/", parsedUrl.search);
  }
  return sendJson(res, 404, { error: "Not found." });
}

export async function startReviewBroker() {
  if (server) return server;
  if (started) return started;
  started = new Promise((resolve, reject) => {
    const host = String(process.env.REVIEW_BROKER_HOST || "0.0.0.0").trim() || "0.0.0.0";
    const port = Number(process.env.REVIEW_BROKER_PORT || 3099) || 3099;
    const instance = http.createServer((req, res) => {
      handleRequest(req, res).catch((error) => {
        const status = Number(error?.status) || 500;
        sendJson(res, status, { error: String(error?.message || error).slice(0, 500) });
      });
    });
    instance.on("error", (error) => {
      started = null;
      reject(error);
    });
    instance.listen(port, host, () => {
      server = instance;
      console.log(`[broker] review-scoped broker listening on ${host}:${port}`);
      resolve(instance);
    });
  });
  return started;
}

export function reviewBrokerPublicUrl() {
  return String(process.env.REVIEW_BROKER_PUBLIC_URL || "http://review-broker:3099").replace(/\/+$/, "");
}
