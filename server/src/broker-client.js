import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { sealEnvelopeString } from "./net/envelope.js";

let cachedBootstrap = null;
let cachedBootstrapPath = "";

export function brokerEnabled() {
  return Boolean(
    String(process.env.REVIEW_BROKER_URL || "").trim()
      && String(process.env.REVIEW_BROKER_TOKEN || "").trim(),
  );
}

export function brokerToken() {
  return String(process.env.REVIEW_BROKER_TOKEN || "").trim();
}

export function brokerBaseUrl() {
  return String(process.env.REVIEW_BROKER_URL || "").trim().replace(/\/+$/, "");
}

export function brokerReviewId() {
  const fromEnv = String(process.env.REVIEW_ID || "").trim();
  if (fromEnv) return fromEnv;
  try {
    return String(brokerBootstrap()?.review?.id || "").trim();
  } catch {
    return "";
  }
}

export function brokerBootstrap() {
  if (cachedBootstrap) return cachedBootstrap;
  const file = String(process.env.REVIEW_BOOTSTRAP_PATH || "").trim();
  if (!file) throw new Error("REVIEW_BOOTSTRAP_PATH is not set for the broker review container.");
  if (cachedBootstrapPath === file && cachedBootstrap) return cachedBootstrap;
  cachedBootstrap = JSON.parse(fs.readFileSync(file, "utf8"));
  cachedBootstrapPath = file;
  return cachedBootstrap;
}

export function brokerPublicKey() {
  const fromEnv = String(process.env.REVIEW_BROKER_PUBLIC_KEY || "").trim();
  if (fromEnv) return fromEnv;
  try {
    return String(brokerBootstrap()?.broker?.public_key || "").trim();
  } catch {
    return "";
  }
}

export function brokerLlmBase(providerKey) {
  const id = encodeURIComponent(brokerReviewId());
  return `${brokerBaseUrl()}/v1/reviews/${id}/llm/${encodeURIComponent(String(providerKey || "").toLowerCase())}`;
}

export function brokerLlmAvailable(provider) {
  try {
    return Boolean(brokerBootstrap()?.llm?.available?.[String(provider || "").toLowerCase()]);
  } catch {
    return false;
  }
}

export function brokerRequestSync(pathname, { method = "POST", body = null, envelope = false, timeoutSeconds = 120 } = {}) {
  if (!brokerEnabled()) throw new Error("Review broker is not configured.");
  let payload = body == null ? "" : JSON.stringify(body);
  if (envelope && payload) {
    payload = JSON.stringify({ sealed: sealEnvelopeString(brokerPublicKey(), payload) });
  }
  const url = `${brokerBaseUrl()}${pathname}`;
  const args = [
    "-sS",
    "--fail-with-body",
    "--max-time", String(Math.max(5, Number(timeoutSeconds) || 120)),
    "-X", method,
    "-H", `Authorization: Bearer ${brokerToken()}`,
    "-H", "Content-Type: application/json",
  ];
  if (payload) args.push("--data-binary", "@-");
  args.push(url);
  const result = spawnSync("curl", args, {
    input: payload,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    timeout: (Math.max(5, Number(timeoutSeconds) || 120) + 10) * 1000,
  });
  if (result.error) throw new Error(`Review broker request failed: ${result.error.message}`);
  if (result.status !== 0) {
    const detail = String(result.stderr || result.stdout || "").trim().slice(0, 500);
    throw new Error(`Review broker request failed (${result.status || "signal"}): ${detail || "no response"}`);
  }
  if (!String(result.stdout || "").trim()) return null;
  try {
    return JSON.parse(result.stdout);
  } catch {
    throw new Error("Review broker returned invalid JSON.");
  }
}

export async function brokerRequest(pathname, { method = "POST", body = null, timeoutMs = 120000 } = {}) {
  if (!brokerEnabled()) throw new Error("Review broker is not configured.");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const response = await fetch(`${brokerBaseUrl()}${pathname}`, {
      method,
      headers: {
        Authorization: `Bearer ${brokerToken()}`,
        ...(body != null ? { "Content-Type": "application/json" } : {}),
      },
      body: body != null ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    const text = await response.text();
    let payload = null;
    try { payload = text ? JSON.parse(text) : null; } catch { payload = null; }
    if (!response.ok) {
      throw new Error(payload?.error || `Review broker returned HTTP ${response.status}.`);
    }
    return payload;
  } finally {
    clearTimeout(timer);
  }
}

export async function brokerIngestFindings(review, document) {
  const id = encodeURIComponent(review?.id || brokerReviewId());
  const payload = await brokerRequest(`/v1/reviews/${id}/library/ingest`, {
    method: "POST",
    body: { document },
    timeoutMs: 180000,
  });
  return payload?.provenance || null;
}

export function brokerVaultIndex(reviewIds = []) {
  try {
    const id = brokerReviewId();
    if (!id || !reviewIds.includes(id)) return [];
    return Array.isArray(brokerBootstrap()?.vault_index) ? brokerBootstrap().vault_index : [];
  } catch {
    return [];
  }
}

export function brokerVaultPlaceholders() {
  try {
    return Array.isArray(brokerBootstrap()?.vault_placeholders) ? brokerBootstrap().vault_placeholders : [];
  } catch {
    return [];
  }
}
