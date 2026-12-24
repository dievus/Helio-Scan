import fs from "node:fs";
import path from "node:path";
import { reviewDir } from "../config.js";
import { detectSecrets } from "./detector.js";
import { createSecretIndex, redactText } from "./firewall.js";
import { captureSecretHit } from "../vault-capture.js";

// One-time cleanup for reviews created before the credential firewall. It
// captures any remaining values into the Vault, then rewrites the artifacts
// with placeholders. It never logs a raw value.

const ARTIFACTS = [
  "findings.json",
  "context.json",
  "llm-findings.json",
  "report.html",
  "poc-pack.md",
  "remediation.patch",
  "dynamic-verification.json",
  "evidence.json",
];

const MAX_BYTES = 20 * 1024 * 1024;

export function backfillReviewSecrets({ store, review, dryRun = false }) {
  if (!review?.id) return { files: 0, hits: 0, stored: 0 };
  const directory = reviewDir(review.id);
  const hits = [];
  const files = [];

  for (const name of ARTIFACTS) {
    const file = path.join(directory, name);
    let stat;
    try {
      stat = fs.statSync(file);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.size > MAX_BYTES) continue;
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const found = detectSecrets(text, { path: name, source: "backfill" });
    if (!found.length) continue;
    files.push({ file, name, text });
    hits.push(...found);
  }

  const logText = (Array.isArray(review.logs) ? review.logs : []).map((item) => String(item?.message || "")).join("\n");
  hits.push(...detectSecrets(logText, { path: "logs", source: "backfill" }));

  if (!hits.length) return { files: 0, hits: 0, stored: 0 };
  if (dryRun) return { files: files.length, hits: hits.length, stored: 0, dryRun: true };

  const entries = [];
  for (const hit of hits) {
    try {
      const captured = captureSecretHit({ review, hit, source: "backfill" });
      if (captured) entries.push(captured);
    } catch {
      // If the Vault write fails, the artifact rewrite still removes the raw
      // value. The generic placeholder is safer than leaving it in place.
    }
  }

  const index = createSecretIndex({ reviewId: review.id, hits, entries });
  let changed = 0;
  for (const item of files) {
    const redacted = redactText(item.text, index, { source: "backfill" });
    if (redacted === item.text) continue;
    const temporary = `${item.file}.${process.pid}.tmp`;
    fs.writeFileSync(temporary, redacted, "utf8");
    fs.renameSync(temporary, item.file);
    changed += 1;
  }

  const logs = Array.isArray(review.logs) ? review.logs : [];
  const safeLogs = logs.map((item) => ({
    ...item,
    message: redactText(item.message, index, { source: "backfill" }),
  }));
  if (JSON.stringify(safeLogs) !== JSON.stringify(logs)) {
    store.update(review.id, { logs: safeLogs });
    changed += 1;
  }

  return { files: changed, hits: hits.length, stored: entries.length };
}

export function backfillAllReviewSecrets({ store, dryRun = false }) {
  const totals = { reviews: 0, files: 0, hits: 0, stored: 0, skipped: 0 };
  for (const review of store.list()) {
    if (["running", "queued"].includes(review.status)) {
      totals.skipped += 1;
      continue;
    }
    if (review.expires_at && Date.parse(review.expires_at) <= Date.now()) {
      totals.skipped += 1;
      continue;
    }
    try {
      const result = backfillReviewSecrets({ store, review, dryRun });
      totals.reviews += 1;
      totals.files += result.files;
      totals.hits += result.hits;
      totals.stored += result.stored;
    } catch {
      totals.skipped += 1;
    }
  }
  return totals;
}
