import { detectSecrets, isProbablyBinary } from "./detector.js";

const MAX_SCAN_BYTES = 25 * 1024 * 1024;

// Binary artifacts such as keystores, databases, and logs still contain
// printable strings. Extract those strings so the secret detector can inspect
// them without treating the whole buffer as UTF-8 text.
export function printableStrings(buffer, minLength = 6) {
  if (!buffer?.length) return "";
  const text = buffer.toString("latin1");
  const matches = text.match(new RegExp(`[\\x20-\\x7E]{${Math.max(4, Number(minLength) || 6)},}`, "g")) || [];
  return matches.join("\n");
}

export function scanBufferForSecrets(buffer, relativePath, { maxBytes = MAX_SCAN_BYTES } = {}) {
  if (!buffer?.length) return { skipped: "empty", binary: false, hits: [] };
  if (buffer.length > maxBytes) return { skipped: "too_large", binary: false, hits: [] };
  const binary = isProbablyBinary(buffer);
  const text = binary ? printableStrings(buffer) : buffer.toString("utf8");
  if (!text) return { skipped: null, binary, hits: [] };
  return {
    skipped: null,
    binary,
    hits: detectSecrets(text, { path: relativePath, source: "sensitive-file" }),
  };
}

export function redactSecretHit(hit, relativePath) {
  return {
    path: relativePath,
    kind: hit.kind || "secret",
    confidence: hit.confidence || "medium",
    line: Number(hit.line) || 1,
    preview: hit.preview || "<redacted>",
    fingerprint: hit.fingerprint || null,
  };
}
