import fs from "node:fs";
import path from "node:path";

const CHECKPOINT = "llm-checkpoint.json";

// A completed AI pass must survive a later timeout, retry, or resumed scan.
// The raw llm-findings.json can be overwritten by a partial pass, so keep a
// dedicated non-empty checkpoint and fall back to it before the final merge.
export function saveLlmCheckpoint(reviewDir, document) {
  if (!reviewDir || !Array.isArray(document?.findings) || !document.findings.length) return false;
  try {
    fs.mkdirSync(reviewDir, { recursive: true });
    fs.writeFileSync(path.join(reviewDir, CHECKPOINT), `${JSON.stringify(document, null, 2)}\n`, "utf8");
    return true;
  } catch {
    return false;
  }
}

export function loadLlmCheckpoint(reviewDir) {
  if (!reviewDir) return null;
  for (const name of [CHECKPOINT, "llm-findings.json"]) {
    const file = path.join(reviewDir, name);
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
      if (Array.isArray(parsed?.findings) && parsed.findings.length) return parsed;
    } catch {
      // Try the next checkpoint source.
    }
  }
  return null;
}
