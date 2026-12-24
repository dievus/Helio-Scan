import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanBufferForSecrets } from "../secrets/scan.js";

function finding({ repo, file, line, excerpt, ruleId, severity, title, impact, recommendation, confidence = "high" }) {
  return {
    rule_id: ruleId,
    severity,
    category: "security",
    title,
    impact,
    evidence: [{
      path: file ? path.relative(repo, file).split(path.sep).join("/") : ".git",
      line_start: line,
      line_end: line,
      excerpt,
      claim: "The value was found in a historical commit, not only the current working tree.",
    }],
    recommendation,
    effort: "M",
    owner: "Security",
    verification: "Rewrite the history to remove the secret, rotate it, and confirm the value is absent from every reachable commit.",
    confidence,
    status: "needs_validation",
  };
}

export function gitHistoryFindings(repo) {
  if (!repo || !fs.existsSync(path.join(repo, ".git"))) return [];
  let output = "";
  try {
    output = execFileSync("git", [
      "log", "--all", "-p", "--no-ext-diff", "--unified=0",
      "--max-count=200", "--", ".",
    ], {
      cwd: repo,
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: 20000,
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return [];
  }
  if (!output || output.length > 8 * 1024 * 1024) return [];

  const findings = [];
  const seen = new Set();
  const blocks = output.split(/\n(?=commit [0-9a-f]{7,40}\b)/i);
  for (const block of blocks) {
    const commit = block.match(/^commit\s+([0-9a-f]{7,40})/i)?.[1];
    if (!commit) continue;
    const files = [...block.matchAll(/^diff --git a\/(.+?) b\/(.+)$/gm)].map((match) => match[2]);
    const file = files[0] || null;
    const scanned = scanBufferForSecrets(Buffer.from(block, "utf8"), file || ".git");
    for (const hit of scanned.hits || []) {
      const key = `${hit.kind || "secret"}|${hit.fingerprint || hit.preview || ""}|${file || ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(finding({
        repo,
        file: file ? path.join(repo, file) : null,
        line: Number(hit.line) || 1,
        excerpt: `commit ${commit.slice(0, 12)}${file ? ` · ${file}` : ""} · ${hit.kind || "secret"} · ${hit.preview || "<redacted>"}`,
        ruleId: "det.secret.git_history",
        severity: hit.confidence === "high" ? "high" : "medium",
        title: `Secret found in git history: ${hit.kind || "credential"}`,
        impact: "A secret removed from the current tree is still recoverable from git history. Anyone with repository access can read it and reuse it until it is rotated.",
        recommendation: "Rotate the credential first, then purge the value from all reachable history with git filter-repo or BFG and force-push the rewritten history.",
        confidence: hit.confidence === "high" ? "high" : "medium",
      }));
    }
  }
  return findings;
}
