import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt", "vendor",
  "target", ".venv", "venv", "__pycache__", ".review", ".review-evidence", "_decompiled",
]);

const COPYLEFT = [
  { pattern: /\bAGPL/i, severity: "high", label: "AGPL" },
  { pattern: /\bGPL-?[23]/i, severity: "high", label: "GPL" },
  { pattern: /\bSSPL/i, severity: "high", label: "SSPL" },
  { pattern: /\bLGPL/i, severity: "medium", label: "LGPL" },
  { pattern: /\bMPL/i, severity: "medium", label: "MPL" },
  { pattern: /\bEPL/i, severity: "medium", label: "EPL" },
  { pattern: /\bCDDL/i, severity: "medium", label: "CDDL" },
];

function walk(root) {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < 40000) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
      } else if (entry.isFile()) {
        files.push(full);
      }
    }
  }
  return files;
}

function read(file, max = 32 * 1024 * 1024) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > max) return null;
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

function relative(repo, file) {
  return path.relative(repo, file).split(path.sep).join("/");
}

function lineAt(text, pattern) {
  const lines = String(text || "").split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    if (pattern.test(lines[index])) return { line: index + 1, excerpt: lines[index].trim().slice(0, 300) };
  }
  return { line: 1, excerpt: "" };
}

function licenseValue(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(licenseValue).filter(Boolean).join(", ");
  if (value && typeof value === "object") return value.type || value.name || null;
  return null;
}

function licenseFinding({ repo, file, line, excerpt, packageName, license, severity, ruleId, title, impact, recommendation, confidence = "high" }) {
  return {
    rule_id: ruleId,
    severity,
    category: "dependencies",
    title,
    impact,
    evidence: [{
      path: relative(repo, file),
      line_start: line,
      line_end: line,
      excerpt: `${packageName}${license ? `: ${license}` : ""}`,
      claim: "The dependency license was read from the lockfile or manifest.",
    }],
    recommendation,
    effort: "S",
    owner: "Legal",
    verification: "Confirm the license with the package metadata and update the dependency or the license policy.",
    confidence,
    status: "needs_validation",
  };
}

export function licenseFindings(repo) {
  if (!repo) return [];
  const findings = [];
  const seen = new Set();
  let unknownCount = 0;
  let copyleftCount = 0;
  const add = (file, packageName, license, line, excerpt) => {
    const key = `${packageName}|${license || "unknown"}`;
    if (seen.has(key)) return;
    seen.add(key);
    const value = licenseValue(license);
    if (!value) {
      if (unknownCount >= 20) return;
      unknownCount += 1;
      findings.push(licenseFinding({
        repo, file, line, excerpt: excerpt || packageName, packageName, license: null,
        severity: "low", ruleId: "det.license.unknown",
        title: `Dependency license is unknown: ${packageName}`,
        impact: "The dependency has no declared license. Redistribution terms are unclear.",
        recommendation: "Confirm the license with the upstream project and record it in the dependency policy.",
        confidence: "medium",
      }));
      return;
    }
    const copyleft = COPYLEFT.find((item) => item.pattern.test(value));
    if (!copyleft) return;
    if (copyleftCount >= 20) return;
    copyleftCount += 1;
    findings.push(licenseFinding({
      repo, file, line, excerpt: excerpt || `${packageName}: ${value}`, packageName, license: value,
      severity: copyleft.severity, ruleId: "det.license.copyleft",
      title: `Copyleft dependency license: ${packageName} (${copyleft.label})`,
      impact: `${packageName} is distributed under ${value}. ${copyleft.label} terms can require source disclosure or impose distribution obligations on the combined work.`,
      recommendation: "Review the obligation with legal. Replace the dependency, isolate it behind a process boundary, or obtain a commercial license.",
    }));
  };

  for (const file of walk(repo)) {
    const base = path.basename(file).toLowerCase();
    const text = read(file);
    if (!text) continue;
    if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
      try {
        const lock = JSON.parse(text);
        for (const [key, value] of Object.entries(lock.packages || {})) {
          if (!key || !key.startsWith("node_modules/")) continue;
          const name = key.replace(/^node_modules\//, "").replace(/.*node_modules\//, "");
          add(file, name, value?.license, lineAt(text, new RegExp(`"${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`)).line, name);
        }
      } catch { /* ignore */ }
      continue;
    }
    if (base === "composer.lock") {
      try {
        const lock = JSON.parse(text);
        for (const item of [...(lock.packages || []), ...(lock["packages-dev"] || [])]) {
          add(file, item.name, item.license, lineAt(text, new RegExp(`"name"\\s*:\\s*"${String(item.name).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`)).line, item.name);
        }
      } catch { /* ignore */ }
      continue;
    }
    if (base === "cargo.toml" || base === "pyproject.toml") {
      const match = text.match(/^\s*license\s*=\s*["']([^"']+)["']/m);
      if (match) {
        add(file, path.basename(path.dirname(file)), match[1], lineAt(text, /^\s*license\s*=/m).line, `license: ${match[1]}`);
      }
    }
  }
  return findings;
}
