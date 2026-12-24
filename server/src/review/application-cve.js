import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DATA_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../review-kit/data",
);
const CATALOG_PATH = path.join(DATA_DIR, "application-advisories.json");
const PATCH_DIR = path.join(DATA_DIR, "patches");

let catalogCache = null;

function loadCatalog() {
  if (catalogCache) return catalogCache;
  try {
    const parsed = JSON.parse(fs.readFileSync(CATALOG_PATH, "utf8"));
    catalogCache = Array.isArray(parsed.advisories) ? parsed.advisories : [];
  } catch {
    catalogCache = [];
  }
  return catalogCache;
}

function read(file) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > 1024 * 1024) return null;
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

function firstVersion(text) {
  return String(text || "").match(/\bv?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\b/)?.[1] || null;
}

export function loadPatchContext(cve) {
  if (!cve) return null;
  for (const extension of [".patch", ".diff"]) {
    const text = read(path.join(PATCH_DIR, `${cve}${extension}`));
    if (text) return text.split(/\r?\n/).slice(0, 120).join("\n");
  }
  return null;
}

function parseVersion(value) {
  const match = String(value || "").match(/(\d+)\.(\d+)\.(\d+)(?:[-+]([0-9A-Za-z.-]+))?/);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || null,
    raw: match[0],
  };
}

function compareVersions(left, right) {
  for (const key of ["major", "minor", "patch"]) {
    if (left[key] !== right[key]) return left[key] < right[key] ? -1 : 1;
  }
  if (left.prerelease === right.prerelease) return 0;
  if (!left.prerelease) return 1;
  if (!right.prerelease) return -1;
  return String(left.prerelease).localeCompare(String(right.prerelease));
}

function versionInRange(version, range) {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  return String(range || "")
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean)
    .every((part) => {
      const match = part.match(/^(<=|>=|==|=|<|>)?\s*v?(\d+\.\d+\.\d+)/);
      if (!match) return true;
      const target = parseVersion(match[2]);
      if (!target) return true;
      const comparison = compareVersions(parsed, target);
      switch (match[1] || "=") {
        case "<": return comparison < 0;
        case "<=": return comparison <= 0;
        case ">": return comparison > 0;
        case ">=": return comparison >= 0;
        default: return comparison === 0;
      }
    });
}

function productCandidates(repo, files) {
  const candidates = [];
  const add = (value, file, line = 1) => {
    const product = String(value || "").trim();
    if (product) candidates.push({ product, file, line });
  };

  const goMod = read(path.join(repo, "go.mod"));
  if (goMod) add(goMod.match(/^\s*module\s+(\S+)/m)?.[1], path.join(repo, "go.mod"));

  for (const [name, key] of [
    ["package.json", "name"],
    ["Chart.yaml", "name"],
    ["pyproject.toml", "name"],
    ["Cargo.toml", "name"],
    ["composer.json", "name"],
    ["pubspec.yaml", "name"],
  ]) {
    const file = path.join(repo, name);
    const text = read(file);
    if (!text) continue;
    if (name.endsWith(".json")) {
      try {
        add(JSON.parse(text)[key], file);
        continue;
      } catch {
        // Fall through to the text matcher.
      }
    }
    add(text.match(new RegExp(`^\\s*${key}\\s*[:=]\\s*["']?([^"'\\n]+)`, "m"))?.[1], file);
  }

  add(path.basename(repo).replace(/[-_](main|master|src|source)$/i, ""), repo, 1);
  return candidates;
}

function versionCandidates(repo) {
  const candidates = [];
  const add = (value, file, line = 1) => {
    const version = firstVersion(value);
    if (version) candidates.push({ version, file, line });
  };

  const versionFile = path.join(repo, "VERSION");
  const versionText = read(versionFile);
  if (versionText) add(versionText.split(/\r?\n/)[0], versionFile, 1);

  for (const [name, patterns] of [
    ["Makefile", [/^\s*(?:GITEA_)?VERSION\s*[:?]?=\s*(\S+)/m]],
    ["package.json", [/"version"\s*:\s*"([^"]+)"/]],
    ["Chart.yaml", [/^\s*appVersion\s*:\s*["']?([^"'\s]+)/m, /^\s*version\s*:\s*["']?([^"'\s]+)/m]],
    ["pyproject.toml", [/^\s*version\s*=\s*["']([^"']+)/m]],
    ["Cargo.toml", [/^\s*version\s*=\s*["']([^"']+)/m]],
    ["composer.json", [/"version"\s*:\s*"([^"]+)"/]],
    ["pubspec.yaml", [/^\s*version\s*:\s*["']?([^"'\s]+)/m]],
  ]) {
    const file = path.join(repo, name);
    const text = read(file);
    if (!text) continue;
    for (const pattern of patterns) {
      const match = text.match(pattern);
      if (match) {
        add(match[1], file, text.slice(0, match.index).split(/\r?\n/).length);
        break;
      }
    }
  }

  for (const name of ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]) {
    const file = path.join(repo, name);
    const text = read(file);
    if (!text) continue;
    const match = text.match(/image:\s*["']?([^"'\s]+\/[^"'\s:]+):v?(\d+\.\d+\.\d+)/);
    if (match) add(match[2], file, text.slice(0, match.index).split(/\r?\n/).length);
  }

  return candidates;
}

function productMatches(candidate, advisory) {
  const value = String(candidate || "").toLowerCase();
  if (!value) return false;
  const aliases = [advisory.product, ...(advisory.aliases || [])]
    .map((alias) => String(alias).toLowerCase())
    .filter(Boolean);
  return aliases.some((alias) => (
    value === alias
    || value.endsWith(`/${alias}`)
    || value.includes(alias)
  ));
}

function relative(repo, file) {
  return path.relative(repo, file).split(path.sep).join("/");
}

/**
 * Deterministic application-version audit.
 *
 * Dependency audits answer "is a library vulnerable". This answers "is the
 * application itself at a version with a known advisory". The catalog is data,
 * not code, so new application advisories can be added without changing the
 * review pipeline.
 */
export function detectApplication(repo) {
  const products = productCandidates(repo);
  const versions = versionCandidates(repo);
  if (!products.length || !versions.length) return null;
  return {
    product: products[0].product,
    version: versions[0].version,
    productEvidence: products[0],
    versionEvidence: versions[0],
    products,
    versions,
  };
}

export function applicationCveFindings(repo, context = {}) {
  if (!repo) return [];
  const advisories = loadCatalog();
  if (!advisories.length) return [];

  const products = productCandidates(repo);
  const versions = versionCandidates(repo);
  if (!products.length || !versions.length) return [];

  const findings = [];
  for (const advisory of advisories) {
    const product = products.find((candidate) => productMatches(candidate.product, advisory));
    if (!product) continue;
    const version = versions.find((candidate) => versionInRange(candidate.version, advisory.affected));
    if (!version) continue;
    findings.push({
      rule_id: "det.app.cve",
      severity: advisory.severity || "high",
      category: "security",
      title: `${advisory.id}: ${advisory.title}`,
      impact: `${product.product} ${version.version} is in the affected range ${advisory.affected}. ${advisory.impact}`,
      evidence: [{
        path: relative(repo, version.file),
        line_start: version.line,
        line_end: version.line,
        excerpt: `${path.basename(version.file)}: ${version.version}`,
        claim: `${product.product} ${version.version} matches ${advisory.id} (${advisory.affected}).`,
      }],
      recommendation: advisory.recommendation,
      effort: "M",
      owner: "Application",
      verification: `Confirm the deployed version is at least ${advisory.fixed} and that the fix commit is present.`,
      confidence: "high",
      status: "needs_validation",
      cve: advisory.id,
      references: advisory.references || [],
      cwe: advisory.cwe || null,
      patch_urls: advisory.patch_urls || [],
      patch_context: loadPatchContext(advisory.id),
    });
  }

  const app = detectApplication(repo);
  const osvAdvisories = Array.isArray(context.application_advisories)
    ? context.application_advisories
    : (Array.isArray(context.audits) ? context.audits : [])
      .find((audit) => audit.name === "Application advisory audit")?.advisories || [];
  for (const advisory of osvAdvisories) {
    if (!advisory?.id) continue;
    if (findings.some((finding) => finding.cve === advisory.id)) continue;
    const version = app?.version || "unknown";
    findings.push({
      rule_id: "det.app.cve",
      severity: advisory.severity || "high",
      category: "security",
      title: `${advisory.id}: ${advisory.summary || "Application advisory"}`,
      impact: `${app?.product || "The application"} ${version} matches ${advisory.id}${advisory.fixed ? `; the fixed version is ${advisory.fixed}` : ""}. ${advisory.details || ""}`.trim(),
      evidence: [{
        path: app ? relative(repo, app.versionEvidence.file) : ".",
        line_start: app?.versionEvidence.line || 1,
        line_end: app?.versionEvidence.line || 1,
        excerpt: app ? `${path.basename(app.versionEvidence.file)}: ${version}` : version,
        claim: `The application version matches ${advisory.id} from the OSV advisory feed.`,
      }],
      recommendation: advisory.fixed
        ? `Upgrade to ${advisory.fixed} or later and verify the fix is present.`
        : "Review the advisory and apply the vendor fix.",
      effort: "M",
      owner: "Application",
      verification: "Confirm the deployed version is not in the advisory's affected range.",
      confidence: "high",
      status: "needs_validation",
      cve: advisory.id,
      references: advisory.references || [],
      patch_urls: advisory.patch_urls || [],
      patch_context: loadPatchContext(advisory.id),
    });
  }
  return findings;
}
