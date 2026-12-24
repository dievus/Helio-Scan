import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { detectApplication } from "./application-cve.js";

const CATALOG_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../review-kit/data/application-advisories.json",
);

function catalogMapping(product) {
  try {
    const catalog = JSON.parse(fs.readFileSync(CATALOG_PATH, "utf8"));
    const value = String(product || "").toLowerCase();
    return (catalog.advisories || []).find((advisory) => (
      [advisory.product, ...(advisory.aliases || [])]
        .filter(Boolean)
        .some((alias) => {
          const normalized = String(alias).toLowerCase();
          return value === normalized || value.endsWith(`/${normalized}`) || value.includes(normalized);
        })
    )) || null;
  } catch {
    return null;
  }
}

function severityFrom(advisory) {
  const scores = (advisory.severity || [])
    .map((item) => Number(item.score))
    .filter(Number.isFinite)
    .sort((a, b) => b - a);
  const score = scores[0];
  if (Number.isFinite(score)) {
    if (score >= 9) return "critical";
    if (score >= 7) return "high";
    if (score >= 4) return "medium";
    return "low";
  }
  const label = String(advisory.database_specific?.severity || "").toLowerCase();
  if (["critical", "high", "medium", "low"].includes(label)) return label;
  return "medium";
}

function fixedVersions(advisory) {
  const versions = [];
  for (const affected of advisory.affected || []) {
    for (const range of affected.ranges || []) {
      for (const event of range.events || []) {
        if (event.fixed) versions.push(event.fixed);
      }
    }
  }
  return [...new Set(versions)];
}

export function normalizeOsvAdvisories(payload) {
  const vulns = Array.isArray(payload?.vulns) ? payload.vulns : [];
  return vulns.map((advisory) => ({
    id: advisory.id || null,
    summary: advisory.summary || advisory.details?.slice(0, 240) || "Application advisory",
    details: advisory.details || "",
    severity: severityFrom(advisory),
    fixed: fixedVersions(advisory)[0] || null,
    aliases: advisory.aliases || [],
    references: (advisory.references || []).map((reference) => (
      typeof reference === "string" ? reference : reference.url
    )).filter(Boolean),
  })).filter((advisory) => advisory.id);
}

export async function collectApplicationAudit(repo, { fetchImpl = globalThis.fetch, timeoutMs = 8000, onCommand = () => {} } = {}) {
  const app = detectApplication(repo);
  if (!app) return [];
  const mapping = catalogMapping(app.product);
  if (!mapping?.package || !mapping?.ecosystem) return [];
  if (typeof fetchImpl !== "function") {
    return [{
      name: "Application advisory audit",
      path: ".",
      total: 0,
      counts: { total: 0 },
      packages: [],
      error: "The runtime does not provide fetch; application advisory lookup was skipped.",
    }];
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    onCommand({ phase: "start", command: `OSV application query ${mapping.package}@${app.version}`, kind: "audit", tool: "osv" });
    const response = await fetchImpl("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        version: app.version,
        package: { name: mapping.package, ecosystem: mapping.ecosystem },
      }),
      signal: controller.signal,
    });
    if (!response?.ok) {
      throw new Error(`OSV application query returned HTTP ${response?.status || "unknown"}`);
    }
    const payload = await response.json();
    const advisories = normalizeOsvAdvisories(payload);
    onCommand({ phase: "finish", command: `OSV application query ${mapping.package}@${app.version}`, status: "completed", kind: "audit", tool: "osv" });
    return [{
      name: "Application advisory audit",
      path: ".",
      total: advisories.length,
      counts: {
        total: advisories.length,
        critical: advisories.filter((advisory) => advisory.severity === "critical").length,
        high: advisories.filter((advisory) => advisory.severity === "high").length,
        medium: advisories.filter((advisory) => advisory.severity === "medium").length,
        low: advisories.filter((advisory) => advisory.severity === "low").length,
      },
      packages: advisories.map((advisory) => ({
        name: mapping.package,
        version: app.version,
        ecosystem: mapping.ecosystem,
        severity: advisory.severity,
        via: [advisory.id],
        fix_available: Boolean(advisory.fixed),
        fix_version: advisory.fixed,
      })),
      advisories,
      product: app.product,
      version: app.version,
    }];
  } catch (error) {
    onCommand({ phase: "finish", command: `OSV application query ${mapping.package}@${app.version}`, status: "failed", kind: "audit", tool: "osv" });
    return [{
      name: "Application advisory audit",
      path: ".",
      total: 0,
      counts: { total: 0 },
      packages: [],
      error: `Application advisory lookup failed: ${String(error?.message || error).slice(0, 300)}`,
    }];
  } finally {
    clearTimeout(timer);
  }
}
