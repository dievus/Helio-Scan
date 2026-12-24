import fs from "node:fs";
import path from "node:path";
import { parse as parseYaml } from "yaml";

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt", "vendor",
  "target", ".venv", "venv", "__pycache__", ".review", ".review-evidence", "_decompiled",
]);

const SECRET_NAME = /(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)/i;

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

function read(file, max = 2 * 1024 * 1024) {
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

function finding({ repo, file, line, excerpt, ruleId, severity, title, impact, recommendation, confidence = "high" }) {
  return {
    rule_id: ruleId,
    severity,
    category: "security",
    title,
    impact,
    evidence: [{
      path: relative(repo, file),
      line_start: line,
      line_end: line,
      excerpt,
      claim: "The container or orchestration manifest was inspected directly.",
    }],
    recommendation,
    effort: "S",
    owner: "Platform",
    verification: "Re-run the container checks after the manifest change and verify the running configuration.",
    confidence,
    status: "needs_validation",
  };
}

function imageIsPinned(image) {
  const value = String(image || "");
  if (value.includes("@sha256:")) return true;
  const last = value.split("/").pop() || "";
  return last.includes(":") && !/:latest$/i.test(last);
}

export function containerImageReferences(repo) {
  if (!repo) return [];
  const references = [];
  for (const file of walk(repo)) {
    const base = path.basename(file).toLowerCase();
    const text = read(file);
    if (!text) continue;
    if (base === "dockerfile" || base === "containerfile" || base.endsWith(".dockerfile")) {
      for (const match of text.matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/gim)) {
        if (match[1] !== "scratch" && !match[1].startsWith("$")) {
          references.push({ image: match[1], file, line: lineAt(text, new RegExp(`^\\s*FROM\\s+.*${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`, "mi")).line });
        }
      }
      continue;
    }
    if (/^(?:docker-)?compose[^/]*\.ya?ml$/i.test(base) || base === "compose.yml" || base === "compose.yaml") {
      let manifest;
      try { manifest = parseYaml(text); } catch { manifest = null; }
      if (manifest?.services && typeof manifest.services === "object") {
        for (const service of Object.values(manifest.services)) {
          if (service?.image) references.push({ image: service.image, file, line: lineAt(text, new RegExp(`image:\\s*["']?${String(service.image).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)).line });
        }
      } else {
        for (const match of text.matchAll(/^\s*image:\s*["']?([^"'\s#]+)/gm)) references.push({ image: match[1], file, line: lineAt(text, new RegExp(`image:\\s*["']?${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)).line });
      }
      continue;
    }
    if (/\.ya?ml$/i.test(base) && /kind:\s*(?:Deployment|StatefulSet|DaemonSet|Pod|Job|CronJob)/i.test(text)) {
      for (const match of text.matchAll(/^\s*image:\s*["']?([^"'\s#]+)/gm)) references.push({ image: match[1], file, line: lineAt(text, new RegExp(`image:\\s*["']?${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)).line });
    }
  }
  const seen = new Set();
  return references.filter((item) => {
    const key = `${item.image}|${relative(repo, item.file)}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function dockerfileFindings(repo, file, text) {
  const findings = [];
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const from = trimmed.match(/^FROM\s+(?:--platform=\S+\s+)?(\S+)/i);
    if (from && from[1] !== "scratch" && !from[1].startsWith("$")) {
      if (!imageIsPinned(from[1])) {
        findings.push(finding({
          repo, file, line: index + 1, excerpt: trimmed,
          ruleId: "det.container.image_unpinned", severity: "medium",
          title: "Container image is not pinned by version or digest",
          impact: "The image reference can resolve to a different image over time. A compromised or replaced tag changes the build without a repository change.",
          recommendation: "Pin the image to a specific version and, preferably, a sha256 digest.",
        }));
      }
      if (/:latest$/i.test(from[1])) {
        findings.push(finding({
          repo, file, line: index + 1, excerpt: trimmed,
          ruleId: "det.container.image_latest", severity: "low",
          title: "Container image uses the mutable latest tag",
          impact: "The latest tag can move without a repository change, so builds are not reproducible.",
          recommendation: "Pin the image to a specific version or digest.",
        }));
      }
    }
    if (/^ADD\s+https?:\/\//i.test(trimmed)) {
      findings.push(finding({
        repo, file, line: index + 1, excerpt: trimmed,
        ruleId: "det.container.add_remote", severity: "medium",
        title: "Dockerfile adds a remote URL without verification",
        impact: "ADD downloads the URL at build time. A compromised remote or a changed response injects content into the image without a lockfile or checksum.",
        recommendation: "Download the artifact with RUN curl and verify a pinned checksum before use.",
      }));
    }
    const secret = trimmed.match(/^(?:ARG|ENV)\s+([A-Za-z_][A-Za-z0-9_]*)[=\s]+["']?([^"'\s]+)/i);
    if (secret && SECRET_NAME.test(secret[1]) && !/^\$\{?[A-Za-z_]/.test(secret[2]) && secret[2].length > 3) {
      findings.push(finding({
        repo, file, line: index + 1, excerpt: `${secret[1]}=[redacted]`,
        ruleId: "det.container.secret_literal", severity: "high",
        title: `Container build embeds a literal secret in ${secret[1]}`,
        impact: "Build arguments and environment variables are stored in image history and can be recovered from the image. A literal secret here is exposed to anyone who can pull the image.",
        recommendation: "Pass secrets at runtime through a secret manager or BuildKit secret mount, never as ARG or ENV literals.",
      }));
    }
  }
  return findings;
}

function composeFindings(repo, file, text) {
  const findings = [];
  const lines = text.split(/\r?\n/);
  const checks = [
    { re: /^\s*privileged:\s*true\s*$/i, ruleId: "det.container.privileged", severity: "high", title: "Compose service runs privileged", impact: "A privileged container has all capabilities and can access host devices, making container escape and host compromise much easier.", recommendation: "Remove privileged: true and grant only the specific capabilities the service needs." },
    { re: /^\s*network_mode:\s*["']?host["']?\s*$/i, ruleId: "det.container.host_network", severity: "high", title: "Compose service uses host networking", impact: "Host networking removes the network namespace boundary. A compromised service can reach host-only services and bypass network policy.", recommendation: "Use a dedicated bridge network and publish only the required ports." },
    { re: /^\s*pid:\s*["']?host["']?\s*$/i, ruleId: "det.container.host_pid", severity: "medium", title: "Compose service shares the host PID namespace", impact: "The container can see and signal host processes, increasing the impact of a compromised service.", recommendation: "Remove pid: host." },
    { re: /^\s*ipc:\s*["']?host["']?\s*$/i, ruleId: "det.container.host_ipc", severity: "medium", title: "Compose service shares the host IPC namespace", impact: "The container can access host shared memory and IPC objects.", recommendation: "Remove ipc: host." },
    { re: /^\s*user:\s*["']?(?:root|0)(?::0)?["']?\s*$/i, ruleId: "det.container.root_user", severity: "medium", title: "Compose service runs as root", impact: "A root process inside the container has a larger blast radius against mounted volumes and the runtime.", recommendation: "Set user: to a non-root UID:GID." },
    { re: /^\s*-\s*["']?(?:SYS_ADMIN|ALL)["']?\s*$/i, ruleId: "det.container.capability", severity: "high", title: "Compose service adds a dangerous capability", impact: "SYS_ADMIN or ALL capabilities substantially weaken the container boundary.", recommendation: "Drop all capabilities and add back only the specific ones required." },
    { re: /^\s*-\s*["']?(?:seccomp|apparmor):unconfined["']?\s*$/i, ruleId: "det.container.unconfined", severity: "high", title: "Compose service disables a security profile", impact: "An unconfined seccomp or AppArmor profile removes kernel-level restrictions from the container.", recommendation: "Use the default runtime profiles or a restrictive custom profile." },
    { re: /^\s*-\s*["']?\/var\/run\/docker\.sock:/i, ruleId: "det.container.docker_socket", severity: "critical", title: "Compose service mounts the Docker socket", impact: "Access to the Docker socket is equivalent to root on the host. A compromised service can start privileged containers or read host secrets.", recommendation: "Do not mount the Docker socket. Use a restricted API proxy or a rootless remote builder." },
  ];
  let capabilityBlock = null;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const key = line.match(/^(\s*)([A-Za-z0-9_.-]+):(?:\s|$)/);
    if (key) {
      const indent = key[1].length;
      if (key[2] === "cap_add" || key[2] === "cap_drop") {
        capabilityBlock = { key: key[2], indent };
      } else if (capabilityBlock && indent <= capabilityBlock.indent) {
        capabilityBlock = null;
      }
    }
    for (const check of checks) {
      // "ALL" under cap_drop is a hardening measure, not a capability grant.
      if (check.ruleId === "det.container.capability" && capabilityBlock?.key !== "cap_add") continue;
      if (!check.re.test(line)) continue;
      findings.push(finding({
        repo, file, line: index + 1, excerpt: line.trim(),
        ruleId: check.ruleId, severity: check.severity, title: check.title, impact: check.impact, recommendation: check.recommendation,
      }));
    }
  }
  for (const match of text.matchAll(/^\s*image:\s*["']?([^"'\s#]+)/gm)) {
    if (!imageIsPinned(match[1])) {
      findings.push(finding({
        repo, file, line: lineAt(text, new RegExp(`image:\\s*["']?${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)).line,
        excerpt: `image: ${match[1]}`, ruleId: "det.container.image_unpinned", severity: "medium",
        title: "Container image is not pinned by version or digest",
        impact: "The image reference can resolve to a different image over time.",
        recommendation: "Pin the image to a specific version and, preferably, a sha256 digest.",
      }));
    }
  }
  return findings;
}

export function containerFindings(repo) {
  if (!repo) return [];
  const findings = [];
  for (const file of walk(repo)) {
    const base = path.basename(file).toLowerCase();
    const text = read(file);
    if (!text) continue;
    if (base === "dockerfile" || base === "containerfile" || base.endsWith(".dockerfile")) {
      findings.push(...dockerfileFindings(repo, file, text));
      continue;
    }
    if (/^(?:docker-)?compose[^/]*\.ya?ml$/i.test(base) || base === "compose.yml" || base === "compose.yaml") {
      findings.push(...composeFindings(repo, file, text));
    }
  }
  return findings;
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function osvSeverity(score) {
  const value = Number(score);
  if (!Number.isFinite(value)) return "medium";
  if (value >= 9) return "critical";
  if (value >= 7) return "high";
  if (value >= 4) return "medium";
  return "low";
}

export function parseOsvImageAudit(stdout) {
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return null;
  }
  const packages = [];
  for (const result of parsed.results || []) {
    for (const item of result.packages || []) {
      const vulnerabilities = item.vulnerabilities || [];
      if (!vulnerabilities.length) continue;
      const maxScore = vulnerabilities
        .flatMap((vuln) => vuln.severity || [])
        .map((severity) => Number(severity.score))
        .filter(Number.isFinite)
        .sort((a, b) => b - a)[0];
      packages.push({
        name: item.package?.name || "unknown",
        version: item.package?.version || null,
        ecosystem: item.package?.ecosystem || "container",
        severity: osvSeverity(maxScore),
        via: vulnerabilities.map((vuln) => vuln.id || vuln.summary || "container advisory").slice(0, 4),
        fix_available: false,
        fix_version: null,
      });
    }
  }
  return {
    total: packages.length,
    packages,
    counts: {
      total: packages.length,
      critical: packages.filter((pkg) => pkg.severity === "critical").length,
      high: packages.filter((pkg) => pkg.severity === "high").length,
      medium: packages.filter((pkg) => pkg.severity === "medium").length,
      low: packages.filter((pkg) => pkg.severity === "low").length,
    },
  };
}

export async function collectContainerAudit(repo, runLogged, { commandAvailable } = {}) {
  const available = commandAvailable
    ? await commandAvailable("osv-scanner", repo, runLogged)
    : true;
  if (!available) return [];
  const images = containerImageReferences(repo)
    .map((item) => item.image)
    .filter((image) => !image.startsWith("$") && !/^scratch$/i.test(image));
  const unique = [...new Set(images)].slice(0, 5);
  if (!unique.length) return [];

  // osv-scanner's image mode shells out to Docker to inspect/pull/save the
  // image. The isolated review container deliberately has no Docker socket,
  // so the command exits 127. Report one clear skip per image instead of
  // treating the sandbox boundary as a scanner failure.
  if (!fs.existsSync(process.env.DOCKER_SOCKET || "/var/run/docker.sock")) {
    return unique.map((image) => ({
      name: `Container image (${image})`,
      path: ".",
      total: 0,
      counts: { total: 0 },
      packages: [],
      skipped: true,
      error: `Image scan skipped for ${image}: the isolated review container has no Docker daemon. Source dependency scanning is unaffected.`,
    }));
  }

  const audits = [];
  for (const image of unique) {
    const result = await runLogged(
      `osv-scanner scan image --format json ${shellQuote(image)}`,
      repo,
      180000,
      32 * 1024 * 1024,
      { kind: "audit", tool: "osv-scanner" },
    );
    const parsed = parseOsvImageAudit(result.stdout);
    if (!parsed) {
      audits.push({
        name: `Container image (${image})`,
        path: ".",
        total: 0,
        counts: { total: 0 },
        packages: [],
        error: `osv-scanner image scan did not return parseable JSON for ${image}.`,
      });
      continue;
    }
    audits.push({
      name: `Container image (${image})`,
      path: ".",
      total: parsed.total,
      counts: parsed.counts,
      packages: parsed.packages,
      command_status: result.status,
    });
  }
  return audits;
}
