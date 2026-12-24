import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { config } from "./config.js";

const PROVIDER_BY_HOST = new Map([
  ["github.com", "github"],
  ["gitlab.com", "gitlab"],
  ["bitbucket.org", "bitbucket"],
  ["gitea.com", "gitea"],
  ["codeberg.org", "gitea"],
]);

const ALLOWED_HOSTS = new Set([
  "github.com",
  "api.github.com",
  "codeload.github.com",
  "objects.githubusercontent.com",
  "gitlab.com",
  "storage.gitlab.net",
  "bitbucket.org",
  "api.bitbucket.org",
  "bbuseruploads.s3.amazonaws.com",
  "gitea.com",
  "codeberg.org",
]);

const ALLOWED_HOST_SUFFIXES = [
  ".githubusercontent.com",
  ".gitlab.net",
  ".r2.cloudflarestorage.com",
  ".s3.amazonaws.com",
];

function downloadHostAllowed(host) {
  return ALLOWED_HOSTS.has(host) || ALLOWED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

function normalizeHost(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/^\[/, "")
    .replace(/\]$/, "")
    .replace(/\.+$/, "");
}

function internalHostEntries() {
  const entries = Array.isArray(config.repoImportAllowedHosts) ? config.repoImportAllowedHosts : [];
  return entries.map((entry) => {
    const raw = String(entry || "").trim();
    if (!raw) return null;
    const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
    try {
      const parsed = new URL(withScheme);
      const host = normalizeHost(parsed.hostname);
      if (!host) return null;
      return {
        host,
        port: parsed.port || (parsed.protocol === "https:" ? "443" : "80"),
        protocol: parsed.protocol.toLowerCase(),
      };
    } catch {
      return null;
    }
  }).filter(Boolean);
}

function matchInternalHost(parsed) {
  const host = normalizeHost(parsed?.hostname);
  const port = parsed?.port || (parsed?.protocol === "https:" ? "443" : "80");
  return internalHostEntries().find((entry) => entry.host === host && entry.port === port) || null;
}

function assertAllowed(url, allowed) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("Enter a valid repository URL.");
  }
  const internal = matchInternalHost(parsed);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && internal)) {
    throw new Error("Repository URLs must use https. HTTP is only allowed for administrator-allowlisted internal hosts.");
  }
  if (parsed.username || parsed.password) throw new Error("Repository URLs cannot include credentials.");
  if (parsed.port && parsed.port !== "443" && !internal) throw new Error("Repository URLs must use the default HTTPS port.");
  const host = normalizeHost(parsed.hostname);
  if (!host) throw new Error("Enter a valid repository URL.");
  // An explicitly allowlisted internal host may be an IP address and may use
  // a non-default port. Everything else must be a public provider hostname.
  if (internal) return parsed;
  if (net.isIP(host)) throw new Error("Enter a valid repository URL.");
  // Accept a www alias only when the canonical provider host is allowlisted;
  // do not strip www from arbitrary hosts.
  const candidates = host.startsWith("www.") ? [host, host.slice(4)] : [host];
  const normalizedAllowed = allowed ? new Set([...allowed].map((entry) => normalizeHost(entry))) : null;
  const permitted = candidates.some((candidate) => (
    normalizedAllowed ? normalizedAllowed.has(candidate) : downloadHostAllowed(candidate)
  ));
  if (!permitted) {
    throw new Error(`Unsupported repository host: ${host}. Use GitHub, GitLab, Bitbucket, Gitea, or Codeberg, or add the host to REPO_IMPORT_ALLOWED_HOSTS.`);
  }
  return parsed;
}

async function fetchWithTimeout(url, { headers = {}, timeoutMs = 30000, allowed = null } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let current = assertAllowed(url, allowed).href;
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const response = await fetch(current, {
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "HelioScan-Code-Review/1.0",
          ...headers,
        },
      });
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");
        if (!location) throw new Error("The repository host returned an invalid redirect.");
        current = assertAllowed(new URL(location, current).href, allowed).href;
        continue;
      }
      return response;
    }
    throw new Error("The repository host redirected too many times.");
  } finally {
    clearTimeout(timer);
  }
}

async function readJson(url, options = {}) {
  const response = await fetchWithTimeout(url, options);
  if (!response.ok) {
    if (response.status === 404) throw new Error("Repository not found. Only public repositories are supported.");
    if (response.status === 401 || response.status === 403) {
      throw new Error("The repository provider refused the request. It may be private or rate-limited.");
    }
    throw new Error(`Repository provider returned HTTP ${response.status}.`);
  }
  const text = await response.text();
  if (text.length > 2 * 1024 * 1024) throw new Error("Repository metadata response was too large.");
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("The repository provider returned invalid metadata.");
  }
}

async function downloadArchive(url, destination, maxBytes) {
  const response = await fetchWithTimeout(url, { timeoutMs: 120000 });
  if (!response.ok) {
    throw new Error(`Could not download the repository archive (HTTP ${response.status}).`);
  }
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Error("Repository archive exceeds the upload limit.");
  }
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  const handle = await fs.promises.open(destination, "w");
  let total = 0;
  try {
    if (response.body) {
      for await (const chunk of response.body) {
        total += chunk.length;
        if (total > maxBytes) throw new Error("Repository archive exceeds the upload limit.");
        await handle.write(chunk);
      }
    }
    return total;
  } catch (error) {
    try { await handle.close(); } catch { /* ignore */ }
    try { fs.rmSync(destination, { force: true }); } catch { /* ignore */ }
    throw error;
  } finally {
    try { await handle.close(); } catch { /* ignore */ }
  }
}

function decodeSegment(segment) {
  let decoded;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    throw new Error("The repository URL contains an invalid path segment.");
  }
  if (decoded.includes("/") || decoded.includes("\\") || decoded.includes("\0")) {
    throw new Error("The repository URL contains an invalid path segment.");
  }
  return decoded;
}

function splitRepoPath(segments) {
  const cleaned = segments.filter(Boolean);
  const branchIndex = cleaned.findIndex((segment) => ["tree", "src", "-"].includes(segment));
  let branch = null;
  let pathSegments = cleaned;
  if (branchIndex > 0) {
    const next = cleaned[branchIndex + 1];
    if (["tree", "src", "blob"].includes(next)) {
      branch = cleaned[branchIndex + 2] ? decodeURIComponent(cleaned[branchIndex + 2]) : null;
    } else {
      branch = next ? decodeURIComponent(next) : null;
    }
    pathSegments = cleaned.slice(0, branchIndex);
  }
  const pathValue = pathSegments.join("/").replace(/\.git$/i, "");
  const parts = pathValue.split("/").filter(Boolean);
  return { path: pathValue, parts, branch };
}

export async function importPublicRepo({ repoUrl, destination, maxBytes }) {
  const parsed = assertAllowed(repoUrl, new Set(PROVIDER_BY_HOST.keys()));
  const internal = matchInternalHost(parsed);
  const host = normalizeHost(parsed.hostname).replace(/^www\./, "");
  const provider = internal ? "gitea" : PROVIDER_BY_HOST.get(host);
  if (!provider) throw new Error(`Unsupported repository host: ${host}.`);
  const baseUrl = internal ? `${parsed.protocol}//${parsed.host}` : `https://${host}`;
  const segments = parsed.pathname.split("/").filter(Boolean).map((segment) => decodeSegment(segment));
  const { path: repoPath, parts, branch: urlBranch } = splitRepoPath(segments);
  if (parts.length < 2) throw new Error("Repository URL must include an owner and repository name.");
  const owner = parts[0];
  const repo = parts[parts.length - 1];
  if (!/^[A-Za-z0-9._-]+$/.test(owner)) throw new Error("The repository owner is not valid.");
  if (!/^[A-Za-z0-9._-]+$/.test(repo)) throw new Error("The repository name is not valid.");
  const encodedPath = parts.map((part) => encodeURIComponent(part)).join("/");

  let branch = urlBranch;
  let archiveUrl;
  if (provider === "github") {
    const data = await readJson(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, {
      headers: { Accept: "application/vnd.github+json" },
    });
    branch = branch || data.default_branch || "main";
    archiveUrl = `https://codeload.github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/zip/refs/heads/${encodeURIComponent(branch)}`;
  } else if (provider === "gitlab") {
    const data = await readJson(`https://gitlab.com/api/v4/projects/${encodeURIComponent(repoPath)}`);
    branch = branch || data.default_branch || "main";
    archiveUrl = `https://gitlab.com/${encodedPath}/-/archive/${encodeURIComponent(branch)}/${encodeURIComponent(repo)}-${encodeURIComponent(branch)}.zip`;
  } else if (provider === "bitbucket") {
    const data = await readJson(`https://api.bitbucket.org/2.0/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`);
    branch = branch || data.mainbranch?.name || "main";
    archiveUrl = `https://bitbucket.org/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/get/${encodeURIComponent(branch)}.zip`;
  } else {
    const data = await readJson(`${baseUrl}/api/v1/repos/${encodedPath}`);
    branch = branch || data.default_branch || "main";
    archiveUrl = `${baseUrl}/api/v1/repos/${encodedPath}/archive/${encodeURIComponent(branch)}.zip`;
  }

  const size = await downloadArchive(archiveUrl, destination, maxBytes);
  return {
    provider,
    host,
    branch,
    repo,
    owner,
    path: repoPath,
    filename: `${repo}.zip`,
    size,
  };
}

export function validateRepoUrl(value) {
  return assertAllowed(value, new Set(PROVIDER_BY_HOST.keys())).href;
}

export { assertAllowed, matchInternalHost, internalHostEntries };
