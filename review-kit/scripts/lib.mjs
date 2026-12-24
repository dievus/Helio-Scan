/**
 * Shared utilities for the review-kit collector and ecosystem adapters.
 */
import fs from "node:fs";
import path from "node:path";
import { exec } from "node:child_process";
import { promisify } from "node:util";

const execAsync = promisify(exec);

export const DEFAULT_EXCLUDES = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".review",
  ".next", ".nuxt", "vendor", "target", ".review-evidence", "_decompiled",
  ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache",
]);

// Generated demo/example reports are deliverables, not application source.
// Reviewing them pollutes file counts, prompts, findings, and the vault.
export const DEFAULT_FILE_EXCLUDES = [
  /^demo-.*\.html$/i,
];

export function readJson(file, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return fallback;
  }
}

export function tail(value, max = 6000) {
  const text = String(value ?? "");
  if (text.length <= max) return text;
  return `…[${text.length - max} chars omitted]…\n${text.slice(-max)}`;
}

export function redact(text) {
  return String(text ?? "")
    .replace(/(JWT_SECRET|MFA_ENCRYPTION_KEY|API_KEY_PEPPER|SMTP_PASS|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|OPENAI_API_KEY|AZURE_OPENAI_API_KEY|ANTHROPIC_API_KEY|BEDROCK_API_KEY|DATABASE_URL|SECRET_KEY)=([^\s]+)/gi, "$1=[REDACTED]")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, "$1[REDACTED]");
}

export async function run(command, cwd, timeout = 120000, outputLimit = 6000) {
  const started = Date.now();
  try {
    const result = await execAsync(command, {
      cwd,
      timeout,
      maxBuffer: 32 * 1024 * 1024,
      windowsHide: true,
      env: { ...process.env, CI: "1", NO_COLOR: "1" },
    });
    return {
      command,
      status: "passed",
      exit_code: 0,
      duration_ms: Date.now() - started,
      stdout: redact(tail(result.stdout, outputLimit)),
      stderr: redact(tail(result.stderr, outputLimit)),
    };
  } catch (error) {
    const timedOut = error?.killed || error?.signal === "SIGTERM";
    return {
      command,
      status: timedOut ? "timeout" : "failed",
      exit_code: typeof error?.code === "number" ? error.code : 1,
      duration_ms: Date.now() - started,
      stdout: redact(tail(error?.stdout, outputLimit)),
      stderr: redact(tail(error?.stderr || error?.message, outputLimit)),
    };
  }
}

export async function hasCommand(command, cwd) {
  const result = await run(`command -v ${command}`, cwd, 5000);
  return result.status === "passed" && Boolean(result.stdout.trim());
}

export function walkFiles(root, options = {}) {
  const maxFiles = options.maxFiles ?? 20000;
  const excludes = options.excludes ?? DEFAULT_EXCLUDES;
  const fileExcludes = options.fileExcludes ?? DEFAULT_FILE_EXCLUDES;
  const extensions = options.extensions ? new Set(options.extensions.map((ext) => ext.toLowerCase())) : null;
  const files = [];
  const stack = [root];

  while (stack.length && files.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) break;
      if (entry.name.startsWith(".") && entry.name !== ".github") continue;
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!excludes.has(entry.name)) stack.push(full);
      } else if (entry.isFile()) {
        if (fileExcludes.some((pattern) => pattern.test(entry.name))) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (!extensions || extensions.has(ext)) files.push(full);
      }
    }
  }
  return files;
}

export function installedVersions(packageDir) {
  const versions = new Map();
  const lock = readJson(path.join(packageDir, "package-lock.json"));
  if (lock?.packages) {
    for (const [key, value] of Object.entries(lock.packages)) {
      if (!key.startsWith("node_modules/") || !value?.version) continue;
      versions.set(key.slice("node_modules/".length), value.version);
    }
  }
  return versions;
}

export function parseJsonOutput(stdout) {
  const text = String(stdout || "").trim();
  try {
    return JSON.parse(text);
  } catch {
    // Some tools print a progress/warning prefix before their JSON payload.
    const objectStart = text.indexOf("{");
    const arrayStart = text.indexOf("[");
    const start = [objectStart, arrayStart].filter((index) => index >= 0).sort((a, b) => a - b)[0];
    if (start == null) return null;
    const closing = text[start] === "{" ? "}" : "]";
    const end = text.lastIndexOf(closing);
    if (end <= start) return null;
    try {
      return JSON.parse(text.slice(start, end + 1));
    } catch {
      return null;
    }
  }
}

export function findDirectoriesWithFile(root, filenames, maxDepth = 2) {
  const found = [];
  function visit(dir, depth) {
    if (depth > maxDepth) return;
    if (filenames.some((name) => fs.existsSync(path.join(dir, name)))) found.push(dir);
    if (depth === maxDepth) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      if (entry.name.startsWith(".") || DEFAULT_EXCLUDES.has(entry.name)) continue;
      visit(path.join(dir, entry.name), depth + 1);
    }
  }
  visit(root, 0);
  return found;
}
