import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { parse as babelParse } from "@babel/parser";
import { walkFiles } from "../../../review-kit/scripts/lib.mjs";
import { parseLlmJson } from "./llm-json.js";
import { config } from "../config.js";

const execFileAsync = promisify(execFile);

const MAX_POC_CODE = 8000;
const MAX_LIST_ITEMS = 20;
const MAX_STRING = 4000;

const REMEDIATION_KINDS = new Set(["patch", "upgrade", "config", "manual"]);
const REMEDIATION_STATUSES = new Set(["validated", "needs_validation", "advisory", "not_applicable"]);
const POC_TYPES = new Set(["http", "adb", "browser", "manual"]);
const POC_SAFETY = new Set(["read_only", "state_changing", "destructive"]);
const POC_STATUSES = new Set(["ready_for_manual_validation", "needs_environment_details", "omitted_for_safety"]);
const CONFIDENCES = new Set(["high", "medium", "low"]);
const SAFETY_ORDER = { read_only: 0, state_changing: 1, destructive: 2 };

const DETERMINISTIC_PREFIXES = [
  "Vulnerable dependency:",
  "Sensitive ",
  "Potential insecure environment default:",
  "Possible ",
  "Source does not pass syntax check:",
];

const DESTRUCTIVE_PATTERNS = [
  /\brm\s+-rf\s+(?:\/|\*|~|\$HOME)\b/i,
  /\bmkfs(?:\.\w+)?\b/i,
  /\bdd\s+if=/i,
  /\b(?:shutdown|reboot|halt|poweroff)\b/i,
  /:\s*\(\s*\)\s*\{.*:\|:&/,
  /\bnc\s+-e\s+/i,
  /\b(?:bash|sh)\s+-i\s+>&\s*\/dev\/tcp\//i,
  /\/dev\/tcp\//i,
  /\bchmod\s+777\s+\//i,
  /\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b/i,
  /\bTRUNCATE\s+TABLE\b/i,
  /\bDELETE\s+FROM\s+[\w."`\[\]]+\s*(?:;|$)/im,
  /\bALTER\s+TABLE\b[\s\S]*\bDROP\b/i,
  /\bcurl\b[^\n]*(?:--data|-d|--upload-file|-T)[^\n]*(?:\/etc\/(?:passwd|shadow)|\/proc\/self\/environ)/i,
];

function stringValue(value, max = MAX_STRING) {
  return String(value ?? "").trim().slice(0, max);
}

function structuredItemText(value, depth = 0) {
  if (value == null) return "";
  if (typeof value === "string") {
    const text = value.trim();
    return /^\[object [A-Za-z]+\]$/.test(text) ? "" : text;
  }
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    return value.map((item) => structuredItemText(item, depth + 1)).filter(Boolean).join("; ");
  }
  if (typeof value === "object") {
    if (depth > 3) return "";
    if (value.method && (value.path || value.url)) {
      const target = String(value.path || value.url);
      const body = value.body == null ? "" : ` body=${typeof value.body === "string" ? value.body : JSON.stringify(value.body)}`;
      return `${String(value.method).toUpperCase()} ${target}${body}`.trim();
    }
    const entries = Object.entries(value)
      .filter(([key, item]) => item != null && !["id", "done"].includes(key))
      .map(([key, item]) => {
        const text = structuredItemText(item, depth + 1);
        return text ? `${key.replace(/[_-]+/g, " ")}: ${text}` : "";
      })
      .filter(Boolean);
    return entries.join(" · ");
  }
  return String(value).trim();
}

function listValue(value) {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => structuredItemText(item).slice(0, 1200))
    .filter(Boolean)
    .slice(0, MAX_LIST_ITEMS);
}

function statusArray(value) {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => Number(item))
    .filter((item) => Number.isInteger(item) && item >= 100 && item <= 599)
    .slice(0, 10);
}

function normalizeRequest(request) {
  if (!request || typeof request !== "object" || Array.isArray(request)) return null;
  const headers = {};
  if (request.headers && typeof request.headers === "object" && !Array.isArray(request.headers)) {
    for (const [name, value] of Object.entries(request.headers)) {
      const headerName = String(name || "").trim();
      if (!headerName) continue;
      const headerValue = String(value ?? "");
      const sensitive = /(auth|token|key|secret|session|cookie)/i.test(headerName);
      const hasPlaceholder = /<[^>]+>|\{\{[^}]+\}\}|\$\{[^}]+\}|\[(?:VAULT|REDACTED):[^\]]+\]|credential:[A-Za-z0-9_-]+/i.test(headerValue);
      headers[headerName] = sensitive && !hasPlaceholder ? "<REDACTED>" : headerValue;
    }
  }
  const steps = Array.isArray(request.steps) ? request.steps.slice(0, 25) : [];
  const commands = Array.isArray(request.commands) ? request.commands.slice(0, 20) : [];
  const path = stringValue(request.path);
  const method = stringValue(request.method).toUpperCase();
  return {
    ...(method ? { method } : {}),
    ...(path ? { path } : {}),
    headers,
    body: request.body == null ? null : request.body,
    follow_redirects: Boolean(request.follow_redirects),
    steps: steps.length ? steps : undefined,
    commands: commands.length ? commands : undefined,
    expect: request.expect && typeof request.expect === "object" ? request.expect : undefined,
    expect_fixed: request.expect_fixed && typeof request.expect_fixed === "object" ? request.expect_fixed : undefined,
    cleanup: Array.isArray(request.cleanup) ? request.cleanup.slice(0, 10) : undefined,
    expected_status_vulnerable: statusArray(request.expected_status_vulnerable),
    expected_status_fixed: statusArray(request.expected_status_fixed),
    expected_vulnerable_body: stringValue(request.expected_vulnerable_body),
    expected_fixed_body: stringValue(request.expected_fixed_body),
  };
}

function splitReplacement(replacement) {
  const raw = String(replacement ?? "").replace(/\r\n/g, "\n");
  if (raw === "") return [];
  const lines = raw.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function normalizeLineText(value) {
  return String(value ?? "").replace(/\r\n/g, "\n").replace(/\n$/, "");
}

function normalizeRelativePath(value) {
  return String(value ?? "").trim().replace(/\\/g, "/").replace(/^\.\/+/, "");
}

function isInside(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function redactText(value) {
  let text = String(value ?? "");
  let redacted = false;
  const replace = (pattern, replacement) => {
    const next = text.replace(pattern, replacement);
    if (next !== text) redacted = true;
    text = next;
  };
  replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "<REDACTED_PRIVATE_KEY>");
  replace(/\bAKIA[0-9A-Z]{16}\b/g, "<REDACTED_AWS_KEY>");
  replace(/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, "<REDACTED_TOKEN>");
  replace(/\bsk-[A-Za-z0-9]{20,}\b/g, "<REDACTED_API_KEY>");
  replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "<REDACTED_JWT>");
  replace(/(Bearer\s+)[A-Za-z0-9._-]{12,}/gi, "$1<REDACTED_TOKEN>");
  replace(/(https?:\/\/[^:/\s]+:)[^@\s]+(@)/g, "$1<REDACTED>$2");
  replace(/([?&](?:password|passwd|pwd|token|api[_-]?key|secret)=)[^&\s]+/gi, "$1<REDACTED>");
  return { text, redacted };
}

function redactDeep(value) {
  let redacted = false;
  const visit = (input) => {
    if (typeof input === "string") {
      const result = redactText(input);
      if (result.redacted) redacted = true;
      return result.text;
    }
    if (Array.isArray(input)) return input.map(visit);
    if (input && typeof input === "object") {
      const output = {};
      for (const [key, item] of Object.entries(input)) output[key] = visit(item);
      return output;
    }
    return input;
  };
  return { value: visit(value), redacted };
}

function httpMethod(code) {
  const text = String(code || "");
  const explicit = text.match(/(?:-X|--request)\s+["']?([A-Za-z]+)/i);
  if (explicit) return explicit[1].toUpperCase();
  if (/(?:^|\s)(?:-I|--head)(?:\s|$)/i.test(text)) return "HEAD";
  if (/(?:^|\s)(?:--json)(?:\s|$)/i.test(text)) return "POST";
  if (/(?:^|\s)(?:-d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form|-T|--upload-file)(?:\s|=|$)/i.test(text)) return "POST";
  return "GET";
}

function containsDestructive(value) {
  const text = String(value || "");
  return DESTRUCTIVE_PATTERNS.some((pattern) => pattern.test(text));
}

function classifySafety(code, declared) {
  const started = POC_SAFETY.has(declared) ? declared : "read_only";
  if (containsDestructive(code)) return "destructive";
  const method = httpMethod(code);
  const detected = ["GET", "HEAD", "OPTIONS"].includes(method) ? "read_only" : "state_changing";
  return SAFETY_ORDER[detected] > SAFETY_ORDER[started] ? detected : started;
}

function hostFromUrl(url) {
  try {
    const parsed = new URL(url);
    return parsed.host;
  } catch {
    const match = String(url || "").match(/^https?:\/\/([^/\s'"`]+)/i);
    return match ? match[1] : null;
  }
}

function normalizeHost(host) {
  let value = String(host || "").trim().toLowerCase();
  if (!value) return "";
  value = value.replace(/^\[/, "").replace(/\]$/, "");
  if (value.includes(":")) value = value.split(":")[0];
  return value;
}

function isAllowedHost(host) {
  const value = normalizeHost(host);
  if (!value) return true;
  if (value.startsWith("<") || value.startsWith("{{") || value.startsWith("${") || value.includes("{{") || value.includes("${")) return true;
  if (["localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"].includes(value)) return true;
  if (value === "example.com" || value.endsWith(".example.com")) return true;
  return false;
}

function extractHosts(code) {
  const text = String(code || "");
  const hosts = new Set();
  const urlPattern = /https?:\/\/[^\s'"`]+/gi;
  let match;
  while ((match = urlPattern.exec(text))) {
    const host = hostFromUrl(match[0]);
    if (host && !isAllowedHost(host)) hosts.add(host);
  }
  const hostHeader = /(?:^|\n)\s*Host:\s*([^\s/]+)/gi;
  while ((match = hostHeader.exec(text))) {
    if (!isAllowedHost(match[1])) hosts.add(match[1]);
  }
  return [...hosts];
}

function sanitizeHosts(code) {
  let text = String(code || "");
  const hosts = extractHosts(text);
  if (!hosts.length) return { code: text, hosts };
  text = text.replace(/https?:\/\/[^\s'"`]+/gi, (url) => {
    const host = hostFromUrl(url);
    if (!host || isAllowedHost(host)) return url;
    const suffix = url.replace(/^https?:\/\/[^/]+/i, "");
    return `<BASE_URL>${suffix}`;
  });
  text = text.replace(/((?:^|\n)\s*Host:\s*)([^\s/]+)/gi, (whole, prefix, host) => (
    isAllowedHost(host) ? whole : `${prefix}<BASE_URL>`
  ));
  return { code: text, hosts };
}

function parseJsonContent(content) {
  return parseLlmJson(content);
}

function writeTempFile(directory, fileName, content) {
  const target = path.join(directory, path.basename(fileName) || "patched.txt");
  fs.writeFileSync(target, content, "utf8");
  return target;
}

async function checkSyntax(filePath, content) {
  const ext = path.extname(String(filePath || "")).toLowerCase();
  try {
    if ([".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"].includes(ext)) {
      babelParse(content, {
        sourceType: "unambiguous",
        errorRecovery: false,
        plugins: [
          "jsx",
          "typescript",
          "decorators-legacy",
          "classProperties",
          "classPrivateProperties",
          "classPrivateMethods",
          "importAttributes",
          "topLevelAwait",
        ],
      });
      return { status: "passed", detail: "Babel parse passed." };
    }
    if (ext === ".json") {
      JSON.parse(content);
      return { status: "passed", detail: "JSON parse passed." };
    }
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-enrich-"));
    try {
      if (ext === ".py") {
        const file = writeTempFile(temp, path.basename(filePath), content);
        await execFileAsync("python3", ["-c", "import ast,sys; ast.parse(open(sys.argv[1], encoding='utf-8').read(), filename=sys.argv[1])", file], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
        return { status: "passed", detail: "Python AST parse passed." };
      }
      if (ext === ".go") {
        const file = writeTempFile(temp, path.basename(filePath), content);
        await execFileAsync("gofmt", ["-e", "-l", file], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
        return { status: "passed", detail: "gofmt parse passed." };
      }
      if (ext === ".rb") {
        const file = writeTempFile(temp, path.basename(filePath), content);
        await execFileAsync("ruby", ["-c", file], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
        return { status: "passed", detail: "ruby -c parse passed." };
      }
      if (ext === ".php") {
        const file = writeTempFile(temp, path.basename(filePath), content);
        await execFileAsync("php", ["-l", file], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
        return { status: "passed", detail: "php -l parse passed." };
      }
      if (ext === ".yml" || ext === ".yaml") {
        if (content.length > 512 * 1024) {
          return { status: "failed", detail: "YAML file is too large to parse safely (over 512 KB)." };
        }
        const file = writeTempFile(temp, path.basename(filePath), content);
        const requireWorkflow = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(String(filePath || ""));
        const script = [
          "import os, resource, sys, yaml",
          "resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))",
          "if os.path.getsize(sys.argv[1]) > 512 * 1024:",
          "    raise SystemExit('YAML file is too large')",
          "try:",
          "    with open(sys.argv[1], encoding='utf-8') as handle:",
          "        data = yaml.safe_load(handle)",
          "except yaml.YAMLError as exc:",
          "    mark = getattr(exc, 'problem_mark', None)",
          "    where = f' at line {mark.line + 1}, column {mark.column + 1}' if mark else ''",
          "    raise SystemExit(f'YAML parse failed: {getattr(exc, \"problem\", str(exc))}{where}')",
          "except (OSError, UnicodeError) as exc:",
          "    raise SystemExit(f'YAML read failed: {exc}')",
          "if data is None:",
          "    raise SystemExit('YAML document is empty')",
          ...(requireWorkflow ? [
            "if not isinstance(data, dict):",
            "    raise SystemExit('GitHub Actions workflow must be a mapping')",
            "if 'jobs' not in data:",
            "    raise SystemExit('GitHub Actions workflow has no jobs')",
          ] : []),
        ].join("\n");
        await execFileAsync("python3", ["-c", script, file], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
        return { status: "passed", detail: requireWorkflow ? "YAML parse and workflow structure passed." : "YAML safe_load parse passed." };
      }
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
    return { status: "unavailable", detail: `No syntax parser is configured for ${ext || "this file type"}.` };
  } catch (error) {
    if (error?.code === "ENOENT") {
      return { status: "unavailable", detail: `Syntax parser is not installed for ${ext}.` };
    }
    if (/ModuleNotFoundError|ImportError/.test(String(error?.stderr || ""))) {
      return { status: "unavailable", detail: `Syntax parser dependency is not installed for ${ext}.` };
    }
    return {
      status: "failed",
      detail: stringValue(error?.stderr || error?.message || "Syntax check failed.", 1200),
    };
  }
}

function buildUnifiedDiff(filePath, originalLines, edits) {
  const gitHeader = `diff --git a/${filePath} b/${filePath}`;
  const sorted = [...edits].sort((a, b) => a.line_start - b.line_start);
  const context = 3;
  const regions = [];
  for (const edit of sorted) {
    const regionStart = Math.max(1, edit.line_start - context);
    const regionEnd = Math.min(originalLines.length, edit.line_end + context);
    const last = regions[regions.length - 1];
    if (last && regionStart <= last.regionEnd + 1) {
      last.regionEnd = Math.max(last.regionEnd, regionEnd);
      last.edits.push(edit);
    } else {
      regions.push({ regionStart, regionEnd, edits: [edit] });
    }
  }

  let offset = 0;
  const chunks = [];
  for (const region of regions) {
    const before = originalLines.slice(region.regionStart - 1, region.regionEnd);
    const after = [...before];
    const regionEdits = [...region.edits].sort((a, b) => b.line_start - a.line_start);
    for (const edit of regionEdits) {
      const relativeStart = edit.line_start - region.regionStart;
      const deleteCount = edit.line_end - edit.line_start + 1;
      after.splice(relativeStart, deleteCount, ...splitReplacement(edit.replacement));
    }
    let prefix = 0;
    while (prefix < before.length && prefix < after.length && before[prefix] === after[prefix]) prefix += 1;
    let suffix = 0;
    while (
      suffix < before.length - prefix
      && suffix < after.length - prefix
      && before[before.length - 1 - suffix] === after[after.length - 1 - suffix]
    ) suffix += 1;

    const oldStart = region.regionStart + prefix;
    const newStart = oldStart + offset;
    const lines = [`@@ -${oldStart},${before.length} +${newStart},${after.length} @@`];
    for (const line of before.slice(0, prefix)) lines.push(` ${line}`);
    for (const line of before.slice(prefix, before.length - suffix)) lines.push(`-${line}`);
    for (const line of after.slice(prefix, after.length - suffix)) lines.push(`+${line}`);
    for (const line of after.slice(after.length - suffix)) lines.push(` ${line}`);
    chunks.push(lines.join("\n"));
    offset += after.length - before.length;
  }
  return [gitHeader, `--- a/${filePath}`, `+++ b/${filePath}`, ...chunks].join("\n");
}

function resolveRepoPath(repo, rawPath) {
  let value = String(rawPath || "").trim().replace(/\\/g, "/").replace(/^file:\/\//, "");
  if (!value) return null;
  if (path.isAbsolute(value)) {
    if (!isInside(repo, value)) return null;
    value = path.relative(repo, value).split(path.sep).join("/");
  }
  value = value.replace(/^\.\/+/, "");
  const repoBase = path.basename(repo);
  if (value.startsWith(`${repoBase}/`)) value = value.slice(repoBase.length + 1);
  if (value.split("/").includes("..")) return null;
  const direct = path.resolve(repo, value);
  if (isInside(repo, direct) && fs.existsSync(direct)) {
    return { path: value, absolute: direct };
  }
  const suffix = `/${value}`;
  const files = walkFiles(repo, { maxFiles: Number.MAX_SAFE_INTEGER })
    .map((file) => path.relative(repo, file).split(path.sep).join("/"));
  const match = files.find((file) => file === value || file.endsWith(suffix) || path.basename(file) === path.basename(value));
  if (!match) return null;
  return { path: match, absolute: path.resolve(repo, match) };
}

function normalizeEdit(edit, repo) {
  if (!edit || typeof edit !== "object") return { error: "Edit must be an object." };
  const rawPath = normalizeRelativePath(edit.path);
  if (!rawPath) return { error: "Edit path is invalid: (empty)" };
  const resolved = resolveRepoPath(repo, edit.path);
  if (!resolved) return { error: `Edit path does not exist or escapes the repository: ${rawPath}` };
  const relativePath = resolved.path;
  const absolute = resolved.absolute;
  let lines;
  try {
    lines = fs.readFileSync(absolute, "utf8").split(/\r\n|\r|\n/);
  } catch {
    return { error: `Edit path does not exist: ${relativePath}` };
  }
  const lineStart = Number(edit.line_start);
  const lineEnd = Number(edit.line_end);
  if (!Number.isInteger(lineStart) || lineStart < 1) return { error: `Edit line_start is invalid in ${relativePath}.` };
  if (!Number.isInteger(lineEnd) || lineEnd < lineStart) return { error: `Edit line_end is invalid in ${relativePath}.` };
  if (lineEnd > lines.length) return { error: `Edit line_end ${lineEnd} exceeds ${lines.length} lines in ${relativePath}.` };
  const source = lines.slice(lineStart - 1, lineEnd).join("\n");
  const original = normalizeLineText(edit.original);
  const looseSource = source.split("\n").map((line) => line.trimEnd()).join("\n");
  const looseOriginal = original.split("\n").map((line) => line.trimEnd()).join("\n");
  if (source !== original && looseSource !== looseOriginal) {
    return { error: `Edit original text does not match ${relativePath}:${lineStart}-${lineEnd}.` };
  }
  return {
    path: relativePath,
    absolute,
    lines,
    line_start: lineStart,
    line_end: lineEnd,
    original: source,
    replacement: String(edit.replacement ?? "").replace(/\r\n/g, "\n"),
    rationale: stringValue(edit.rationale, 1200) || "Suggested code change.",
  };
}

function validateEdits(edits, repo) {
  const normalized = [];
  const errors = [];
  for (const edit of edits || []) {
    const result = normalizeEdit(edit, repo);
    if (result.error) errors.push(result.error);
    else normalized.push(result);
  }
  normalized.sort((a, b) => a.line_start - b.line_start);
  const byPath = new Map();
  for (const edit of normalized) {
    if (!byPath.has(edit.path)) byPath.set(edit.path, []);
    byPath.get(edit.path).push(edit);
  }
  for (const [filePath, list] of byPath) {
    list.sort((a, b) => a.line_start - b.line_start);
    for (let index = 1; index < list.length; index += 1) {
      if (list[index].line_start <= list[index - 1].line_end) {
        errors.push(`Edits overlap in ${filePath}.`);
      }
    }
  }
  return { edits: normalized, errors };
}

function applyEdits(edits) {
  const byFile = new Map();
  for (const edit of edits) {
    if (!byFile.has(edit.path)) {
      byFile.set(edit.path, {
        path: edit.path,
        originalLines: [...edit.lines],
        patchedLines: [...edit.lines],
        edits: [],
      });
    }
    byFile.get(edit.path).edits.push(edit);
  }
  const files = [];
  for (const file of byFile.values()) {
    const sorted = [...file.edits].sort((a, b) => b.line_start - a.line_start);
    const patchedLines = [...file.originalLines];
    for (const edit of sorted) {
      patchedLines.splice(edit.line_start - 1, edit.line_end - edit.line_start + 1, ...splitReplacement(edit.replacement));
    }
    files.push({
      path: file.path,
      originalLines: file.originalLines,
      patchedLines,
      edits: file.edits,
    });
  }
  return files;
}

function deterministicRemediation(finding) {
  const title = String(finding.title || "");
  if (title.startsWith("Vulnerable dependency:")) {
    const name = title.slice("Vulnerable dependency:".length).trim();
    const version = finding.fix_version || null;
    const ecosystem = finding.ecosystem || "node";
    const canFix = finding.fix_available !== false;
    let command = null;
    if (version) {
      command = ecosystem === "python"
        ? `pip install --upgrade ${name}==${version}`
        : `npm install ${name}@${version}`;
    } else if (canFix && ecosystem === "python") {
      command = `pip install --upgrade ${name}`;
    } else if (canFix) {
      command = "npm audit fix";
    }
    return {
      kind: canFix ? "upgrade" : "manual",
      summary: version
        ? `Upgrade ${name} to ${version} or later, regenerate the lockfile, and rerun the audit.`
        : canFix
          ? `Upgrade ${name} to a fixed version (for example: ${command}), regenerate the lockfile, and rerun the audit.`
          : `Replace or isolate ${name}, or document an accepted risk with compensating controls.`,
      commands: command ? [command] : [],
      tests: [
        "Regenerate the lockfile.",
        "Run the project test suite.",
        "Re-run the dependency audit and confirm the advisory is no longer present.",
      ],
      status: "advisory",
      validation: "Based on dependency advisory data. No code patch was applied.",
    };
  }
  if (title.startsWith("Sensitive ")) {
    return {
      kind: "manual",
      summary: finding.recommendation,
      tests: ["Confirm the artifact is absent from the repository and its history."],
      status: "needs_validation",
      validation: "Manual removal and credential rotation are required.",
    };
  }
  if (title.startsWith("Potential insecure environment default:")) {
    return {
      kind: "config",
      summary: finding.recommendation,
      commands: [],
      tests: ["Confirm the variable is provisioned from a secret manager and is no longer a default."],
      status: "needs_validation",
      validation: "Configuration guidance only. Environment values are redacted.",
    };
  }
  if (title.startsWith("Possible ") && finding.category === "security") {
    return {
      kind: "manual",
      summary: "Rotate the exposed credential, remove it from source and history, and load it from a secret manager.",
      tests: ["Secret scanning is clean and the exposed credential has been rotated."],
      status: "needs_validation",
      validation: "Manual credential rotation is required. No runnable exploit is generated.",
    };
  }
  if (title.startsWith("Source does not pass syntax check:")) {
    return {
      kind: "manual",
      summary: finding.recommendation,
      tests: ["Re-run the syntax check and confirm the file parses."],
      status: "needs_validation",
      validation: "Manual syntax correction is required.",
    };
  }
  return null;
}

function isDeterministicFinding(finding) {
  if (finding?.deterministic === true) return true;
  const title = String(finding.title || "");
  return DETERMINISTIC_PREFIXES.some((prefix) => title.startsWith(prefix));
}

export function normalizeRemediation(remediation, repo, finding) {
  if (!remediation || typeof remediation !== "object" || Array.isArray(remediation)) return null;
  const redacted = redactDeep(remediation).value;
  const kind = REMEDIATION_KINDS.has(redacted.kind) ? redacted.kind : "manual";
  const summary = stringValue(redacted.summary || finding?.recommendation);
  if (!summary) return null;
  const rawStatus = REMEDIATION_STATUSES.has(redacted.status) ? redacted.status : "needs_validation";
  const tests = listValue(redacted.tests);
  const commands = listValue(redacted.commands);

  if (kind !== "patch") {
    return {
      kind,
      summary,
      tests,
      commands,
      status: rawStatus === "not_applicable" ? "not_applicable" : rawStatus,
      validation: stringValue(redacted.validation, 2000),
    };
  }

  const edits = Array.isArray(redacted.edits) ? redacted.edits : [];
  if (!edits.length) {
    return {
      kind: "manual",
      summary,
      tests,
      commands,
      status: "needs_validation",
      validation: "A patch was requested but no concrete edits were supplied.",
    };
  }
  const validated = validateEdits(edits, repo);
  if (validated.errors.length) {
    return {
      kind: "manual",
      summary,
      tests,
      commands,
      status: "needs_validation",
      validation: validated.errors.join("; ").slice(0, 2000),
    };
  }

  const files = applyEdits(validated.edits);
  return {
    kind: "patch",
    summary,
    tests,
    commands,
    status: "validated",
    edits: validated.edits.map((edit) => ({
      path: edit.path,
      line_start: edit.line_start,
      line_end: edit.line_end,
      original: edit.original,
      replacement: edit.replacement,
      rationale: edit.rationale,
    })),
    diff: files.map((file) => buildUnifiedDiff(file.path, file.originalLines, file.edits)).join("\n"),
    validation: `Applied to ${files.length} file(s). Syntax validation is reported separately.`,
  };
}

export async function validateRemediation(remediation, repo, finding) {
  const normalized = normalizeRemediation(remediation, repo, finding);
  if (!normalized || normalized.kind !== "patch") return normalized;
  const edits = (normalized.edits || []).map((edit) => {
    const absolute = path.resolve(repo, edit.path);
    const lines = fs.readFileSync(absolute, "utf8").split(/\r\n|\r|\n/);
    return { ...edit, absolute, lines };
  });
  const files = applyEdits(edits);
  const checks = [];
  for (const file of files) {
    const result = await checkSyntax(file.path, file.patchedLines.join("\n"));
    checks.push({ path: file.path, ...result });
  }
  const failed = checks.filter((check) => check.status === "failed");
  const passed = checks.filter((check) => check.status === "passed");
  const unavailable = checks.filter((check) => check.status === "unavailable");
  if (failed.length) {
    return {
      ...normalized,
      status: "needs_validation",
      validation: `Patch applies, but syntax validation failed: ${failed.map((check) => `${check.path}: ${check.detail}`).join("; ").slice(0, 1800)}`,
    };
  }
  if (!passed.length) {
    return {
      ...normalized,
      status: "needs_validation",
      validation: `Patch applies, but no syntax parser was available: ${unavailable.map((check) => check.path).join(", ")}`,
    };
  }
  return {
    ...normalized,
    status: normalized.status === "advisory" ? "advisory" : "validated",
    validation: `Patch applies. ${passed.map((check) => `${check.path}: ${check.detail}`).join(" ")}${unavailable.length ? ` Unavailable: ${unavailable.map((check) => check.path).join(", ")}.` : ""}`,
  };
}

function pocHasExternalPlaceholders(text) {
  // Angle-bracket tokens the operator must supply (TOKEN, BASE_URL, …).
  // Ignore HTML-looking noise and vault redaction markers already resolved.
  return /<(?!\/?(?:REDACTED|VAULT)\b)[A-Z][A-Z0-9_]{1,40}>/.test(String(text || ""));
}

function pocIsExecutable(type, code, request) {
  if (type === "adb") return Boolean(request && Array.isArray(request.commands) && request.commands.length);
  if (type === "http") {
    return Boolean(code.trim()
      || (request && (request.path || (Array.isArray(request.steps) && request.steps.length))));
  }
  if (type === "browser") return Boolean(request && Array.isArray(request.steps) && request.steps.length);
  if (type === "manual") return Boolean(code.trim()) && !pocHasExternalPlaceholders(code);
  return false;
}

// LLM-generated browser PoCs occasionally invent a fake DOM for a native
// Android finding (`browser: goto 'app://main'`, selectors such as
// `#progress_overlay`). Those steps cannot run in a browser or on the device;
// discard them instead of surfacing a misleading browser PoC.
export function isFabricatedBrowserPoc(poc) {
  if (!poc || typeof poc !== "object" || poc.type !== "browser") return false;
  const code = String(poc.code || "");
  if (/^\s*browser:\s*goto\s+['"]?app:\/\//i.test(code)) return true;
  const request = poc.request && typeof poc.request === "object" ? poc.request : {};
  const paths = [request.path, request.url, ...(Array.isArray(request.steps) ? request.steps.map((step) => step?.path || step?.url) : [])];
  return paths.some((item) => /^\s*app:\/\//i.test(String(item || "")));
}

export function normalizePoc(poc, finding) {
  if (!poc || typeof poc !== "object" || Array.isArray(poc)) return null;
  const redacted = redactDeep(poc);
  const value = redacted.value;
  const type = POC_TYPES.has(value.type) ? value.type : "manual";
  const title = stringValue(value.title);
  if (!title) return null;
  if (isFabricatedBrowserPoc({ ...value, type })) return null;
  let code = stringValue(value.code, MAX_POC_CODE);
  const declaredSafety = POC_SAFETY.has(value.safety) ? value.safety : "read_only";
  let safety = code.trim() ? classifySafety(code, declaredSafety) : declaredSafety;
  let status = POC_STATUSES.has(value.status) ? value.status : null;
  const notes = listValue(value.notes);
  const cleanup = listValue(value.cleanup);
  const preconditions = listValue(value.preconditions);
  const steps = listValue(value.steps);
  const evidenceRefs = listValue(value.evidence_refs);
  const confidence = CONFIDENCES.has(value.confidence) ? value.confidence : "low";
  const request = normalizeRequest(value.request);

  if (redacted.redacted) notes.push("Secret-like values were redacted from this proof of concept.");
  if (code.trim()) {
    const sanitized = sanitizeHosts(code);
    code = sanitized.code;
    if (sanitized.hosts.length) {
      status = "needs_environment_details";
      notes.push(`Replace <BASE_URL> with an authorized target. Removed real host(s): ${sanitized.hosts.join(", ")}.`);
    }
  }

  if (safety === "destructive") {
    code = "";
    if (request) {
      delete request.commands;
      delete request.steps;
    }
    status = "omitted_for_safety";
    notes.push("A destructive step would be required to demonstrate impact. The command was omitted; review the finding manually.");
  } else if (type === "http" && !code.trim()
    && !(request && (request.path || (Array.isArray(request.steps) && request.steps.length)))) {
    status = "needs_environment_details";
    notes.push("No executable HTTP request was supplied.");
  } else if (type === "adb" && !(request && Array.isArray(request.commands) && request.commands.length)) {
    status = "needs_environment_details";
    notes.push("No executable adb command was supplied.");
  } else if (type === "browser" && !(request && Array.isArray(request.steps) && request.steps.length)) {
    status = "needs_environment_details";
    notes.push("No executable browser steps were supplied.");
  } else if (status !== "omitted_for_safety" && pocHasExternalPlaceholders(code)) {
    status = "needs_environment_details";
    if (!notes.some((note) => /placeholder|environment detail|Replace </i.test(note))) {
      notes.push("Replace placeholders with authorized test values before running this command.");
    }
  } else if (!status) {
    // Runnable adb/http/browser PoCs already carry package names, component
    // names, or request paths from the artifact — do not demand "environment
    // details" the operator cannot supply.
    status = pocIsExecutable(type, code, request)
      ? "ready_for_manual_validation"
      : "needs_environment_details";
  } else if (status === "needs_environment_details" && pocIsExecutable(type, code, request)
    && !pocHasExternalPlaceholders(code)) {
    status = "ready_for_manual_validation";
  }

  if (safety === "state_changing" && !cleanup.length && status !== "omitted_for_safety") {
    notes.push("This proof of concept may change state. Restore the environment afterward.");
  }

  notes.unshift("Generated by static analysis; not executed by this review.");
  notes.unshift("Authorized testing only. Use this only against systems you own or have written permission to test.");

  return {
    type,
    title,
    ...(value.synthetic === true ? { synthetic: true } : {}),
    preconditions,
    steps,
    code,
    language: stringValue(value.language) || "bash",
    expected_vulnerable: stringValue(value.expected_vulnerable, 2000),
    expected_fixed: stringValue(value.expected_fixed, 2000),
    impact: stringValue(value.impact || finding?.impact, 2000),
    safety,
    status,
    confidence,
    notes: [...new Set(notes)].slice(0, MAX_LIST_ITEMS),
    evidence_refs: evidenceRefs,
    cleanup,
    ...(request ? { request } : {}),
    commands: Array.isArray(value.commands) ? value.commands.slice(0, 20) : [],
    expect: value.expect && typeof value.expect === "object" ? value.expect : undefined,
    expected_status_vulnerable: statusArray(value.expected_status_vulnerable),
    expected_status_fixed: statusArray(value.expected_status_fixed),
    expected_vulnerable_body: stringValue(value.expected_vulnerable_body),
    expected_fixed_body: stringValue(value.expected_fixed_body),
  };
}

export async function validateFindingEnrichment(finding, repo, options = {}) {
  const onEvent = options.onEvent || (() => {});
  const quiet = Boolean(options.quiet);
  const previousRemediation = finding.remediation;
  const previousPoc = finding.proof_of_concept;
  const remediation = await validateRemediation(previousRemediation, repo, finding);
  if (remediation) finding.remediation = remediation;
  else delete finding.remediation;
  const poc = normalizePoc(previousPoc, finding);
  if (poc) finding.proof_of_concept = poc;
  else delete finding.proof_of_concept;

  if (!quiet) {
    if (finding.remediation) {
      if (finding.remediation.status === "validated") {
        const locations = (finding.remediation.edits || []).map((edit) => `${edit.path}:${edit.line_start}`).join(", ");
        onEvent({ level: "success", message: `Remediation validated: ${finding.id}${locations ? ` — ${locations}` : ""} — ${finding.remediation.validation}` });
      } else if (finding.remediation.status === "needs_validation" && finding.remediation.kind === "patch") {
        // Only surface patch apply failures. Manual guidance is expected to stay
        // needs_validation until a human implements it — do not spam the log.
        onEvent({ level: "warn", message: `Remediation needs validation: ${finding.id} — ${finding.remediation.validation || "patch could not be validated."}` });
      }
    }
    if (finding.proof_of_concept) {
      const poc = finding.proof_of_concept;
      if (poc.status === "omitted_for_safety") {
        onEvent({ level: "warn", message: `PoC omitted for safety: ${finding.id} — destructive action required.` });
      } else if (poc.status === "needs_environment_details") {
        onEvent({ level: "info", message: `PoC needs environment details: ${finding.id} — ${poc.title}.` });
      } else if (poc.status === "ready_for_manual_validation") {
        const kind = poc.type === "adb" ? "adb probe"
          : poc.type === "browser" ? "browser steps"
            : poc.type === "http" ? "HTTP request"
              : "manual steps";
        onEvent({ level: "success", message: `PoC ready: ${finding.id} — ${poc.safety} ${kind}.` });
      }
    }
  }
  return finding;
}

function needsRepair(finding) {
  if (finding.status === "accepted") return false;
  if (finding.false_positive) return false;
  if (isDeterministicFinding(finding)) return false;
  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  const hasSourceLocation = evidence.some((item) => item && item.path && !/^https?:\/\//i.test(String(item.path)));
  const remediation = finding.remediation;
  const hasPatch = Boolean(remediation
    && remediation.kind === "patch"
    && (remediation.diff || (Array.isArray(remediation.edits) && remediation.edits.length)));
  const poc = finding.proof_of_concept;
  const remediationReady = remediation && remediation.status !== "needs_validation";
  const pocReady = poc && poc.status !== "needs_environment_details";
  // A source-backed finding should have a concrete code change. This is the
  // common case where the report previously showed only prose: the AI review
  // returned the finding but the enrichment pass only repaired Critical/High.
  if (hasSourceLocation && !hasPatch) return true;
  if (!["critical", "high"].includes(finding.severity)) return false;
  return !remediationReady || !pocReady;
}

export function summarizeEnrichment(findings) {
  const summary = {
    remediations_total: 0,
    patches_total: 0,
    patches_validated: 0,
    patches_needs_validation: 0,
    pocs_total: 0,
    pocs_ready: 0,
    pocs_needs_details: 0,
    pocs_blocked: 0,
  };
  const remediations = [];
  const pocs = [];
  const needsDetails = [];
  const omitted = [];
  for (const finding of findings || []) {
    const remediation = finding.remediation;
    if (remediation) {
      summary.remediations_total += 1;
      remediations.push({
        id: finding.id || null,
        title: String(finding.title || "Finding").slice(0, 180),
        kind: remediation.kind || "manual",
        status: remediation.status || "needs_validation",
        summary: String(remediation.summary || "").slice(0, 240),
      });
    }
    if (remediation && remediation.kind === "patch") {
      summary.patches_total += 1;
      if (remediation.status === "validated") summary.patches_validated += 1;
      else if (remediation.status === "needs_validation") summary.patches_needs_validation += 1;
    }
    const poc = finding.proof_of_concept;
    if (poc) {
      summary.pocs_total += 1;
      const entry = {
        id: finding.id || null,
        title: String(finding.title || "Finding").slice(0, 180),
        type: poc.type || "manual",
        status: poc.status || null,
        method: poc.method || poc.request?.method || null,
        url: poc.url || poc.request?.url || poc.target || null,
        reason: String(poc.reason || poc.notes?.[0] || poc.preconditions?.[0] || "").slice(0, 240),
      };
      pocs.push(entry);
      if (poc.status === "ready_for_manual_validation") summary.pocs_ready += 1;
      else if (poc.status === "needs_environment_details") {
        summary.pocs_needs_details += 1;
        needsDetails.push(entry);
      } else if (poc.status === "omitted_for_safety") {
        summary.pocs_blocked += 1;
        omitted.push(entry);
      }
    }
  }
  return {
    ...summary,
    remediations: remediations.slice(0, 8),
    pocs: pocs.slice(0, 8),
    needs_details: needsDetails.slice(0, 8),
    omitted: omitted.slice(0, 8),
  };
}

export async function enrichFindings({ repo, findings, onEvent = () => {} }) {
  const needingRepair = [];
  for (const finding of findings || []) {
    if (!finding.remediation) {
      const deterministic = deterministicRemediation(finding);
      if (deterministic) finding.remediation = deterministic;
    }
    await validateFindingEnrichment(finding, repo, { onEvent });
    if (needsRepair(finding)) needingRepair.push(finding);
  }
  return {
    findings,
    needingRepair,
    summary: summarizeEnrichment(findings),
  };
}

export async function mergeEnrichments({ repo, findings, enrichments, onEvent = () => {} }) {
  const byId = new Map((findings || []).map((finding) => [finding.id, finding]));
  let merged = 0;
  for (const enrichment of enrichments || []) {
    const id = stringValue(enrichment?.id);
    const finding = byId.get(id);
    if (!finding) continue;
    if (enrichment.remediation != null) finding.remediation = enrichment.remediation;
    if (enrichment.proof_of_concept != null) finding.proof_of_concept = enrichment.proof_of_concept;
    await validateFindingEnrichment(finding, repo, { onEvent });
    merged += 1;
  }
  return { merged, summary: summarizeEnrichment(findings) };
}

export function buildPatchFile(findings) {
  const patches = [];
  const usedFiles = new Set();
  for (const finding of findings || []) {
    if (finding.false_positive) continue;
    const remediation = finding.remediation;
    if (!remediation || remediation.kind !== "patch" || remediation.status !== "validated" || !remediation.diff) continue;
    const paths = [...new Set((remediation.edits || []).map((edit) => edit.path))];
    // Keep the combined patch applyable: include at most one patch per file.
    // Additional suggestions remain visible in the report and can be applied
    // individually.
    if (paths.some((filePath) => usedFiles.has(filePath))) continue;
    for (const filePath of paths) usedFiles.add(filePath);
    patches.push(remediation.diff.trim());
  }
  return patches.join("\n\n");
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

// Turn a structured HTTP PoC into a runnable curl command. Findings often carry
// a request object but no code block; without this the report said "No
// executable request was generated" even though the request was fully known.
export function curlFromRequest(request, context = {}) {
  if (!request || !request.path) return null;
  const base = String(context.target || context.url || context.base_url || "<BASE_URL>").replace(/\/+$/, "");
  const rawPath = String(request.path);
  const url = /^https?:\/\//i.test(rawPath)
    ? rawPath
    : `${base}${rawPath.startsWith("/") ? "" : "/"}${rawPath}`;
  const method = String(request.method || "GET").toUpperCase();
  const lines = [`curl -sS -i -X ${method} ${shellQuote(url)}`];
  for (const [name, value] of Object.entries(request.headers || {})) {
    if (value === undefined || value === null) continue;
    lines.push(`  -H ${shellQuote(`${name}: ${value}`)}`);
  }
  if (request.body != null && !["GET", "HEAD"].includes(method)) {
    const body = typeof request.body === "string" ? request.body : JSON.stringify(request.body);
    lines.push(`  --data ${shellQuote(body)}`);
  }
  return lines.join(" \\\n");
}

function androidCommandInjectionPoc(finding, context = {}) {
  const text = `${finding?.title || ""} ${finding?.impact || ""} ${finding?.recommendation || ""}`;
  if (!/(?:os command|command injection|shell command|command execution|runtime\.exec|processbuilder)/i.test(text)) return null;
  const apk = context?.apk || null;
  if (!apk?.package) return null;
  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  const evidencePaths = evidence.map((item) => String(item?.path || "")).filter(Boolean);
  const classNames = evidencePaths
    .filter((item) => /\.java$/i.test(item))
    .map((item) => path.basename(item).replace(/\.java$/i, ""));
  const activities = Array.isArray(apk.components?.activities) ? apk.components.activities : [];
  let component = null;
  for (const simple of classNames) {
    component = activities.find((item) => item?.exported && (
      item.name === simple || String(item.name || "").endsWith(`.${simple}`)
    ));
    if (component) break;
  }
  if (!component?.name) return null;
  const simple = String(component.name).split(".").pop();
  let sourceText = "";
  const reviewId = String(context?.review_id || context?.reviewId || "");
  if (reviewId) {
    const roots = [
      path.join(config.dataDir, "reviews", reviewId, "_decompiled", "sources"),
      path.join(config.dataDir, "reviews", reviewId, "_decompiled", "app-sources"),
    ];
    for (const root of roots) {
      if (!fs.existsSync(root)) continue;
      for (const relative of evidencePaths) {
        const cleaned = relative.replace(/^_decompiled\/(?:sources|app-sources)\//i, "").replace(/^_decompiled\//i, "");
        const direct = path.join(root, cleaned);
        if (cleaned.endsWith(".java") && fs.existsSync(direct)) {
          try { sourceText = fs.readFileSync(direct, "utf8"); break; } catch { /* try another root */ }
        }
      }
      if (sourceText) break;
      try {
        const match = walkFiles(root, { maxFiles: 3000 }).find((file) => path.basename(file) === `${simple}.java` || path.basename(file).startsWith(`${simple}$`));
        if (match) sourceText = fs.readFileSync(match, "utf8");
      } catch { /* source may not be present */ }
      if (sourceText) break;
    }
  }
  if (!sourceText) {
    sourceText = evidence.map((item) => String(item?.excerpt || "")).join("\n");
  }
  const extraNames = [...sourceText.matchAll(/getStringExtra\(\s*["']([A-Za-z0-9_.-]{1,60})["']\s*\)/g)].map((match) => match[1]);
  const extraName = extraNames[0] || "";
  if (!extraName) return null;
  const payload = "127.0.0.1; id";
  const componentArg = `${apk.package}/${component.name.startsWith(`${apk.package}.`) ? component.name.slice(apk.package.length) : component.name}`;
  const command = `adb shell am start -n '${componentArg}' --es '${extraName}' '${payload}'`;
  return {
    type: "adb",
    title: `Validate: ${finding.title}`,
    preconditions: [
      "Use an authorized emulator or test device with the APK installed.",
      "Enable state-changing verification so the activity launch and Run button tap are allowed.",
    ],
    steps: [
      `Launch ${component.name} with the ${extraName} extra set to a command-injection payload.`,
      "Tap the Run button to execute the command.",
      "Check the output view for a shell identity such as uid=... gid=...",
    ],
    code: `${command}\n# The dynamic runner taps the Run button after the activity opens.`,
    language: "bash",
    expected_vulnerable: "The output view contains a shell identity line with uid= and gid= after the injected command runs.",
    expected_fixed: "The command is not executed and no uid/gid shell identity appears in the output.",
    impact: finding.impact || "User-controlled input reaches a shell command.",
    safety: "state_changing",
    status: "ready_for_manual_validation",
    confidence: finding.confidence || "medium",
    notes: [
      "Generated deterministically from decompiled source and exported component metadata.",
      "State-changing probe: launches the exported activity and taps Run; enable state-changing verification.",
    ],
    evidence_refs: evidence.slice(0, 2),
    cleanup: [],
    request: {
      commands: [{
        argv: ["shell", "am", "start", "-n", componentArg, "--es", extraName, payload],
      }],
      expect: {
        exit_code: 0,
        stdout_contains: ["uid=", "gid="],
        stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Activity not started", "unknown package"],
      },
      method: "GET",
      headers: {},
      body: null,
    },
    expected_status_vulnerable: [],
    expected_status_fixed: [],
    expected_vulnerable_body: "",
    expected_fixed_body: "",
  };
}

function androidLoggingPoc(finding, context = {}) {
  const text = `${finding?.title || ""} ${finding?.impact || ""} ${finding?.recommendation || ""}`;
  if (!/(?:sensitive data.*logs?|written to (?:application )?logs|insecure logging|logs? (?:contain|expose|leak).*(?:credential|token|sensitive|session))/i.test(text)) return null;
  const apk = context?.apk || null;
  if (!apk?.package) return null;
  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  const evidencePaths = evidence.map((item) => String(item?.path || "")).filter(Boolean);
  const activities = Array.isArray(apk.components?.activities) ? apk.components.activities : [];
  const classNames = evidencePaths.filter((item) => /\.java$/i.test(item)).map((item) => path.basename(item).replace(/\.java$/i, ""));
  let component = null;
  for (const simple of classNames) {
    component = activities.find((item) => item?.exported && (item.name === simple || String(item.name || "").endsWith(`.${simple}`)));
    if (component) break;
  }
  if (!component) {
    component = activities.find((item) => item?.exported && (item.intent_filters || []).some((filter) => (
      (filter?.actions || []).includes("android.intent.action.MAIN")
      && (filter?.categories || []).includes("android.intent.category.LAUNCHER")
    ))) || activities.find((item) => item?.exported) || null;
  }
  const simple = component?.name ? String(component.name).split(".").pop() : (classNames[0] || "");
  let sourceText = "";
  const reviewId = String(context?.review_id || context?.reviewId || "");
  if (reviewId) {
    const roots = [
      path.join(config.dataDir, "reviews", reviewId, "_decompiled", "sources"),
      path.join(config.dataDir, "reviews", reviewId, "_decompiled", "app-sources"),
    ];
    for (const root of roots) {
      if (!fs.existsSync(root)) continue;
      for (const relative of evidencePaths) {
        const cleaned = relative.replace(/^_decompiled\/(?:sources|app-sources)\//i, "").replace(/^_decompiled\//i, "");
        const direct = path.join(root, cleaned);
        if (cleaned.endsWith(".java") && fs.existsSync(direct)) {
          try { sourceText = fs.readFileSync(direct, "utf8"); break; } catch { /* try another root */ }
        }
      }
      if (sourceText) break;
      if (simple) {
        try {
          const match = walkFiles(root, { maxFiles: 3000 }).find((file) => path.basename(file) === `${simple}.java`);
          if (match) sourceText = fs.readFileSync(match, "utf8");
        } catch { /* source may be unavailable */ }
      }
      if (sourceText) break;
    }
  }
  if (!sourceText) sourceText = evidence.map((item) => String(item?.excerpt || "")).join("\n");
  const literals = [...sourceText.matchAll(/Log\.[dvie]w?\s*\([^,]+,\s*"((?:[^"\\]|\\.)*)"/g)]
    .map((match) => match[1].replace(/\\"/g, '"').trim())
    .filter((value) => value.length >= 4);
  if (!literals.length) {
    for (const match of String(text).matchAll(/["']([^"']{4,80})["']/g)) literals.push(match[1].trim());
  }
  const marker = literals.find((value) => /^(?:FLAG|CTF|HTB|THM|PICOCTF)\{/i.test(value))
    || literals.find((value) => /token|api.?key|secret|cipher|password|credential|session/i.test(value))
    || literals[0]
    || "";
  if (!marker) return null;
  const launchArgv = component?.name
    ? ["shell", "am", "start", "-n", `${apk.package}/${component.name.startsWith(`${apk.package}.`) ? component.name.slice(apk.package.length) : component.name}`]
    : ["shell", "monkey", "-p", apk.package, "-c", "android.intent.category.LAUNCHER", "1"];
  const launchDisplay = launchArgv.slice(1).join(" ");
  return {
    type: "adb",
    title: `Validate: ${finding.title}`,
    preconditions: ["Use an authorized emulator or test device with the APK installed."],
    steps: [
      "Clear logcat, launch the application, and read logcat for sensitive application log output.",
      `Confirm the output contains the expected log marker: ${marker}`,
    ],
    code: `adb shell logcat -c\nadb ${launchDisplay}\nadb shell sleep 2\nadb shell logcat -d -t 500 | grep -F '${marker.split("'")[0]}'`,
    language: "bash",
    expected_vulnerable: `Logcat contains sensitive application output with the marker ${marker}.`,
    expected_fixed: "Logcat does not contain sensitive application log output.",
    impact: finding.impact || "Sensitive data is written to application logs.",
    safety: "read_only",
    status: "ready_for_manual_validation",
    confidence: finding.confidence || "medium",
    notes: [
      "Generated deterministically from the decompiled logging call and exported activity metadata.",
      "Logcat is cleared before the launch so the confirmation only reflects this run.",
    ],
    evidence_refs: evidence.slice(0, 2),
    cleanup: [],
    request: {
      commands: [
        { argv: ["shell", "logcat", "-c"] },
        { argv: launchArgv },
        { argv: ["shell", "sleep", "2"] },
        { argv: ["shell", "logcat", "-d", "-t", "500"] },
      ],
      expect: {
        exit_code: 0,
        stdout_contains: [marker],
        stdout_not_contains: ["Permission Denial", "SecurityException", "Error: Activity not started", "unknown package"],
      },
      method: "GET",
      headers: {},
      body: null,
    },
    expected_status_vulnerable: [],
    expected_status_fixed: [],
    expected_vulnerable_body: "",
    expected_fixed_body: "",
  };
}

export function isSyntheticBasicPoc(finding) {
  const poc = finding?.proof_of_concept;
  if (!poc) return false;
  if (poc.synthetic === true) return true;
  return poc.type === "manual"
    && String(poc.title || "").startsWith("Validate:")
    && (Array.isArray(poc.notes) ? poc.notes : []).some((note) => /no runner execution is offered/i.test(String(note || "")));
}

export function ensureBasicPocs(findings = [], context = {}) {
  let added = 0;
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || finding.false_positive || finding.status === "false_positive") continue;
    // Remove placeholder manual PoCs from older runs. They are static
    // instructions (often a generic grep command), not runnable proofs.
    if (finding.proof_of_concept && isSyntheticBasicPoc(finding)) delete finding.proof_of_concept;
    const androidFinding = Boolean(context.apk) || /android|apk|adb|exported component|content provider|webview|intent/i.test(`${finding.title || ""} ${finding.impact || ""}`);
    if (androidFinding && finding.proof_of_concept?.code
      && /(?:npm audit|composer audit|pip-audit|govulncheck|osv-scanner|package-lock|composer\.lock)/i.test(String(finding.proof_of_concept.code))) {
      delete finding.proof_of_concept;
    }
    const existingPoc = finding.proof_of_concept || null;
    const androidCommandPoc = androidCommandInjectionPoc(finding, context);
    if (androidCommandPoc && (!existingPoc || !/\bam\s+start\b/i.test(JSON.stringify(existingPoc)))) {
      finding.proof_of_concept = androidCommandPoc;
      added += 1;
      if (added >= 25) break;
      continue;
    }
    const androidLoggingPocResult = androidLoggingPoc(finding, context);
    const existingLogExpectation = Array.isArray(existingPoc?.request?.expect?.stdout_contains)
      && existingPoc.request.expect.stdout_contains.length > 0;
    if (androidLoggingPocResult && (!existingPoc || !/logcat/i.test(JSON.stringify(existingPoc)) || !existingLogExpectation)) {
      finding.proof_of_concept = androidLoggingPocResult;
      added += 1;
      if (added >= 25) break;
      continue;
    }
    if (finding.proof_of_concept) {
      const poc = finding.proof_of_concept;
      if (!["http", "adb", "browser", "manual"].includes(poc.type)) poc.type = "manual";
      if (!String(poc.title || "").trim()) poc.title = `Validate: ${finding.title || "finding"}`;
      if (!["read_only", "state_changing", "destructive"].includes(poc.safety)) poc.safety = "read_only";
      if (!["ready_for_manual_validation", "needs_environment_details", "omitted_for_safety"].includes(poc.status)) poc.status = "ready_for_manual_validation";
      if (!["high", "medium", "low"].includes(poc.confidence)) poc.confidence = ["high", "medium", "low"].includes(finding.confidence) ? finding.confidence : "medium";
      if (!poc.code && !(Array.isArray(poc.commands) && poc.commands.length)) {
        const command = curlFromRequest(poc.request, context);
        if (command) {
          poc.code = command;
          poc.language = poc.language || "bash";
          if (poc.status !== "omitted_for_safety") poc.status = "ready_for_manual_validation";
          poc.notes = [
            ...(poc.notes || []),
            "Generated from static evidence.",
            ...(/<[A-Za-z][A-Za-z0-9_-]*>/.test(command) ? ["Replace placeholders with authorized test values before running this command."] : []),
          ];
        }
      }
      continue;
    }
    // Findings without a structured, generated PoC keep no proof_of_concept.
    // Never synthesize generic grep/curl placeholders that cannot validate the
    // finding against the target.
  }
  return added;
}

export function buildPocPack(findings, context = {}) {
  const rows = (findings || []).filter((finding) => finding.proof_of_concept && !finding.false_positive && !isSyntheticBasicPoc(finding));
  const repo = context.project || context.repository || "Repository";
  const lines = [
    `# Dynamic testing handoff — ${repo}`,
    "",
    `Generated: ${new Date().toISOString()}`,
    "",
    "> **Authorized testing only.** These proof-of-concept steps were generated from static analysis and were not executed by the review. Only run them against systems you own or have written authorization to test.",
    "",
    "## Summary",
    "",
    "| Finding | Severity | Type | Safety | Readiness |",
    "| --- | --- | --- | --- | --- |",
  ];
  for (const finding of rows) {
    const poc = finding.proof_of_concept;
    lines.push(`| ${finding.id} | ${finding.severity} | ${poc.type} | ${poc.safety} | ${poc.status} |`);
  }
  if (!rows.length) {
    lines.push("| — | — | — | — | No PoCs generated |");
  }
  lines.push("");
  for (const finding of rows) {
    const poc = finding.proof_of_concept;
    lines.push(`## ${finding.id} — ${finding.title}`, "");
    if (finding.remediation?.summary) lines.push(`**Suggested fix:** ${finding.remediation.summary}`, "");
    lines.push(`**PoC:** ${poc.title}`, "");
    lines.push(`- Type: ${poc.type}`);
    lines.push(`- Safety: ${poc.safety}`);
    lines.push(`- Status: ${poc.status}`);
    lines.push(`- Confidence: ${poc.confidence}`);
    lines.push("");
    const preconditions = Array.isArray(poc.preconditions) ? poc.preconditions : [];
    if (preconditions.length) {
      lines.push("### Preconditions", "");
      for (const item of preconditions) lines.push(`- ${item}`);
      lines.push("");
    }
    const steps = [...new Set(Array.isArray(poc.steps) ? poc.steps : [])];
    if (steps.length) {
      lines.push("### Steps", "");
      steps.forEach((item, index) => lines.push(`${index + 1}. ${item}`));
      lines.push("");
    }
    if (poc.code) {
      lines.push("### Request", "", "```bash", poc.code, "```", "");
    } else {
      lines.push("### Request", "", `No executable request was generated. ${(Array.isArray(poc.notes) && poc.notes[0]) || ""}`, "");
    }
    if (poc.expected_vulnerable) lines.push("**Expected vulnerable behavior:**", "", poc.expected_vulnerable, "");
    if (poc.expected_fixed) lines.push("**Expected fixed behavior:**", "", poc.expected_fixed, "");
    if (poc.impact) lines.push("**Impact:**", "", poc.impact, "");
    const cleanup = Array.isArray(poc.cleanup) ? poc.cleanup : [];
    if (cleanup.length) {
      lines.push("### Cleanup", "");
      for (const item of cleanup) lines.push(`- ${item}`);
      lines.push("");
    }
    const notes = Array.isArray(poc.notes) ? poc.notes : [];
    if (notes.length) {
      lines.push("### Notes", "");
      for (const item of notes) lines.push(`- ${item}`);
      lines.push("");
    }
  }
  return lines.join("\n");
}

export { parseJsonContent };
