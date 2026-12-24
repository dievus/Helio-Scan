import fs from "node:fs";
import path from "node:path";
import { isBinaryPath, isOpaqueSensitivePath, isProbablyBinary } from "./detector.js";
import { redactText } from "./firewall.js";
import { buildApkFacts } from "../review/apk-facts.js";
import { APK_VALUE_THRESHOLD, createApkValueScorer } from "../review/coverage.js";

// Builds the only directory the AI is ever allowed to see. The original
// extracted repository stays outside this tree and is blocked by the OpenCode
// permission policy.

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".review",
  ".next", ".nuxt", "vendor", "target", ".review-evidence",
  ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".opencode",
  ".opencode-runtime", ".cache",
]);

const INSTRUCTION_FILES = new Set([
  "agents.md", "claude.md", "opencode.json", "opencode.jsonc",
  ".cursorrules", ".windsurfrules", ".clinerules",
]);

const MAX_TEXT_BYTES = 1024 * 1024;
const MAX_FILES = 500000;

function openCodeConfig(allowSecrets = false) {
  const permissions = [
    { action: "*", resource: "*", effect: "allow" },
    { action: "shell", resource: "*", effect: "deny" },
    { action: "webfetch", resource: "*", effect: "deny" },
    { action: "websearch", resource: "*", effect: "deny" },
    { action: "external_directory", resource: "*", effect: "deny" },
    { action: "edit", resource: "*", effect: "deny" },
    { action: "subagent", resource: "*", effect: "deny" },
    { action: "question", resource: "*", effect: "deny" },
    { action: "skill", resource: "*", effect: "deny" },
    { action: "execute", resource: "*", effect: "deny" },
  ];
  if (!allowSecrets) {
    permissions.push(
      { action: "read", resource: "*.env", effect: "deny" },
      { action: "read", resource: "*.env.*", effect: "deny" },
      { action: "read", resource: "*.pem", effect: "deny" },
      { action: "read", resource: "*.key", effect: "deny" },
      { action: "read", resource: "*.p12", effect: "deny" },
      { action: "read", resource: "*.pfx", effect: "deny" },
      { action: "read", resource: "*.jks", effect: "deny" },
      { action: "read", resource: "*.keystore", effect: "deny" },
      { action: "read", resource: "*.sqlite", effect: "deny" },
      { action: "read", resource: "*.sqlite3", effect: "deny" },
      { action: "read", resource: "*.db", effect: "deny" },
      { action: "read", resource: "*.log", effect: "deny" },
    );
  }
  return { $schema: "https://opencode.ai/config.json", permissions };
}

const OPENCODE_CONFIG = openCodeConfig(false);

function shouldSkipInstruction(relativePath) {
  const normalized = String(relativePath || "").replace(/\\/g, "/");
  const base = path.basename(normalized).toLowerCase();
  if (INSTRUCTION_FILES.has(base)) return true;
  if (normalized.toLowerCase() === ".github/copilot-instructions.md") return true;
  if (normalized.split("/").some((part) => part.toLowerCase() === ".opencode")) return true;
  return false;
}

function walk(root) {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < MAX_FILES) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (files.length >= MAX_FILES) break;
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        stack.push(full);
      } else if (entry.isFile()) {
        files.push(full);
      }
    }
  }
  return files;
}

function writeStub(destination, message) {
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.writeFileSync(destination, `${message}\n`, "utf8");
}

export function buildAiWorkspace({ repo, workspaceRoot, index, allowSecrets = false, captureSecret = null, onEvent = () => {} }) {
  if (!repo || !workspaceRoot) throw new Error("A repository and workspace root are required.");
  const aiRepo = path.join(workspaceRoot, "ai-workspace");
  fs.rmSync(aiRepo, { recursive: true, force: true });
  fs.mkdirSync(aiRepo, { recursive: true });

  const files = walk(repo);
  let copied = 0;
  let stubbed = 0;
  let skipped = 0;
  let bytes = 0;

  for (const file of files) {
    const relative = path.relative(repo, file).split(path.sep).join("/");
    if (!relative || relative.startsWith("..")) continue;
    if (shouldSkipInstruction(relative)) {
      skipped += 1;
      continue;
    }
    // A credential embedded in a filename must not reach the model through
    // list_files/read tool output. Only omit a path for a genuine token-like
    // value; ordinary path segments such as "test" or "spec" must never cause
    // source files to disappear from the AI workspace.
    const pathSecret = !allowSecrets && (index?.valuesByLength || []).some((value) => (
      value.length >= 12
      && !/^(?:test|tests|spec|specs|fixture|fixtures|mock|mocks|source|src|main|java|python|node|scripts)$/i.test(value)
      && relative.includes(value)
    ));
    if (pathSecret) {
      writeStub(path.join(aiRepo, `_omitted-sensitive-path-${stubbed + 1}.txt`), "[file omitted from AI workspace: its path contains a sensitive value]");
      stubbed += 1;
      continue;
    }
    const destination = path.join(aiRepo, relative);
    let buffer;
    try {
      buffer = fs.readFileSync(file);
    } catch {
      skipped += 1;
      continue;
    }

    if (!allowSecrets && isOpaqueSensitivePath(relative)) {
      writeStub(destination, `[sensitive artifact omitted from AI workspace: ${relative} — metadata only]`);
      stubbed += 1;
      continue;
    }
    if (isBinaryPath(relative) || isProbablyBinary(buffer)) {
      writeStub(destination, `[binary file omitted from AI workspace: ${relative} — ${buffer.length} bytes]`);
      stubbed += 1;
      continue;
    }
    if (buffer.length > MAX_TEXT_BYTES) {
      writeStub(destination, `[file omitted from AI workspace: ${relative} — ${buffer.length} bytes, over the text limit]`);
      stubbed += 1;
      continue;
    }

    let text = buffer.toString("utf8");
    try {
      if (allowSecrets) {
        // Still detect and capture secrets into the Vault index so logs and
        // stored artifacts can redact them, while the AI workspace keeps raw.
        redactText(text, index, {
          path: relative,
          source: "workspace",
          capture: typeof captureSecret === "function" ? captureSecret : undefined,
        });
      } else {
        text = redactText(text, index, { path: relative, source: "workspace" });
      }
    } catch {
      // If redaction/capture fails, do not copy the file. A stub is safer than a leak.
      writeStub(destination, `[file omitted from AI workspace: ${relative} — redaction failed]`);
      stubbed += 1;
      continue;
    }
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    fs.writeFileSync(destination, text, "utf8");
    copied += 1;
    bytes += Buffer.byteLength(text);
  }

  fs.writeFileSync(path.join(workspaceRoot, "opencode.json"), `${JSON.stringify(openCodeConfig(allowSecrets), null, 2)}\n`, "utf8");
  // Keep the harness config outside the AI Location. OpenCode discovers it as
  // an ancestor, but the AI cannot read it because external directories are
  // denied. This prevents the model from reviewing its own permission file.

  onEvent({
    level: "info",
    message: `AI workspace: ${copied} ${allowSecrets ? "raw-access" : "redacted"} file(s), ${stubbed} stub(s), ${skipped} instruction/unsupported file(s) omitted.`,
  });

  return { aiRepo, copied, stubbed, skipped, bytes };
}

const MAX_APK_FACT_BYTES = 4 * 1024 * 1024;

function walkDecompiledSources(root) {
  const files = [];
  if (!root || !fs.existsSync(root)) return files;
  const stack = [root];
  while (stack.length) {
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
        if (entry.name.toLowerCase() === "unmangled") continue;
        stack.push(full);
        continue;
      }
      if (entry.isFile() && /\.(?:java|kt)$/i.test(entry.name)) files.push(full);
    }
  }
  return files;
}

function redactFactText(text, relative, index, allowSecrets = false, captureSecret = null) {
  try {
    const raw = String(text);
    const safe = redactText(raw, index, {
      path: relative,
      source: "workspace",
      capture: typeof captureSecret === "function" ? captureSecret : undefined,
    });
    const output = allowSecrets ? raw : safe;
    if (Buffer.byteLength(output) <= MAX_APK_FACT_BYTES) return output;
    return `${output.slice(0, MAX_APK_FACT_BYTES)}\n[truncated at the AI workspace limit]\n`;
  } catch {
    return null;
  }
}

/**
 * APK reviews have no source tree for the model to read: the package is
 * decoded into the review directory and `.review-evidence` is deliberately
 * excluded from the AI workspace. Seed the decoded facts that the analyzer
 * already produced so validation can inspect the manifest and DEX evidence
 * instead of reporting "insufficient evidence" for every finding.
 */
export function seedApkAiWorkspace({ aiRepo, context, index, evidenceDir = null, reviewDir = null, allowSecrets = false, captureSecret = null, onEvent = () => {} } = {}) {
  const apk = context?.apk;
  if (!aiRepo || !apk || typeof apk !== "object") return { files: 0, bytes: 0 };
  const factsRoot = path.join(aiRepo, "apk-facts");
  fs.mkdirSync(factsRoot, { recursive: true });
  let files = 0;
  let bytes = 0;

  const write = (name, text) => {
    if (!text) return false;
    const relative = `apk-facts/${name}`;
    const safe = redactFactText(text, relative, index, allowSecrets, captureSecret);
    if (safe == null) return false;
    fs.mkdirSync(path.dirname(path.join(factsRoot, name)), { recursive: true });
    fs.writeFileSync(path.join(factsRoot, name), safe, "utf8");
    files += 1;
    bytes += Buffer.byteLength(safe);
    return true;
  };

  if (apk.manifest_xml) write("AndroidManifest.xml", apk.manifest_xml);

  const facts = buildApkFacts(apk);
  if (facts) write("apk-facts.json", `${JSON.stringify(facts, null, 2)}\n`);

  const secretHits = Array.isArray(apk.dex?.secret_hits) ? apk.dex.secret_hits : [];
  if (secretHits.length) {
    const rawByLocation = new Map();
    if (allowSecrets && index?.byFingerprint && typeof index.byFingerprint.values === "function") {
      for (const entry of index.byFingerprint.values()) {
        if (!entry?.value || !entry?.path) continue;
        rawByLocation.set(`${entry.path}:${entry.line ?? ""}`, entry.value);
        rawByLocation.set(`${entry.path}`, entry.value);
      }
    }
    const lines = secretHits.slice(0, 80).map((hit) => {
      const location = `${hit.path || hit.source || "?"}:${hit.line ?? "?"}`;
      const raw = allowSecrets
        ? (hit.value || rawByLocation.get(location) || rawByLocation.get(String(hit.path || hit.source || "")) || hit.preview || hit.redacted || "redacted")
        : (hit.preview || hit.redacted || "redacted");
      return `${hit.kind || hit.type || "secret"}\t${location}\t${raw}\tconfidence=${hit.confidence || "unknown"}`;
    });
    write("secret-hits.txt", `# High-confidence credential patterns recovered from the APK. Values are ${allowSecrets ? "unredacted for this AI run; never copy them into stored findings" : "redacted"}.\n${lines.join("\n")}\n`);
  }

  // Resource-backed credential findings cite res/values/strings.xml. Seed the
  // decoded resource table (redacted) so validation can read the exact lines.
  if (reviewDir) {
    const resourceCandidates = [
      path.join(reviewDir, "_apktool-resources", "res", "values", "strings.xml"),
      path.join(reviewDir, "_apktool", "res", "values", "strings.xml"),
      path.join(reviewDir, ".review-evidence", "strings.xml"),
    ];
    for (const source of resourceCandidates) {
      try {
        if (!fs.statSync(source).isFile()) continue;
        if (fs.statSync(source).size > MAX_APK_FACT_BYTES) continue;
        const buffer = fs.readFileSync(source);
        if (buffer.includes(0)) continue;
        if (write("res/values/strings.xml", buffer.toString("utf8"))) break;
      } catch {
        // Decoded resources are optional.
      }
    }
  }

  const evidenceFiles = [
    "dex-strings.txt",
    "apk-assessment.txt",
    "certificates.txt",
    "manifest.xml",
  ];
  for (const name of evidenceFiles) {
    if (!evidenceDir) continue;
    const source = path.join(evidenceDir, name);
    try {
      if (!fs.statSync(source).isFile()) continue;
      if (fs.statSync(source).size > MAX_APK_FACT_BYTES) continue;
      const buffer = fs.readFileSync(source);
      if (buffer.includes(0)) continue;
      // The decoded manifest is already written from the context. The
      // evidence copy is only a fallback for older reviews.
      if (name === "manifest.xml" && apk.manifest_xml) continue;
      write(name === "manifest.xml" ? "AndroidManifest.xml" : name, buffer.toString("utf8"));
    } catch {
      // Evidence is best-effort; a missing side file must not fail the review.
    }
  }

  if (reviewDir) {
    const sourceRoot = path.join(reviewDir, "_decompiled", "sources");
    if (fs.existsSync(sourceRoot)) {
      const scoreValue = createApkValueScorer(context);
      const selected = [];
      for (const absolute of walkDecompiledSources(sourceRoot)) {
        try {
          const stat = fs.statSync(absolute);
          if (!stat.isFile() || stat.size > MAX_APK_FACT_BYTES) continue;
          const buffer = fs.readFileSync(absolute);
          if (buffer.includes(0)) continue;
          const text = buffer.toString("utf8");
          const relative = path.relative(sourceRoot, absolute).split(path.sep).join("/");
          const value = scoreValue({ path: `_decompiled/sources/${relative}`, text });
          if (value.score < APK_VALUE_THRESHOLD) continue;
          selected.push({ relative, text, score: value.score });
        } catch {
          // Skip unreadable or unusual source files.
        }
      }
      selected.sort((left, right) => right.score - left.score || left.relative.localeCompare(right.relative));
      let sourceFiles = 0;
      let sourceBytes = 0;
      for (const file of selected) {
        const relative = `_decompiled/sources/${file.relative}`;
        const safe = redactFactText(file.text, relative, index, allowSecrets, captureSecret);
        if (safe == null) continue;
        const destination = path.join(aiRepo, relative);
        fs.mkdirSync(path.dirname(destination), { recursive: true });
        fs.writeFileSync(destination, safe, "utf8");
        sourceFiles += 1;
        sourceBytes += Buffer.byteLength(safe);
      }
      if (sourceFiles > 0) {
        apk.deobfuscation = {
          ...(apk.deobfuscation || {}),
          decompiled: true,
          decompiled_files: sourceFiles,
          decompiled_path: "_decompiled/sources",
        };
        files += sourceFiles;
        bytes += sourceBytes;
        onEvent({
          level: "info",
          message: `AI workspace: seeded ${sourceFiles} high-value (score >= ${APK_VALUE_THRESHOLD}) decompiled app source file(s) (${sourceBytes} bytes) for code-path validation.`,
        });
      }
    }
    // Do not seed the heuristic pseudo-mapping/unmangled report into the AI
    // workspace. They are scanner-generated navigation artifacts, not shipped
    // app code, and reading/reporting their contents wastes the tool budget
    // and produces findings about the scanner rather than the application.
    // The operator-facing pseudo-mapping remains available in the review UI.
  }

  if (files > 0) {
    onEvent({
      level: "info",
      message: `AI workspace: seeded ${files} APK evidence file(s) (${bytes} bytes) from the decoded manifest, DEX analysis, and decompiled app code.`,
    });
  }
  return { files, bytes };
}

/**
 * Copy specific source files cited by findings into the AI workspace, even
 * when their value score is below the normal review threshold. Validation must
 * be able to open the exact file named in a finding's evidence.
 */
export function seedApkEvidenceFiles({ aiRepo, reviewDir, paths = [], index, allowSecrets = false, captureSecret = null, onEvent = () => {} } = {}) {
  if (!aiRepo || !reviewDir) return { files: 0, bytes: 0 };
  const roots = [
    path.join(reviewDir, "_decompiled", "sources"),
    path.join(reviewDir, "_decompiled", "app-sources"),
  ];
  let files = 0;
  let bytes = 0;
  const seen = new Set();
  for (const raw of Array.isArray(paths) ? paths : []) {
    const normalized = String(raw || "").trim().replace(/\\/g, "/").replace(/^\.?\//, "");
    if (!normalized || seen.has(normalized)) continue;
    let relative = null;
    if (normalized.startsWith("_decompiled/sources/")) relative = normalized.slice("_decompiled/sources/".length);
    else if (normalized.startsWith("_decompiled/app-sources/")) relative = normalized.slice("_decompiled/app-sources/".length);
    else if (normalized.startsWith("_decompiled/")) relative = normalized.slice("_decompiled/".length);
    else if (/\.(?:java|kt)$/i.test(normalized)) relative = normalized;
    if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) continue;
    let source = null;
    let root = null;
    for (const candidateRoot of roots) {
      const resolvedRoot = path.resolve(candidateRoot);
      const candidate = path.resolve(resolvedRoot, relative);
      if (!candidate.startsWith(`${resolvedRoot}${path.sep}`)) continue;
      try {
        if (fs.statSync(candidate).isFile()) {
          source = candidate;
          root = candidateRoot;
          break;
        }
      } catch {
        // Try the next decompiled root.
      }
    }
    if (!source || !root) continue;
    const relativeFromRoot = path.relative(root, source).split(path.sep).join("/");
    const destinationRelative = `_decompiled/sources/${relativeFromRoot}`;
    seen.add(normalized);
    seen.add(destinationRelative);
    const destination = path.join(aiRepo, destinationRelative);
    if (fs.existsSync(destination)) continue;
    try {
      const buffer = fs.readFileSync(source);
      if (buffer.includes(0)) continue;
      const safe = redactFactText(buffer.toString("utf8"), destinationRelative, index, allowSecrets, captureSecret);
      if (safe == null) continue;
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.writeFileSync(destination, safe, "utf8");
      files += 1;
      bytes += Buffer.byteLength(safe);
    } catch {
      // Skip unreadable evidence files.
    }
  }
  if (files > 0) {
    onEvent({
      level: "info",
      message: `AI workspace: seeded ${files} evidence-cited source file(s) (${bytes} bytes) for validation.`,
    });
  }
  return { files, bytes };
}

export function removeAiWorkspace(workspaceRoot) {
  if (!workspaceRoot) return;
  // Cleanup must not fail a completed review. Root-owned leftovers from an
  // earlier scan are removed by the next scan container, which runs as root.
  for (const relative of ["ai-workspace", "opencode.json", ".opencode-runtime"]) {
    try {
      fs.rmSync(path.join(workspaceRoot, relative), { recursive: true, force: true });
    } catch (error) {
      if (!["EACCES", "EPERM", "EBUSY", "ENOENT"].includes(error?.code)) throw error;
    }
  }
}

export { OPENCODE_CONFIG };
