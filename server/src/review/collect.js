import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { parse as babelParse } from "@babel/parser";
import { config } from "../config.js";
import {
  DEFAULT_EXCLUDES,
  findDirectoriesWithFile,
  installedVersions,
  parseJsonOutput,
  readJson,
  run as runCommand,
  walkFiles,
} from "../../../review-kit/scripts/lib.mjs";
import { analyzeApk, apkSummary } from "./apk.js";
import { analyzeIos, iosCoverage, iosSummary } from "./ios.js";
import { runOpengrepScan } from "./opengrep.js";
import { decompiledSourceRoot, materializeApkSources } from "./apk-sources.js";
import { routeControlFindings } from "./route-controls.js";
import { buildRequestMap } from "./request-map.js";
import { webDefenseInventory } from "./web-defenses.js";
import { scanUploadForMalware } from "./malware.js";
import { collectContainerAudit } from "./container-audit.js";
import { collectApplicationAudit } from "./application-audit.js";

const execFileAsync = promisify(execFile);

function makeLoggedRunner(onCommand) {
  return async function runLogged(command, cwd, timeout = 120000, outputLimit = 6000, meta = {}) {
    onCommand?.({ phase: "start", command, cwd, ...meta });
    const result = await runCommand(command, cwd, timeout, outputLimit);
    const noSources = meta.optionalEmpty
      && result.status === "failed"
      && /No package sources found/i.test(`${result.stdout}\n${result.stderr}`);
    if (noSources) {
      onCommand?.({ phase: "note", message: "OSV audit skipped: no supported package sources or lockfiles found." });
      onCommand?.({
        phase: "finish",
        command,
        cwd,
        status: "completed",
        exit_code: 0,
        duration_ms: result.duration_ms,
        ...meta,
      });
      return { ...result, status: "completed", exit_code: 0 };
    }
    onCommand?.({
      phase: "finish",
      command,
      cwd,
      status: result.status,
      exit_code: result.exit_code,
      duration_ms: result.duration_ms,
      ...meta,
    });
    return result;
  };
}

async function commandAvailable(command, cwd, runLogged) {
  const result = await runLogged(`command -v ${command}`, cwd, 5000, 6000, { kind: "probe" });
  return result.status === "passed" && Boolean(result.stdout.trim());
}

const SOURCE_EXTENSIONS = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs", ".py", ".go", ".java",
  ".rb", ".php", ".cs", ".rs", ".kt", ".kts", ".swift", ".m", ".mm", ".scala", ".sh", ".bash", ".ps1",
  ".sql", ".vue", ".svelte", ".html", ".htm", ".xml", ".plist", ".entitlements", ".xcprivacy", ".yml", ".yaml", ".json", ".toml",
  ".ini", ".conf", ".cfg", ".properties", ".env", ".gradle", ".groovy", ".tf", ".tfvars",
]);

const SOURCE_BASENAMES = new Set([
  "dockerfile", "containerfile", "makefile", "jenkinsfile", "vagrantfile", "procfile",
]);

const GENERATED_BASENAMES = new Set([
  "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
  "bun.lock", "bun.lockb",
]);

const LANGUAGE_BY_EXT = {
  ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
  ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
  ".py": "Python", ".go": "Go",
  ".java": "Java", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".rs": "Rust",
  ".kt": "Kotlin", ".swift": "Swift", ".m": "Objective-C", ".mm": "Objective-C++", ".sh": "Shell", ".sql": "SQL",
  ".vue": "Vue", ".svelte": "Svelte",
};

function relative(root, file) {
  return path.relative(root, file).split(path.sep).join("/");
}

function collectStats(root) {
  // No file-count cap here. The inventory is the source of truth for scan
  // coverage: every file under the uploaded root is visited, and every file
  // that cannot be read is recorded with a reason instead of silently skipped.
  const files = walkFiles(root, { maxFiles: Number.MAX_SAFE_INTEGER, excludes: new Set(DEFAULT_EXCLUDES) });
  const byExtension = {};
  const byLanguage = {};
  const skippedByReason = {};
  let loc = 0;
  let filesScanned = 0;
  let linesScanned = 0;
  let bytesScanned = 0;
  const coverage = {
    files_total: files.length,
    files_scanned: 0,
    files_skipped: 0,
    lines_scanned: 0,
    bytes_scanned: 0,
    source_files_total: 0,
    source_files_scanned: 0,
    source_lines_scanned: 0,
    skipped_by_reason: skippedByReason,
    excluded_directories: [...DEFAULT_EXCLUDES].sort(),
  };
  const skip = (reason) => {
    coverage.files_skipped += 1;
    skippedByReason[reason] = (skippedByReason[reason] || 0) + 1;
  };
  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    const base = path.basename(file).toLowerCase();
    if (GENERATED_BASENAMES.has(base)) {
      skip("generated_lockfile");
      continue;
    }
    const isSource = SOURCE_EXTENSIONS.has(ext) || SOURCE_BASENAMES.has(base);
    if (isSource) coverage.source_files_total += 1;
    let stat;
    try {
      stat = fs.statSync(file);
    } catch {
      skip("unreadable");
      continue;
    }
    if (!isSource) {
      skip("unsupported_extension");
      continue;
    }
    if (stat.size > 25 * 1024 * 1024) {
      skip("too_large");
      continue;
    }
    try {
      const text = fs.readFileSync(file, "utf8");
      if (text.includes("\0")) {
        skip("binary");
        continue;
      }
      const lines = text === "" ? 0 : text.split(/\r\n|\r|\n/).length;
      loc += lines;
      filesScanned += 1;
      linesScanned += lines;
      bytesScanned += stat.size;
      coverage.source_files_scanned += 1;
      coverage.source_lines_scanned += lines;
      byExtension[ext] = byExtension[ext] || { files: 0, loc: 0 };
      byExtension[ext].files += 1;
      byExtension[ext].loc += lines;
      const language = LANGUAGE_BY_EXT[ext] || "Other";
      byLanguage[language] = (byLanguage[language] || 0) + lines;
    } catch {
      skip("unreadable");
    }
  }
  coverage.files_scanned = filesScanned;
  coverage.lines_scanned = linesScanned;
  coverage.bytes_scanned = bytesScanned;
  return {
    files_scanned: filesScanned,
    loc,
    by_extension: byExtension,
    by_language: byLanguage,
    coverage,
    truncated: false,
  };
}

function collectPackages(root) {
  const packages = [];
  for (const dir of findDirectoriesWithFile(root, ["package.json"], 3)) {
    const manifest = readJson(path.join(dir, "package.json"));
    if (!manifest) continue;
    const lockCandidates = [
      ["package-lock.json", "npm"],
      ["npm-shrinkwrap.json", "npm"],
      ["pnpm-lock.yaml", "pnpm"],
      ["yarn.lock", "yarn"],
      ["bun.lockb", "bun"],
      ["bun.lock", "bun"],
    ];
    const foundLock = lockCandidates.find(([name]) => fs.existsSync(path.join(dir, name)));
    packages.push({
      ecosystem: "node",
      path: relative(root, dir) || ".",
      name: manifest.name || null,
      version: manifest.version || null,
      dependency_count: Object.keys(manifest.dependencies || {}).length,
      dev_dependency_count: Object.keys(manifest.devDependencies || {}).length,
      lockfile: foundLock ? path.join(relative(root, dir) || ".", foundLock[0]) : null,
      lockfile_type: foundLock ? foundLock[1] : null,
      npm_audit_supported: Boolean(foundLock && foundLock[1] === "npm"),
    });
  }

  for (const dir of findDirectoriesWithFile(root, ["requirements.txt", "pyproject.toml", "Pipfile", "setup.py"], 3)) {
    if (packages.some((pkg) => pkg.ecosystem === "python" && pkg.path === (relative(root, dir) || "."))) continue;
    const requirements = path.join(dir, "requirements.txt");
    let dependencyCount = null;
    if (fs.existsSync(requirements)) {
      try {
        dependencyCount = fs.readFileSync(requirements, "utf8")
          .split(/\r\n|\r|\n/)
          .filter((line) => line.trim() && !line.trim().startsWith("#"))
          .length;
      } catch {
        dependencyCount = null;
      }
    }
    packages.push({
      ecosystem: "python",
      path: relative(root, dir) || ".",
      name: readPythonProjectName(dir),
      version: null,
      dependency_count: dependencyCount,
      dev_dependency_count: null,
      lockfile: fs.existsSync(path.join(dir, "requirements.txt")) ? path.join(relative(root, dir) || ".", "requirements.txt") : null,
      lockfile_type: fs.existsSync(path.join(dir, "requirements.txt")) ? "requirements" : null,
      npm_audit_supported: false,
    });
  }

  return packages;
}

function readPythonProjectName(dir) {
  for (const file of ["pyproject.toml", "setup.py"]) {
    const full = path.join(dir, file);
    if (!fs.existsSync(full)) continue;
    try {
      const text = fs.readFileSync(full, "utf8");
      const match = text.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
      if (match) return match[1];
    } catch {
      // Ignore parse failures.
    }
  }
  return null;
}

function detectStack(packages, root, stats) {
  const labels = new Set();
  for (const pkg of packages) {
    if (pkg.ecosystem === "node") labels.add("Node.js");
    if (pkg.ecosystem === "python") labels.add("Python");
  }
  for (const [file, label] of [
    ["go.mod", "Go"], ["Cargo.toml", "Rust"], ["composer.json", "PHP"],
    ["Gemfile", "Ruby"], ["pom.xml", "Java"], ["build.gradle", "Java"],
    ["build.gradle.kts", "Kotlin"],
  ]) {
    if (fs.existsSync(path.join(root, file))) labels.add(label);
  }
  const manifestFiles = walkFiles(root, { maxFiles: Number.MAX_SAFE_INTEGER });
  const dotnetProjects = manifestFiles.filter((file) => /\.csproj$/i.test(file));
  if (dotnetProjects.length) {
    let dotnetWeb = false;
    let dotnetMobile = false;
    for (const projectFile of dotnetProjects.slice(0, 20)) {
      try {
        const text = fs.readFileSync(projectFile, "utf8");
        if (/UseMaui\s*>\s*true|<UseMaui>/i.test(text) || /net\d+(?:\.\d+)?-(?:android|ios|maccatalyst|tizen)\b/i.test(text) || /Xamarin\.(?:Forms|Essentials|Android|iOS)/i.test(text)) dotnetMobile = true;
        if (/Microsoft\.NET\.Sdk\.Web|Microsoft\.AspNetCore/i.test(text)) dotnetWeb = true;
      } catch { /* ignore */ }
    }
    labels.add(dotnetMobile ? ".NET MAUI" : dotnetWeb ? "ASP.NET Core" : ".NET");
  }
  if (manifestFiles.some((file) => /\.sln$/i.test(file)) && ![...labels].some((label) => label.startsWith(".NET"))) labels.add(".NET");
  if (manifestFiles.some((file) => /\.(swift|m|mm)$/i.test(file)) || fs.existsSync(path.join(root, "Podfile")) || manifestFiles.some((file) => /\.xcodeproj\/project\.pbxproj$/i.test(file))) {
    labels.add("iOS");
    if (manifestFiles.some((file) => /\.swift$/i.test(file))) labels.add("Swift");
    if (manifestFiles.some((file) => /\.(m|mm)$/i.test(file))) labels.add("Objective-C");
  }
  if (manifestFiles.some((file) => /\.(kt|kts)$/i.test(file))) labels.add("Kotlin");
  if ((stats?.by_language?.TypeScript || 0) > 0 || manifestFiles.some((file) => /\.(ts|tsx|mts|cts)$/i.test(file))) {
    labels.add("TypeScript");
  }
  if (!labels.size) {
    for (const language of Object.keys(stats?.by_language || {})) {
      if (language !== "Other") labels.add(language);
    }
  }
  return labels.size ? [...labels].sort().join(", ") : "Unknown";
}

function findLine(file, needles) {
  try {
    const lines = fs.readFileSync(file, "utf8").split(/\r\n|\r|\n/);
    for (let index = 0; index < lines.length; index += 1) {
      if (needles.some((needle) => lines[index].includes(needle))) {
        return { line_start: index + 1, line_end: index + 1, excerpt: lines[index].trim() };
      }
    }
  } catch {
    // Ignore.
  }
  return null;
}

async function collectNodeAudits(root, packages, runLogged) {
  const audits = [];
  for (const pkg of packages.filter((item) => item.ecosystem === "node" && item.npm_audit_supported)) {
    const packageDir = path.resolve(root, pkg.path);
    const versions = installedVersions(packageDir);
    const result = await runLogged("npm audit --json", packageDir, 180000, 32 * 1024 * 1024, { kind: "audit", tool: "npm" });
    const parsed = parseJsonOutput(result.stdout);
    if (!parsed) {
      audits.push({
        name: pkg.path === "." ? "Node.js (root)" : `Node.js (${pkg.path})`,
        path: pkg.path,
        total: 0,
        counts: { total: 0 },
        packages: [],
        error: "npm audit did not return parseable JSON. The project may be offline or the lockfile may be invalid.",
      });
      continue;
    }
    const vulnerabilities = parsed.vulnerabilities || {};
    const packagesWithVulns = Object.entries(vulnerabilities).map(([name, vuln]) => {
      return {
        name,
        version: versions.get(name) || null,
        severity: vuln.severity || "unknown",
        range: vuln.range || null,
        fix_available: vuln.fixAvailable === false ? false : Boolean(vuln.fixAvailable),
        fix_version: vuln.fixAvailable && typeof vuln.fixAvailable === "object" ? (vuln.fixAvailable.version || null) : null,
        fix_name: vuln.fixAvailable && typeof vuln.fixAvailable === "object" ? (vuln.fixAvailable.name || null) : null,
        via: (vuln.via || []).map((item) => (
          typeof item === "string" ? item : (item.title || item.url || "advisory")
        )).slice(0, 4),
      };
    });
    audits.push({
      name: pkg.path === "." ? "Node.js (root)" : `Node.js (${pkg.path})`,
      path: pkg.path,
      total: parsed.metadata?.vulnerabilities?.total ?? packagesWithVulns.length,
      counts: parsed.metadata?.vulnerabilities || { total: packagesWithVulns.length },
      packages: packagesWithVulns,
      command_status: result.status,
    });
  }
  return audits;
}

async function collectPythonAudits(root, packages, runLogged) {
  const pythonPackages = packages.filter((item) => item.ecosystem === "python");
  if (!pythonPackages.length) return [];
  if (!(await commandAvailable("pip-audit", root, runLogged))) {
    return [{
      name: "Python (pip-audit)",
      path: pythonPackages[0].path,
      total: 0,
      counts: { total: 0 },
      packages: [],
      error: "pip-audit is not installed in the review container; Python dependency audit was skipped.",
    }];
  }

  const audits = [];
  for (const pkg of pythonPackages) {
    const packageDir = path.resolve(root, pkg.path);
    const requirements = path.join(packageDir, "requirements.txt");
    const command = fs.existsSync(requirements)
      ? "pip-audit --format json -r requirements.txt"
      : "pip-audit --format json";
    const result = await runLogged(command, packageDir, 180000, 32 * 1024 * 1024, { kind: "audit", tool: "pip-audit" });
    const parsed = parseJsonOutput(result.stdout);
    if (!parsed) {
      audits.push({
        name: pkg.path === "." ? "Python (root)" : `Python (${pkg.path})`,
        path: pkg.path,
        total: 0,
        counts: { total: 0 },
        packages: [],
        error: "pip-audit did not return parseable JSON.",
      });
      continue;
    }
    const dependencies = Array.isArray(parsed) ? parsed : (parsed.dependencies || []);
    const vulnerable = [];
    for (const dependency of dependencies) {
      for (const vuln of dependency.vulns || []) {
        vulnerable.push({
          name: dependency.name,
          version: dependency.version || null,
          severity: "unknown",
          via: [vuln.id || vuln.description || "Python advisory"].slice(0, 2),
          fix_available: Boolean(vuln.fix_versions?.length),
          fix_version: vuln.fix_versions?.[0] || null,
        });
      }
    }
    audits.push({
      name: pkg.path === "." ? "Python (root)" : `Python (${pkg.path})`,
      path: pkg.path,
      total: vulnerable.length,
      counts: { unknown: vulnerable.length, total: vulnerable.length },
      packages: vulnerable,
      command_status: result.status,
    });
  }
  return audits;
}

function osvSeverity(maxSeverity) {
  const score = Number(maxSeverity);
  if (!Number.isFinite(score)) return "medium";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

const OSV_SOURCE_NAMES = new Set([
  "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb",
  "requirements.txt", "pipfile.lock", "poetry.lock", "uv.lock", "pyproject.toml",
  "go.mod", "go.sum", "cargo.lock", "gemfile.lock", "composer.lock",
  "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
  "packages.lock.json", "directory.packages.props", "mix.lock", "pubspec.lock",
  "package.resolved", "podfile.lock", "cartfile.resolved", "conan.lock", "vcpkg.json",
]);
const OSV_SOURCE_EXTENSIONS = [".csproj", ".fsproj", ".vbproj", ".sln"];

function hasOsvSources(root) {
  const files = walkFiles(root, { maxFiles: Number.MAX_SAFE_INTEGER });
  return files.some((file) => {
    const base = path.basename(file).toLowerCase();
    return OSV_SOURCE_NAMES.has(base) || OSV_SOURCE_EXTENSIONS.some((extension) => base.endsWith(extension));
  });
}

async function collectOsvAudit(root, runLogged, { npmAuditedPaths = new Set(), pythonAuditedPaths = new Set(), onCommand = () => {} } = {}) {
  if (!(await commandAvailable("osv-scanner", root, runLogged))) {
    return [{
      name: "OSV multi-language audit",
      path: ".",
      total: 0,
      counts: { total: 0 },
      packages: [],
      error: "osv-scanner is not installed in the review container.",
    }];
  }

  if (!hasOsvSources(root)) {
    onCommand({ phase: "note", message: "OSV audit skipped: no supported package manifests or lockfiles found." });
    return [];
  }

  const result = await runLogged("osv-scanner scan source --recursive --format json --all-vulns --verbosity error .", root, 240000, 32 * 1024 * 1024, { kind: "audit", tool: "osv-scanner", optionalEmpty: true });
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    if (/No package sources found/i.test(`${result.stdout}\n${result.stderr}`)) {
      return [];
    }
    return [{
      name: "OSV multi-language audit",
      path: ".",
      total: 0,
      counts: { total: 0 },
      packages: [],
      error: "osv-scanner did not return parseable JSON.",
      command_status: result.status,
    }];
  }

  const packages = [];
  const seen = new Set();
  for (const scanResult of parsed.results || []) {
    const sourcePath = scanResult.source?.path ? path.relative(root, scanResult.source.path).split(path.sep).join("/") : null;
    const sourceDir = sourcePath ? (path.posix.dirname(sourcePath) === "." ? "." : path.posix.dirname(sourcePath)) : ".";
    for (const entry of scanResult.packages || []) {
      const pkg = entry.package || {};
      const ecosystem = String(pkg.ecosystem || "").toLowerCase();
      // Skip only package sources that already have a dedicated audit with
      // stronger fix data. pnpm/yarn/bun lockfiles do not support npm audit,
      // so OSV remains responsible for those npm packages.
      if (ecosystem === "npm" && npmAuditedPaths.has(sourceDir)) continue;
      if (ecosystem === "pypi" && pythonAuditedPaths.has(sourceDir)) continue;
      const groups = (entry.groups || []).filter((group) => (group.ids || []).length);
      if (!groups.length) continue;
      const key = `${ecosystem}|${pkg.name}|${pkg.version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const maxScore = Math.max(...groups.map((group) => Number(group.max_severity) || 0));
      const severity = osvSeverity(maxScore);
      const ids = [...new Set(groups.flatMap((group) => group.ids || []))].slice(0, 4);
      let evidence = null;
      if (sourcePath) {
        const sourceFile = path.resolve(root, sourcePath);
        const found = findLine(sourceFile, [pkg.name, `"${pkg.name}"`, ` ${pkg.name} `]);
        if (found) {
          evidence = {
            path: sourcePath,
            line_start: found.line_start,
            line_end: found.line_end,
            excerpt: found.excerpt,
            claim: `${pkg.name} is declared in ${sourcePath}.`,
          };
        }
      }
      packages.push({
        name: pkg.name,
        version: pkg.version || null,
        severity,
        range: null,
        fix_available: null,
        via: ids,
        ecosystem: pkg.ecosystem || null,
        evidence_path: sourcePath,
        evidence,
      });
    }
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0, total: packages.length };
  for (const pkg of packages) counts[pkg.severity] += 1;
  return [{
    name: "OSV multi-language audit",
    path: ".",
    total: packages.length,
    counts,
    packages,
    command_status: result.status,
  }];
}

async function execFileLogged(command, args, options, displayCommand, onCommand, tool, logIt = true) {
  const started = Date.now();
  if (logIt) {
    onCommand?.({ phase: "start", command: displayCommand, cwd: options.cwd, kind: "syntax", tool });
  }
  try {
    const result = await execFileAsync(command, args, options);
    if (logIt) {
      onCommand?.({
        phase: "finish",
        command: displayCommand,
        cwd: options.cwd,
        status: "passed",
        exit_code: 0,
        duration_ms: Date.now() - started,
        kind: "syntax",
        tool,
      });
    }
    return result;
  } catch (error) {
    if (logIt) {
      onCommand?.({
        phase: "finish",
        command: displayCommand,
        cwd: options.cwd,
        status: error?.killed ? "timeout" : "failed",
        exit_code: typeof error?.code === "number" ? error.code : 1,
        duration_ms: Date.now() - started,
        kind: "syntax",
        tool,
      });
    }
    throw error;
  }
}

async function collectSyntax(root, onCommand, runLogged) {
  const failures = [];
  let checked = 0;
  let failed = 0;
  let truncated = false;
  const started = Date.now();

  // Babel parses JavaScript, TypeScript, JSX and TSX without needing a build.
  const webFiles = walkFiles(root, { maxFiles: 50000, extensions: [".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs"] });
  truncated = truncated || webFiles.length >= 50000;
  for (const file of webFiles) {
    checked += 1;
    try {
      const code = fs.readFileSync(file, "utf8");
      babelParse(code, {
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
    } catch (error) {
      failed += 1;
      failures.push({ path: relative(root, file), error: String(error?.message || "syntax error").slice(0, 1200) });
    }
  }

  if (await commandAvailable("python3", root, runLogged)) {
    const pyFiles = walkFiles(root, { maxFiles: 50000, extensions: [".py"] });
    truncated = truncated || pyFiles.length >= 50000;
    if (pyFiles.length) {
      const script = [
        "import ast,json,pathlib,sys",
        "root=pathlib.Path(sys.argv[1])",
        "skip={'.git','node_modules','.venv','venv','__pycache__','dist','build'}",
        "checked=0",
        "fail=[]",
        "for p in sorted(root.rglob('*.py')):",
        "    if any(part in skip for part in p.parts): continue",
        "    checked += 1",
        "    if checked > 500: break",
        "    try:",
        "        ast.parse(p.read_text(encoding='utf-8'), filename=str(p))",
        "    except Exception as exc:",
        "        fail.append({'path':str(p.relative_to(root)),'error':str(exc)})",
        "print(json.dumps({'checked':checked,'failures':fail,'truncated':checked>500}))",
      ].join("\n");
      try {
        const result = await execFileLogged("python3", ["-c", script, root], {
          cwd: root,
          timeout: 60000,
          maxBuffer: 4 * 1024 * 1024,
        }, `python3 -c "<python syntax check>" .`, onCommand, "python3");
        const parsed = parseJsonOutput(result.stdout);
        if (parsed) {
          checked += parsed.checked || 0;
          failed += (parsed.failures || []).length;
          failures.push(...(parsed.failures || []).slice(0, 50));
        }
      } catch (error) {
        failed += 1;
        failures.push({ path: "python3", error: String(error?.stderr || error?.message || "Python syntax check failed").slice(0, 1200) });
      }
    }
  }

  if (await commandAvailable("gofmt", root, runLogged)) {
    const goFiles = walkFiles(root, { maxFiles: 50000, extensions: [".go"] });
    truncated = truncated || goFiles.length >= 50000;
    const logLimit = 25;
    for (let index = 0; index < goFiles.length; index += 1) {
      const file = goFiles[index];
      checked += 1;
      try {
        await execFileLogged("gofmt", ["-e", "-l", file], { cwd: root, timeout: 5000, maxBuffer: 1024 * 1024 }, `gofmt -e -l ${relative(root, file)}`, onCommand, "gofmt", index < logLimit);
      } catch (error) {
        failed += 1;
        failures.push({ path: relative(root, file), error: String(error?.stderr || error?.message || "Go syntax error").slice(0, 1200) });
      }
    }
    if (goFiles.length > logLimit) {
      onCommand?.({ phase: "note", message: `${goFiles.length - logLimit} additional gofmt command(s) not printed individually.` });
    }
  }

  if (await commandAvailable("ruby", root, runLogged)) {
    const rubyFiles = walkFiles(root, { maxFiles: 50000, extensions: [".rb"] });
    truncated = truncated || rubyFiles.length >= 50000;
    const logLimit = 25;
    for (let index = 0; index < rubyFiles.length; index += 1) {
      const file = rubyFiles[index];
      checked += 1;
      try {
        await execFileLogged("ruby", ["-c", file], { cwd: root, timeout: 5000, maxBuffer: 1024 * 1024 }, `ruby -c ${relative(root, file)}`, onCommand, "ruby", index < logLimit);
      } catch (error) {
        failed += 1;
        failures.push({ path: relative(root, file), error: String(error?.stderr || error?.message || "Ruby syntax error").slice(0, 1200) });
      }
    }
    if (rubyFiles.length > logLimit) {
      onCommand?.({ phase: "note", message: `${rubyFiles.length - logLimit} additional ruby command(s) not printed individually.` });
    }
  }

  if (await commandAvailable("php", root, runLogged)) {
    const phpFiles = walkFiles(root, { maxFiles: 50000, extensions: [".php"] });
    truncated = truncated || phpFiles.length >= 50000;
    const logLimit = 25;
    for (let index = 0; index < phpFiles.length; index += 1) {
      const file = phpFiles[index];
      checked += 1;
      try {
        await execFileLogged("php", ["-l", file], { cwd: root, timeout: 5000, maxBuffer: 1024 * 1024 }, `php -l ${relative(root, file)}`, onCommand, "php", index < logLimit);
      } catch (error) {
        failed += 1;
        failures.push({ path: relative(root, file), error: String(error?.stderr || error?.message || "PHP syntax error").slice(0, 1200) });
      }
    }
    if (phpFiles.length > logLimit) {
      onCommand?.({ phase: "note", message: `${phpFiles.length - logLimit} additional php command(s) not printed individually.` });
    }
  }

  return {
    label: "JavaScript / TypeScript / JSX / Python / Go / Ruby / PHP syntax",
    checked,
    failed,
    failures,
    duration_ms: Date.now() - started,
    truncated,
  };
}

function iosContainerPath(root, options = {}) {
  const archivePath = options.archivePath && fs.existsSync(options.archivePath) ? options.archivePath : null;
  const filename = String(options.filename || "").toLowerCase();
  const extension = path.extname(filename);
  if (archivePath && (extension === ".ipa" || options.iosPackage === true)) return archivePath;
  if (!archivePath) return null;
  const rootEntries = fs.existsSync(root) ? fs.readdirSync(root) : [];
  if (rootEntries.some((entry) => entry.toLowerCase() === "payload")) return archivePath;
  if (rootEntries.some((entry) => entry.toLowerCase().endsWith(".app"))) return archivePath;
  return null;
}

export function isIosSourceTree(root) {
  if (!root || !fs.existsSync(root)) return false;
  const files = walkFiles(root, { maxFiles: Number.MAX_SAFE_INTEGER });
  const relative = files.map((file) => path.relative(root, file).split(path.sep).join("/"));
  const lower = relative.map((file) => file.toLowerCase());
  const projects = lower.filter((file) => /\.xcodeproj\/project\.pbxproj$/.test(file)
    || /(^|\/)(podfile|package\.swift|cartfile)$/.test(file));
  const sources = lower.filter((file) => /\.(swift|m|mm)$/.test(file));
  const infoPlists = lower.filter((file) => /(^|\/)info\.plist$/.test(file));
  if (!sources.length) return false;
  // A real iOS source upload has an Xcode/Swift project at the root or top
  // level, or a source tree that is overwhelmingly Swift/Objective-C. A mixed
  // repository with a small iOS demo fixture must not be classified as iOS.
  const projectAtTop = projects.some((file) => file.split("/").length <= 2);
  const infoAtTop = infoPlists.some((file) => file.split("/").length <= 2);
  const codeFiles = lower.filter((file) => /\.(swift|m|mm|h|java|kt|kts|js|jsx|ts|tsx|py|go|rs|cs|php|rb|dart)$/.test(file));
  const iosRatio = sources.length / Math.max(1, codeFiles.length);
  return projectAtTop || (infoAtTop && (sources.length >= 3 || iosRatio >= 0.2));
}

function androidContainerPath(root, options = {}) {
  const archivePath = options.archivePath && fs.existsSync(options.archivePath) ? options.archivePath : null;
  const filename = String(options.filename || "").toLowerCase();
  const extension = path.extname(filename);
  if (archivePath && ([".apk", ".aab", ".apks", ".xapk", ".apkm"].includes(extension) || options.androidPackage === true)) return archivePath;
  if (!archivePath) return null;
  const rootEntries = fs.existsSync(root) ? fs.readdirSync(root) : [];
  const hasDex = rootEntries.some((entry) => /^classes\d*\.dex$/i.test(entry));
  if (fs.existsSync(path.join(root, "AndroidManifest.xml")) && hasDex) return archivePath;
  if (fs.existsSync(path.join(root, "base", "manifest")) || fs.existsSync(path.join(root, "base", "dex"))) return archivePath;
  return null;
}

// The deterministic lane only understands a fixed set of patterns. Opengrep
// covers the rest of the language matrix, so it is gated on the presence of
// any file it could actually parse.
const STATIC_ANALYSIS_EXTENSIONS = new Set([
  ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".cs", ".ex", ".exs", ".go",
  ".java", ".js", ".jsx", ".kt", ".kts", ".lua", ".mjs", ".cjs", ".mts", ".cts",
  ".php", ".pl", ".pm", ".py", ".rb", ".r", ".rs", ".scala", ".sh", ".swift", ".m", ".mm",
  ".ts", ".tsx", ".vue", ".svelte", ".html", ".sql", ".tf", ".yaml", ".yml",
  ".json", ".xml", ".conf", ".ini", ".toml", ".hcl",
]);

function hasStaticAnalysisSources(root) {
  return walkFiles(root, { maxFiles: 50000 }).some((file) => (
    STATIC_ANALYSIS_EXTENSIONS.has(path.extname(file).toLowerCase())
  ));
}

// APKs are archives, not source trees. Once jadx has produced Java, point the
// engine at the app's own package instead of the empty upload directory. The
// package subtree keeps the run bounded: a large Flutter or React Native APK
// can decompile tens of thousands of framework classes that are not the app.
function apkSourcesRoot(reviewDirPath, repoRoot, packageName) {
  const sourceRoot = decompiledSourceRoot(reviewDirPath, repoRoot);
  if (!sourceRoot) return null;
  const targetRoot = path.join(reviewDirPath || path.dirname(sourceRoot), "_decompiled", "app-sources");
  const selected = materializeApkSources(sourceRoot, targetRoot, {
    packageName,
    maxFiles: 2500,
    maxBytes: 48 * 1024 * 1024,
  });
  if (!selected.root || !hasStaticAnalysisSources(selected.root)) return null;
  return selected.root;
}

async function collectStaticAnalysis(root, runLogged, options = {}) {
  const base = {
    engine: "opengrep",
    enabled: options.enabled !== false,
    version: null,
    config: options.configName || "auto",
    rules: 0,
    findings: [],
    error: null,
    warning: null,
    sarif_path: null,
    duration_ms: 0,
  };
  if (options.enabled === false) return { ...base, skipped: "disabled by OPENGREP_ENABLED" };
  if (!hasStaticAnalysisSources(root)) {
    return { ...base, skipped: "no supported source files found" };
  }
  const outputDir = options.outputDir || path.join(root, ".review-evidence");
  const scannedFiles = walkFiles(root, { maxFiles: 50000 })
    .filter((file) => STATIC_ANALYSIS_EXTENSIONS.has(path.extname(file).toLowerCase())).length;
  const scan = await runOpengrepScan({
    root,
    outputPath: path.join(outputDir, "opengrep.sarif"),
    runLogged,
    configName: options.configName,
    timeoutMs: options.timeoutMs,
    jobs: options.jobs,
    maxFindings: options.maxFindings,
    artifactEvidence: options.artifactEvidence === true,
  });
  return {
    ...base,
    ...scan,
    scanned_files: scannedFiles,
    source: options.source || "repository",
    source_root: root,
  };
}

export async function collectReviewContext(root, options = {}) {
  const onStage = options.onStage || (() => {});
  const onPartial = options.onPartial || (() => {});
  const onCommand = options.onCommand || (() => {});
  const runLogged = makeLoggedRunner(onCommand);
  const auditSummary = (items) => items.map((audit) => ({
    name: audit.name,
    path: audit.path,
    total: audit.total,
    counts: audit.counts,
    error: audit.error || null,
  }));
  onStage("collecting");
  const cachedFacts = options.cachedFacts && typeof options.cachedFacts === "object" ? options.cachedFacts : null;
  const stats = cachedFacts?.stats && typeof cachedFacts.stats === "object" ? cachedFacts.stats : collectStats(root);
  const packages = Array.isArray(cachedFacts?.packages) ? cachedFacts.packages : collectPackages(root);
  const androidPath = androidContainerPath(root, options);
  const iosPath = iosContainerPath(root, options);
  const iosSource = !iosPath && isIosSourceTree(root) ? root : null;
  let apk = null;
  let ios = null;
  let apkSources = null;
  let apkSourcesPromise = null;
  if (androidPath) {
    const cachedApk = cachedFacts?.apk && typeof cachedFacts.apk === "object" && cachedFacts.apk.package ? cachedFacts.apk : null;
    if (cachedApk) {
      apk = cachedApk;
      onCommand?.({ phase: "note", message: "Reusing cached decompilation and APK facts from an identical upload; deterministic and AI vulnerability analysis will run fresh." });
      apkSources = apkSourcesRoot(options.reviewDir, root, apk?.package);
      if (options.apkSourcesPromise) {
        await Promise.resolve(options.apkSourcesPromise).catch(() => null);
        apkSources = apkSourcesRoot(options.reviewDir, root, apk?.package) || apkSources;
      } else if (!apkSources && typeof options.prepareApkSources === "function") {
        await Promise.resolve().then(() => options.prepareApkSources()).catch(() => null);
        apkSources = apkSourcesRoot(options.reviewDir, root, apk?.package) || apkSources;
      }
    } else {
      apk = await analyzeApk({
        filePath: androidPath,
        onCommand,
        timeoutMs: options.apkTimeoutMs,
        evidenceDir: path.join(root, ".review-evidence"),
        decompiledDir: path.join(root, "_decompiled"),
        // The runner owns the Java decode lane and its speed profile; running a
        // second full jadx pass here blocks stack detection and package facts.
        skipDecompile: true,
      });
      const apkInfo = apkSummary(apk);
      if (apkInfo) onPartial({ apk: apkInfo });
      // Decompile in parallel with the dependency/syntax checks, then wait for
      // the tree before the static-analysis lane. Without this an APK review
      // always reports "no supported source files found".
      apkSources = apkSourcesRoot(options.reviewDir, root, apk?.package);
      if (options.apkSourcesPromise) {
        // Always wait for the decode promise, even when a partial tree already
        // exists. Scanning a half-written decompiled tree produced spurious
        // zero-file/zero-finding source results.
        apkSourcesPromise = Promise.resolve(options.apkSourcesPromise)
          .then(() => apkSourcesRoot(options.reviewDir, root, apk?.package))
          .catch(() => null);
      } else if (!apkSources && typeof options.prepareApkSources === "function") {
        apkSourcesPromise = Promise.resolve()
          .then(() => options.prepareApkSources())
          .then(() => apkSourcesRoot(options.reviewDir, root, apk?.package))
          .catch(() => null);
      }
    }
  }
  if (iosPath || iosSource) {
    const cachedIos = cachedFacts?.ios && typeof cachedFacts.ios === "object" ? cachedFacts.ios : null;
    if (cachedIos) {
      ios = cachedIos;
      onCommand?.({ phase: "note", message: "Reusing cached iOS facts from an identical upload; deterministic and AI vulnerability analysis will run fresh." });
    } else {
      ios = await analyzeIos({
        filePath: iosPath || iosSource,
        onCommand,
        timeoutMs: options.iosTimeoutMs || config.iosTimeoutMs,
        evidenceDir: path.join(root, ".review-evidence"),
      });
    }
    const iosInfo = iosSummary(ios);
    if (iosInfo) onPartial({ ios: iosInfo });
  }
  const apkInfo = apkSummary(apk);
  const iosInfo = iosSummary(ios);
  const stack = cachedFacts?.stack || (apkInfo?.package
    ? `Android (${apkInfo.framework_profile?.primary?.shortLabel || "APK"})`
    : iosInfo?.bundle_id
      ? `iOS (${String(iosInfo.format || "ipa").toUpperCase()})`
      : detectStack(packages, root, stats));
  onPartial({
    stack,
    ...(apkInfo ? { apk: apkInfo } : {}),
    ...(iosInfo ? { ios: iosInfo } : {}),
    stats: {
      files_scanned: stats.files_scanned,
      loc: stats.loc,
      by_language: stats.by_language,
    },
    packages: packages.map((pkg) => ({
      path: pkg.path,
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      dependency_count: pkg.dependency_count,
    })),
  });

  onStage("auditing");
  const npmAuditedPaths = new Set(
    packages
      .filter((pkg) => pkg.ecosystem === "node" && pkg.npm_audit_supported)
      .map((pkg) => pkg.path || "."),
  );
  const pythonAuditedPaths = new Set(
    packages
      .filter((pkg) => pkg.ecosystem === "python" && pkg.lockfile)
      .map((pkg) => pkg.path || "."),
  );
  let audits = await collectNodeAudits(root, packages, runLogged);
  onPartial({ audits: auditSummary(audits) });
  audits = [...audits, ...(await collectPythonAudits(root, packages, runLogged))];
  onPartial({ audits: auditSummary(audits) });
  audits = [...audits, ...(await collectOsvAudit(root, runLogged, { npmAuditedPaths, pythonAuditedPaths, onCommand }))];
  audits = [...audits, ...(await collectContainerAudit(root, runLogged, { commandAvailable }))];
  audits = [...audits, ...(await collectApplicationAudit(root, { onCommand }))];
  onPartial({ audits: auditSummary(audits), audits_complete: true });

  onStage("syntax");
  let syntax;
  if (androidPath || iosPath) {
    syntax = {
      label: iosPath ? "Not applicable to compiled iOS app bundles" : "Not applicable to compiled APK bytecode",
      checked: 0,
      failed: 0,
      failures: [],
      duration_ms: 0,
      truncated: false,
      skipped: true,
    };
    onPartial({ syntax: { label: syntax.label, checked: 0, failed: 0, skipped: true } });
    onCommand?.({
      phase: "note",
      message: iosPath
        ? "Syntax checks are not applicable to compiled iOS app bundles. Binary and resource analysis runs in the static stages."
        : "Syntax checks are not applicable to compiled APK bytecode. Java is decompiled for static analysis and parsed by the SAST engine; Smali is generated for inspection.",
    });
  } else {
    syntax = await collectSyntax(root, onCommand, runLogged);
    onPartial({
      syntax: {
        label: syntax.label,
        checked: syntax.checked,
        failed: syntax.failed,
      },
    });
  }

  // Runs under the existing deterministic collection stages; the UI timeline
  // does not need a new stage for a sub-second-to-minute check.
  if (apkSourcesPromise) {
    // startApkDecode resolves with decode metadata, not a source-tree path.
    // Re-materialize the app package after the decode so opengrep and the
    // source patterns scan real files instead of an object.
    await apkSourcesPromise.catch(() => null);
    apkSources = apkSourcesRoot(options.reviewDir, root, apk?.package) || apkSources;
  }
  const sast = await collectStaticAnalysis(apkSources || root, runLogged, {
    enabled: options.opengrepEnabled,
    configName: options.opengrepConfig,
    timeoutMs: options.opengrepTimeoutMs,
    // A decompiled app tree is much larger than a typical source upload.
    jobs: apkSources ? Math.max(Number(options.opengrepJobs) || 2, 4) : options.opengrepJobs,
    maxFindings: options.opengrepMaxFindings,
    // Decompiled APK Java is not present in the review workspace, so the
    // validator must treat the cited paths as artifact references.
    artifactEvidence: Boolean(apkSources),
    outputDir: options.reviewDir,
    source: apkSources ? "decompiled-apk" : "repository",
  });
  onPartial({
    sast: {
      engine: sast.engine,
      rules: sast.rules,
      findings: sast.findings.length,
      scanned_files: sast.scanned_files || 0,
      source: sast.source || "repository",
      source_root: sast.source_root || null,
      error: sast.error || null,
      skipped: sast.skipped || null,
    },
  });

  const checks = [];
  if (packages.some((pkg) => pkg.ecosystem === "node")) {
    const nodeAudits = audits.filter((audit) => audit.name.startsWith("Node.js"));
    const skipped = nodeAudits.length === 0 || nodeAudits.every((audit) => /not installed/i.test(audit.error || ""));
    checks.push({
      name: "Node.js dependency audit",
      status: skipped ? "skipped" : (nodeAudits.some((audit) => !audit.error) ? "passed" : "failed"),
      summary: nodeAudits.map((audit) => `${audit.name}: ${audit.error || `${audit.total} vulnerabilities`}`).join("; ") || "not run",
    });
  }
  if (packages.some((pkg) => pkg.ecosystem === "python")) {
    const pythonAudits = audits.filter((audit) => audit.name.startsWith("Python"));
    const skipped = pythonAudits.length > 0 && pythonAudits.every((audit) => /not installed/i.test(audit.error || ""));
    checks.push({
      name: "Python dependency audit",
      status: skipped ? "skipped" : (pythonAudits.some((audit) => !audit.error) ? "passed" : "failed"),
      summary: pythonAudits.map((audit) => `${audit.name}: ${audit.error || `${audit.total} vulnerabilities`}`).join("; ") || "not run",
    });
  }

  const osvAudit = audits.find((audit) => audit.name === "OSV multi-language audit");
  if (osvAudit) {
    checks.push({
      name: "OSV multi-language audit",
      status: osvAudit.error ? "failed" : "passed",
      summary: osvAudit.error || `${osvAudit.total} non-Node/Python vulnerabilities across supported lockfiles`,
    });
  }

  const containerAudits = audits.filter((audit) => audit.name.startsWith("Container image ("));
  if (containerAudits.length) {
    const attempted = containerAudits.filter((audit) => !audit.skipped);
    checks.push({
      name: "Container image audit",
      status: attempted.length ? (attempted.some((audit) => !audit.error) ? "passed" : "failed") : "skipped",
      summary: containerAudits
        .map((audit) => `${audit.name}: ${audit.skipped ? "skipped (no Docker daemon in the isolated review container)" : (audit.error || `${audit.total} vulnerabilities`)}`)
        .join("; "),
    });
  }

  const applicationAudit = audits.find((audit) => audit.name === "Application advisory audit");
  if (applicationAudit) {
    checks.push({
      name: "Application advisory audit",
      status: applicationAudit.error ? "failed" : "passed",
      summary: applicationAudit.error
        || `${applicationAudit.total} application advisories for ${applicationAudit.product || "the detected application"} ${applicationAudit.version || ""}`.trim(),
    });
  }

  const sensitiveArtifacts = options.sensitiveArtifacts || [];
  if (sast.error) {
    checks.push({
      name: "Opengrep static analysis",
      status: "failed",
      summary: sast.error,
    });
  } else if (sast.skipped) {
    checks.push({
      name: "Opengrep static analysis",
      status: "passed",
      summary: `Skipped: ${sast.skipped}.`,
    });
  } else {
    checks.push({
      name: "Opengrep static analysis",
      status: "passed",
      summary: `${sast.findings.length} finding(s) with ${sast.rules || 0} rules loaded across ${sast.scanned_files || 0} ${sast.source === "decompiled-apk" ? "decompiled APK" : "source"} file(s)${sast.version ? ` (opengrep ${sast.version})` : ""}${sast.warning ? `; ${sast.warning}` : ""}`,
    });
  }
  if (sensitiveArtifacts.length) {
    checks.push({
      name: "Sensitive artifact inventory",
      status: "failed",
      summary: `${sensitiveArtifacts.length} sensitive file(s) were present in the source folder and excluded from the upload; contents were not retained or sent to the model${sensitiveArtifacts.some((item) => /(^|\/)\.env(\.|$)/i.test(item.path)) ? " (environment files were inspected only for unsafe defaults)" : ""}: ${sensitiveArtifacts.slice(0, 8).map((item) => item.path).join(", ")}${sensitiveArtifacts.length > 8 ? ", ..." : ""}`,
    });
  }

  const envAudits = options.envAudits || [];
  if (envAudits.length) {
    const files = [...new Set(envAudits.map((item) => item.path))];
    checks.push({
      name: "Environment default audit",
      status: "failed",
      summary: `${envAudits.length} unsafe default(s) found in ${files.length} environment file(s): ${files.slice(0, 6).join(", ")}${files.length > 6 ? ", ..." : ""}. Values were redacted.`,
    });
  }

  if (apkInfo) {
    const components = apkInfo.component_counts || {};
    checks.push({
      name: "Android APK assessment",
      status: apkInfo.errors?.length ? "failed" : "passed",
      summary: apkInfo.package
        ? `${apkInfo.format.toUpperCase()} ${apkInfo.package} · ${apkInfo.version_name || "unknown version"} · ${components.activities || 0} activities / ${components.services || 0} services / ${components.receivers || 0} receivers / ${components.providers || 0} providers · ${apkInfo.permission_count} permissions · ${apkInfo.framework_profile?.primary?.label || "runtime unknown"} · ${apkInfo.signing?.debug_certificate ? "debug certificate" : "certificate checked"}`
        : (apkInfo.errors?.[0] || "APK assessment did not return package metadata."),
    });
  }

  const malware = await scanUploadForMalware({
    archivePath: options.archivePath || null,
    root,
    apk,
    onEvent: (event) => onCommand({ phase: "note", message: event.message }),
  });
  if (malware?.enabled) {
    checks.push({
      name: "Malware scan",
      status: malware.status === "detected" ? "failed" : malware.status === "clean" ? "passed" : "skipped",
      summary: malware.summary || `Malware scan ${malware.status}.`,
    });
    onPartial({
      malware: {
        status: malware.status,
        sha256: malware.sha256,
        detections: malware.detections?.length || 0,
        clamav: malware.clamav?.status || null,
        yara: malware.yara?.status || null,
        virustotal: malware.virustotal?.status || null,
      },
    });
  }

  if (ios) {
    const defenses = ios.defenses || {};
    const inventory = [];
    if (defenses.jailbreak_detection) inventory.push("jailbreak detection");
    if (defenses.anti_debug) inventory.push("anti-debug");
    if (defenses.anti_vm) inventory.push("anti-simulator");
    if (defenses.anti_tamper) inventory.push("anti-tamper");
    if (defenses.frida_detection) inventory.push("Frida/Cycript detection");
    if (defenses.certificate_pinning) inventory.push("certificate pinning");
    if (defenses.pairip) inventory.push("PairIP license/integrity");
    for (const packer of Array.isArray(defenses.packers) ? defenses.packers : []) inventory.push(`obfuscation ${packer}`);
    if (defenses.encrypted) inventory.push("FairPlay-encrypted binary");
    checks.push({
      name: "iOS static assessment",
      status: "passed",
      summary: `${iosInfo?.bundle_id || "iOS package"}: ${iosInfo?.component_counts?.frameworks || 0} framework(s), ${iosInfo?.component_counts?.extensions || 0} extension(s), ${iosInfo?.component_counts?.binaries || 0} binary(ies), ${iosInfo?.component_counts?.secrets || 0} secret hit(s).`,
    });
    checks.push({
      name: "iOS application defenses",
      status: inventory.length ? "passed" : "skipped",
      summary: inventory.length
        ? `Detected ${inventory.join(", ")}. These are analysis-resistance controls, not vulnerabilities.`
        : "No jailbreak, anti-debug, anti-simulator, pinning, obfuscation, or encryption indicators were detected.",
    });
  }

  if (apk) {
    const defenses = apk.defenses || {};
    const inventory = [];
    if (defenses.anti_debug) inventory.push("anti-debug");
    if (defenses.anti_vm) inventory.push("anti-VM");
    if (defenses.root_detection) inventory.push("root detection");
    if (defenses.certificate_pinning) inventory.push("certificate pinning");
    if (defenses.play_integrity) inventory.push("Google Play Integrity");
    if (defenses.play_installer) inventory.push("Play Store installer check");
    if (defenses.play_licensing) inventory.push("Google Play licensing");
    if (defenses.play_signature) inventory.push("Play signature check");
    if (defenses.pairip) inventory.push("PairIP license/integrity gate");
    for (const packer of Array.isArray(defenses.packers) ? defenses.packers : []) inventory.push(`packer ${packer}`);
    const obfuscators = [...new Set([
      ...(Array.isArray(defenses.obfuscators) ? defenses.obfuscators : []),
      ...(defenses.obfuscator ? [defenses.obfuscator] : []),
    ])];
    if (obfuscators.length) inventory.push(`obfuscator ${obfuscators.join("/")}`);
    checks.push({
      name: "Application defenses",
      status: inventory.length ? "passed" : "skipped",
      summary: inventory.length
        ? `Detected ${inventory.length} defense signal(s): ${inventory.join(", ")}. These are analysis-resistance controls, not vulnerabilities.`
        : "No packer, anti-debug, anti-VM, root, pinning, Play protection, PairIP, or obfuscation indicators were detected.",
    });
  }

  let routeControls = null;
  try {
    routeControls = routeControlFindings({ repo: root });
    if (routeControls.summary.routes) {
      checks.push({
        name: "Route and middleware controls",
        status: routeControls.findings.length ? "failed" : "passed",
        summary: `${routeControls.summary.routes} route(s): ${routeControls.summary.covered.rate_limit} rate-limited, ${routeControls.summary.covered.auth} authenticated, ${routeControls.summary.covered.validation} validated; ${routeControls.findings.length} finding(s).`,
      });
    }
  } catch (error) {
    checks.push({
      name: "Route and middleware controls",
      status: "skipped",
      summary: `Route graph unavailable: ${String(error?.message || error).slice(0, 300)}`,
    });
  }

  let requestMap = null;
  try {
    requestMap = cachedFacts?.request_map && typeof cachedFacts.request_map === "object"
      ? cachedFacts.request_map
      : buildRequestMap({ repo: apkSources || root, context: { apk, ios } });
    if (requestMap.summary.routes || requestMap.summary.parameters || requestMap.summary.headers || requestMap.summary.cookies) {
      checks.push({
        name: "Request map",
        status: "passed",
        summary: `${requestMap.summary.routes} route(s), ${requestMap.summary.parameters} parameter(s), ${requestMap.summary.headers} header(s), ${requestMap.summary.cookies} cookie(s), ${requestMap.summary.flows} traced flow(s).`,
      });
    }
  } catch (error) {
    checks.push({
      name: "Request map",
      status: "skipped",
      summary: `Request map unavailable: ${String(error?.message || error).slice(0, 300)}`,
    });
  }

  let webDefenses = null;
  try {
    webDefenses = cachedFacts?.web_defenses && cachedFacts.web_defenses.summary
      ? cachedFacts.web_defenses
      : webDefenseInventory({ repo: root });
    if (webDefenses.summary.files_scanned) {
      const labels = Object.entries(webDefenses.summary.categories || {})
        .map(([category, items]) => `${items.map((item) => item.label).join(", ")}`)
        .filter(Boolean);
      checks.push({
        name: "Web application defenses",
        status: "passed",
        summary: webDefenses.summary.signals
          ? `${webDefenses.summary.signals} static defense signal(s) across ${webDefenses.summary.files_scanned} file(s): ${labels.join("; ")}. Inventory only; presence does not prove runtime enforcement.`
          : `No static WAF, CDN, bot-management, rate-limit, or header-hardening signatures in ${webDefenses.summary.files_scanned} file(s).`,
      });
    }
  } catch (error) {
    checks.push({
      name: "Web application defenses",
      status: "skipped",
      summary: `Static defense inventory unavailable: ${String(error?.message || error).slice(0, 300)}`,
    });
  }

  return {
    schema_version: "1.0",
    generated_at: new Date().toISOString(),
    project: path.basename(root),
    repo_root: root,
    stack,
    apk: apk ? {
      ...apk,
      framework_profile: apkInfo?.framework_profile || null,
      frameworks: apkInfo?.frameworks || [],
    } : undefined,
    ios: ios ? {
      ...ios,
      summary: iosInfo,
      coverage: iosCoverage(ios),
    } : undefined,
    git: { is_repo: false },
    stats,
    packages,
    audits,
    application_advisories: audits.find((audit) => audit.name === "Application advisory audit")?.advisories || [],
    syntax,
    sast,
    route_controls: routeControls?.summary?.routes
      ? { summary: routeControls.summary, findings: routeControls.findings, routes: routeControls.observations.slice(0, 100) }
      : null,
    request_map: requestMap,
    web_defenses: webDefenses?.summary?.files_scanned
      ? { summary: webDefenses.summary, signals: webDefenses.signals }
      : null,
    sensitive_artifacts: sensitiveArtifacts,
    env_audits: envAudits,
    malware,
    checks,
    upload_limits: {
      max_upload_bytes: options.limits?.maxUploadBytes,
      max_files: options.limits?.maxFiles,
    },
  };
}

export { findLine, relative };
