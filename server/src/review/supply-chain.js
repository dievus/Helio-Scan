import fs from "node:fs";
import path from "node:path";

const POPULAR = new Set([
  // JavaScript / TypeScript
  "react", "react-dom", "lodash", "axios", "express", "next", "vue", "angular", "jquery",
  "moment", "chalk", "commander", "debug", "request", "underscore", "async", "bluebird",
  "mongoose", "sequelize", "passport", "jsonwebtoken", "bcrypt", "dotenv", "cors", "helmet",
  "body-parser", "cookie-parser", "socket.io", "ws", "webpack", "typescript", "jest", "mocha",
  "chai", "supertest", "nodemon", "pm2", "sharp", "node-fetch", "got", "superagent",
  "form-data", "multer", "uuid", "yargs", "inquirer", "ora", "rimraf", "glob", "minimist",
  "semver", "tar", "node-sass", "sass", "less", "postcss", "autoprefixer", "tailwindcss",
  "styled-components", "redux", "react-redux", "react-router", "react-router-dom", "graphql",
  "apollo-server", "prisma", "typeorm", "knex", "pg", "mysql", "mysql2", "sqlite3", "redis",
  "ioredis", "mongodb", "fastify", "koa", "class-validator", "class-transformer", "rxjs",
  "zod", "joi", "yup", "date-fns", "dayjs", "luxon", "nanoid", "ajv", "js-yaml", "yaml",
  "xml2js", "cheerio", "puppeteer", "playwright", "cypress", "aws-sdk", "googleapis",
  "stripe", "twilio", "nodemailer", "handlebars", "ejs", "pug", "mustache", "marked",
  "markdown-it", "highlight.js", "prismjs", "codemirror", "monaco-editor", "d3", "chart.js",
  "three", "leaflet",
  // Python
  "requests", "urllib3", "numpy", "pandas", "scipy", "flask", "django", "fastapi",
  "pydantic", "sqlalchemy", "celery", "boto3", "pytest", "setuptools", "pip",
  "cryptography", "pyyaml", "jinja2", "werkzeug", "click", "rich", "httpx", "aiohttp",
  "beautifulsoup4", "lxml", "pillow", "matplotlib", "scikit-learn", "tensorflow", "torch",
  "transformers", "openai", "anthropic",
  // Ruby
  "rails", "rack", "sinatra", "devise", "nokogiri", "sidekiq", "rspec", "puma", "bundler",
  "rake", "httparty", "faraday",
  // PHP
  "symfony", "laravel", "guzzlehttp", "monolog", "phpunit", "doctrine",
  // Rust
  "serde", "tokio", "reqwest", "clap", "anyhow", "thiserror", "log", "rand", "chrono",
  "hyper", "actix-web", "axum", "sqlx", "diesel",
  // Go
  "gin", "echo", "mux", "gorm", "testify", "cobra", "zap", "logrus",
  // Java
  "spring-core", "spring-boot", "jackson-databind", "log4j-core", "guava", "junit",
  "hibernate-core", "commons-lang3",
  // Dart
  "http", "provider", "flutter_bloc", "get", "dio", "shared_preferences", "sqflite",
  "firebase_core",
  // Elixir
  "phoenix", "ecto", "plug", "jason", "tesla",
  // Native / NuGet / CocoaPods
  "fmt", "boost", "openssl", "zlib", "spdlog", "alamofire", "snapkit", "kingfisher",
  "rxswift", "firebase", "newtonsoft.json", "serilog", "automapper", "dapper", "xunit",
]);

const PUBLIC_PACKAGE_FILES = new Set([
  "package.json", "requirements.txt", "gemfile", "composer.json", "cargo.toml",
  "go.mod", "pubspec.yaml", "pom.xml", "build.gradle", "build.gradle.kts", "mix.exs",
  "conanfile.txt", "conanfile.py",
]);

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt", "vendor",
  "target", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".review",
  ".review-evidence", "_decompiled",
]);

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

function read(file, max = 8 * 1024 * 1024) {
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

function finding({ repo, file, line = 1, excerpt = "", ruleId, severity = "medium", category = "dependencies", title, impact, recommendation, confidence = "medium" }) {
  return {
    rule_id: ruleId,
    severity,
    category,
    title,
    impact,
    evidence: [{
      path: relative(repo, file),
      line_start: line,
      line_end: line,
      excerpt,
      claim: "The dependency source or lockfile was inspected directly.",
    }],
    recommendation,
    effort: "S",
    owner: "Supply chain",
    verification: "Re-run the check after pinning the dependency source and regenerating the lockfile.",
    confidence,
    status: "needs_validation",
  };
}

function editDistance(left, right) {
  const a = String(left || "");
  const b = String(right || "");
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const previous = Array.from({ length: b.length + 1 }, (_, index) => index);
  for (let i = 1; i <= a.length; i += 1) {
    let last = previous[0];
    previous[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const temp = previous[j];
      previous[j] = Math.min(
        previous[j] + 1,
        previous[j - 1] + 1,
        last + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
      last = temp;
    }
  }
  return previous[b.length];
}

function normalizeName(name) {
  return String(name || "").toLowerCase().replace(/[_.]/g, "-");
}

function dependencyNames(files) {
  const names = [];
  for (const file of files) {
    const base = path.basename(file).toLowerCase();
    if (!PUBLIC_PACKAGE_FILES.has(base)) continue;
    const text = read(file);
    if (!text) continue;
    if (base === "package.json") {
      try {
        const manifest = JSON.parse(text);
        for (const key of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
          for (const name of Object.keys(manifest[key] || {})) names.push({ name, file, line: lineAt(text, new RegExp(`"${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`)).line });
        }
      } catch { /* ignore */ }
      continue;
    }
    if (base === "requirements.txt") {
      for (const match of text.matchAll(/^\s*([A-Za-z0-9_.-]+)\s*(?:[<>=!~[]|$)/gm)) {
        names.push({ name: match[1], file, line: lineAt(text, new RegExp(`^\\s*${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`, "m")).line });
      }
      continue;
    }
    if (base === "gemfile") {
      for (const match of text.matchAll(/^\s*gem\s+["']([^"']+)["']/gm)) names.push({ name: match[1], file, line: lineAt(text, new RegExp(`gem\\s+["']${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)).line });
      continue;
    }
    if (base === "composer.json") {
      try {
        const manifest = JSON.parse(text);
        for (const key of ["require", "require-dev"]) {
          for (const name of Object.keys(manifest[key] || {})) {
            if (name === "php" || name.startsWith("ext-")) continue;
            names.push({ name: name.split("/").pop(), file, line: lineAt(text, new RegExp(`"${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`)).line });
          }
        }
      } catch { /* ignore */ }
      continue;
    }
    if (base === "cargo.toml") {
      for (const match of text.matchAll(/^\s*([A-Za-z0-9_-]+)\s*=\s*(?:"|\{)/gm)) {
        if (["name", "version", "edition", "authors", "license", "description"].includes(match[1])) continue;
        names.push({ name: match[1], file, line: lineAt(text, new RegExp(`^\\s*${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*=`, "m")).line });
      }
      continue;
    }
    if (base === "go.mod") {
      for (const match of text.matchAll(/^\s*(?:require\s+)?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+)\s+v\S+/gm)) {
        names.push({ name: match[1].split("/").pop(), file, line: lineAt(text, new RegExp(match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).line });
      }
      continue;
    }
    if (base === "pubspec.yaml") {
      let section = "";
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (/^[a-z_]+:\s*$/.test(trimmed)) { section = trimmed.slice(0, -1); continue; }
        if (section !== "dependencies" && section !== "dev_dependencies") continue;
        const match = trimmed.match(/^([a-z_][a-z0-9_]*)\s*:/i);
        if (match && !["flutter", "sdk", "hosted", "version"].includes(match[1])) {
          names.push({ name: match[1], file, line: lineAt(text, new RegExp(`^\\s*${match[1]}\\s*:`, "m")).line });
        }
      }
      continue;
    }
    if (base === "pom.xml") {
      for (const match of text.matchAll(/<artifactId>([^<]+)<\/artifactId>/g)) names.push({ name: match[1], file, line: lineAt(text, new RegExp(`<artifactId>${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}</artifactId>`)).line });
      continue;
    }
    if (base === "build.gradle" || base === "build.gradle.kts") {
      for (const match of text.matchAll(/(?:implementation|api|compile|testImplementation)\s*\(?\s*["']([^:"']+):([^:"']+)/g)) {
        names.push({ name: match[2], file, line: lineAt(text, new RegExp(match[2].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).line });
      }
      continue;
    }
    if (base === "mix.exs") {
      for (const match of text.matchAll(/\{:([a-z0-9_]+)\s*,/g)) names.push({ name: match[1], file, line: lineAt(text, new RegExp(`\\{:${match[1]}`)).line });
      continue;
    }
    if (base === "conanfile.txt" || base === "conanfile.py") {
      for (const match of text.matchAll(/["']([A-Za-z0-9_.-]+)\/[A-Za-z0-9_.+-]+/g)) names.push({ name: match[1], file, line: lineAt(text, new RegExp(match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).line });
    }
  }
  return names;
}

export function typosquatFindings(repo) {
  if (!repo) return [];
  const files = walk(repo);
  const names = dependencyNames(files);
  const findings = [];
  const seen = new Set();
  const popularNormalized = new Map([...POPULAR].map((name) => [normalizeName(name), name]));
  for (const item of names) {
    const raw = String(item.name || "");
    if (!raw || raw.startsWith("@")) continue;
    const normalized = normalizeName(raw);
    if (!normalized || normalized.length < 4) continue;
    if (popularNormalized.has(normalized)) continue;
    const key = `${normalized}|${relative(repo, item.file)}`;
    if (seen.has(key)) continue;
    let candidate = null;
    let distance = Infinity;
    for (const [normalizedPopular, popular] of popularNormalized) {
      const current = editDistance(normalized, normalizedPopular);
      if (current < distance) {
        distance = current;
        candidate = popular;
      }
    }
    const threshold = normalized.length >= 8 ? 2 : 1;
    if (!candidate || distance > threshold) continue;
    if (distance === 0) continue;
    seen.add(key);
    findings.push(finding({
      repo,
      file: item.file,
      line: item.line,
      excerpt: raw,
      ruleId: "det.supply.typosquat",
      severity: distance <= 1 ? "medium" : "low",
      title: `Possible typosquat of ${candidate}: ${raw}`,
      impact: `${raw} is one or two edits from the popular package ${candidate} and is not that package. If the dependency was intended to be ${candidate}, the build installs an attacker-controlled name.`,
      recommendation: `Verify the dependency name. If ${candidate} was intended, pin it explicitly and regenerate the lockfile. If ${raw} is intentional, document and allowlist it.`,
      confidence: "medium",
    }));
  }
  return findings;
}

function lockfileFinding(repo, file, line, excerpt, ruleId, title, impact, recommendation, severity = "medium") {
  return finding({ repo, file, line, excerpt, ruleId, title, impact, recommendation, severity, confidence: "high" });
}

export function lockfileIntegrityFindings(repo) {
  if (!repo) return [];
  const findings = [];
  const files = walk(repo);
  for (const file of files) {
    const base = path.basename(file).toLowerCase();
    const text = read(file, 32 * 1024 * 1024);
    if (!text) continue;

    if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
      let lock;
      try { lock = JSON.parse(text); } catch { continue; }
      const entries = Object.entries(lock.packages || {});
      const missing = entries.filter(([key, value]) => key && value?.resolved && !value?.integrity).slice(0, 5);
      if (missing.length) {
        findings.push(lockfileFinding(repo, file, lineAt(text, /"packages"/).line, missing[0][0], "det.supply.lockfile_integrity", "npm lockfile entries lack integrity hashes", `${missing.length} resolved package entries have no integrity hash. npm cannot verify the downloaded tarball against the lockfile.`, "Regenerate the lockfile with npm install so every resolved entry includes an integrity hash."));
      }
      continue;
    }

    if (base === "yarn.lock") {
      const blocks = text.split(/\n\s*\n/).filter((block) => /^\s+resolved\s+"/m.test(block));
      const missing = blocks.filter((block) => !/^\s+integrity\s+/m.test(block)).slice(0, 5);
      if (missing.length) {
        findings.push(lockfileFinding(repo, file, lineAt(text, /resolved\s+"/).line, missing[0].split(/\r?\n/)[0].slice(0, 300), "det.supply.lockfile_integrity", "Yarn lockfile entries lack integrity hashes", `${missing.length} resolved entries have no integrity field. Yarn cannot verify the downloaded package against the lockfile.`, "Regenerate yarn.lock with a Yarn version that records integrity hashes."));
      }
      continue;
    }

    if (base === "pnpm-lock.yaml") {
      if (/resolution:/.test(text) && !/integrity:/.test(text)) {
        findings.push(lockfileFinding(repo, file, lineAt(text, /resolution:/).line, "resolution without integrity", "det.supply.lockfile_integrity", "pnpm lockfile entries lack integrity hashes", "The lockfile records resolutions but no integrity hashes, so downloaded packages are not verified against the lockfile.", "Regenerate pnpm-lock.yaml with a pnpm version that records integrity hashes."));
      }
      continue;
    }

    if (base === "gemfile.lock") {
      if (/^GEM$/m.test(text) && /^\s{4}remote:/m.test(text) && !/^CHECKSUMS$/m.test(text)) {
        findings.push(lockfileFinding(repo, file, lineAt(text, /^GEM$/).line, "GEM without CHECKSUMS", "det.supply.lockfile_integrity", "Gemfile.lock has no checksums section", "The lockfile records gem remotes but no CHECKSUMS section. Bundler cannot verify gem contents against the lockfile.", "Regenerate Gemfile.lock with Bundler 2.4 or later and commit the CHECKSUMS section."));
      }
      continue;
    }

    if (base === "cargo.lock") {
      const sources = (text.match(/^source\s*=\s*"registry\+/gm) || []).length;
      const checksums = (text.match(/^checksum\s*=\s*"/gm) || []).length;
      if (sources > checksums) {
        findings.push(lockfileFinding(repo, file, lineAt(text, /^source\s*=\s*"registry\+/m).line, "registry source without checksum", "det.supply.lockfile_integrity", "Cargo.lock entries lack checksums", `${sources} registry package entries are present but only ${checksums} checksums are recorded. Cargo cannot verify crate contents against the lockfile.`, "Regenerate Cargo.lock with a Cargo version that records checksums."));
      }
      continue;
    }

    if (base === "composer.lock") {
      if (!/"content-hash"\s*:/.test(text)) {
        findings.push(lockfileFinding(repo, file, 1, "composer.lock without content-hash", "det.supply.lockfile_integrity", "Composer lockfile has no content hash", "The lockfile has no content-hash, so Composer cannot detect that composer.json changed after the lockfile was generated.", "Regenerate composer.lock with composer update --lock and commit the content-hash."));
      }
      continue;
    }

    if (base === "go.mod") {
      const dir = path.dirname(file);
      if (!fs.existsSync(path.join(dir, "go.sum"))) {
        findings.push(lockfileFinding(repo, file, 1, "go.mod without go.sum", "det.supply.lockfile_integrity", "Go module has no go.sum checksum file", "go.mod is present but go.sum is missing, so module downloads are not verified against recorded checksums.", "Run go mod tidy and commit go.sum."));
      }
    }
  }
  return findings;
}

export function registryTransportFindings(repo) {
  if (!repo) return [];
  const findings = [];
  for (const file of walk(repo)) {
    const base = path.basename(file).toLowerCase();
    if (!["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "gemfile.lock", "composer.lock"].includes(base)) continue;
    const text = read(file, 32 * 1024 * 1024);
    if (!text) continue;
    const match = text.match(/https?:\/\/(?!localhost|127\.0\.0\.1)[^\s"'\\]+/i);
    if (!match || !/^http:\/\//i.test(match[0])) continue;
    findings.push(lockfileFinding(repo, file, lineAt(text, /http:\/\//i).line, match[0].slice(0, 300), "det.supply.transport", "Dependency is resolved over plain HTTP", "A package URL in the lockfile uses HTTP. A network attacker can substitute the package response and the lockfile integrity check may not cover the transport.", "Regenerate the lockfile with HTTPS registry URLs and enforce HTTPS for the package manager.", "high"));
  }
  return findings;
}

function purlFor(ecosystem, name, version) {
  const encoded = encodeURIComponent(name);
  switch (ecosystem) {
    case "npm": return `pkg:npm/${encoded}${version ? `@${version}` : ""}`;
    case "pypi": return `pkg:pypi/${encoded}${version ? `@${version}` : ""}`;
    case "gem": return `pkg:gem/${encoded}${version ? `@${version}` : ""}`;
    case "composer": return `pkg:composer/${encoded}${version ? `@${version}` : ""}`;
    case "cargo": return `pkg:cargo/${encoded}${version ? `@${version}` : ""}`;
    case "golang": return `pkg:golang/${encoded}${version ? `@${version}` : ""}`;
    case "nuget": return `pkg:nuget/${encoded}${version ? `@${version}` : ""}`;
    case "pub": return `pkg:pub/${encoded}${version ? `@${version}` : ""}`;
    default: return null;
  }
}

function component(ecosystem, name, version) {
  if (!name) return null;
  const purl = purlFor(ecosystem, name, version);
  return {
    type: "library",
    name,
    ...(version ? { version } : {}),
    ...(purl ? { purl } : {}),
  };
}

export function buildCycloneDxSbom(repo) {
  const components = [];
  const seen = new Set();
  const add = (ecosystem, name, version = null) => {
    const item = component(ecosystem, name, version);
    if (!item) return;
    const key = `${ecosystem}|${name}|${version || ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    components.push(item);
  };

  for (const file of walk(repo)) {
    const base = path.basename(file).toLowerCase();
    const text = read(file, 32 * 1024 * 1024);
    if (!text) continue;
    if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
      try {
        const lock = JSON.parse(text);
        for (const [key, value] of Object.entries(lock.packages || {})) {
          if (!key || !key.startsWith("node_modules/")) continue;
          add("npm", key.replace(/^node_modules\//, "").replace(/.*node_modules\//, ""), value?.version || null);
        }
      } catch { /* ignore */ }
      continue;
    }
    if (base === "requirements.txt") {
      for (const match of text.matchAll(/^\s*([A-Za-z0-9_.-]+)\s*==\s*([^\s#]+)/gm)) add("pypi", match[1], match[2]);
      continue;
    }
    if (base === "gemfile.lock") {
      for (const match of text.matchAll(/^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)/gm)) add("gem", match[1], match[2]);
      continue;
    }
    if (base === "composer.lock") {
      try {
        const lock = JSON.parse(text);
        for (const item of [...(lock.packages || []), ...(lock["packages-dev"] || [])]) add("composer", item.name, item.version);
      } catch { /* ignore */ }
      continue;
    }
    if (base === "cargo.lock") {
      for (const block of text.split(/\n\s*\n/)) {
        const name = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
        const version = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
        if (name) add("cargo", name, version || null);
      }
      continue;
    }
    if (base === "go.mod") {
      for (const match of text.matchAll(/^\s*(?:require\s+)?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+)\s+(v\S+)/gm)) add("golang", match[1], match[2]);
      continue;
    }
    if (base === "packages.lock.json") {
      try {
        const lock = JSON.parse(text);
        for (const framework of Object.values(lock.dependencies || {})) {
          for (const [name, value] of Object.entries(framework || {})) add("nuget", name, value?.resolved || null);
        }
      } catch { /* ignore */ }
      continue;
    }
    if (base === "pubspec.lock") {
      for (const block of text.split(/\n\s{2}(?=[A-Za-z_])/)) {
        const name = block.match(/^\s*([A-Za-z_][\w-]*):/)?.[1];
        const version = block.match(/^\s+version:\s*["']?([^"'\n]+)/m)?.[1];
        if (name && name !== "packages") add("pub", name, version || null);
      }
    }
  }

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: "HelioScan", name: "helio-scan", version: "1.0.0" }],
      component: { type: "application", name: path.basename(repo || "repository") },
    },
    components,
  };
}

export function insecureSourceFindings(repo) {
  if (!repo) return [];
  const findings = [];
  for (const file of walk(repo)) {
    const base = path.basename(file).toLowerCase();
    const text = read(file);
    if (!text) continue;
    const patterns = [];
    if (base === "package.json") {
      patterns.push({ re: /"([^"]+)"\s*:\s*"(git:\/\/[^"]+|http:\/\/[^"]+)"/g, label: "npm dependency" });
      patterns.push({ re: /"([^"]+)"\s*:\s*"(file:[^"]+)"/g, label: "npm file dependency", severity: "medium" });
    }
    if (base === "requirements.txt") {
      patterns.push({ re: /^\s*(?:-e\s+)?(git\+http:\/\/\S+|http:\/\/\S+)/gm, label: "pip dependency" });
    }
    if (base === "gemfile") {
      patterns.push({ re: /git:\s*["'](http:\/\/[^"']+)["']/g, label: "Bundler git dependency" });
      patterns.push({ re: /source\s+["'](http:\/\/[^"']+)["']/g, label: "Bundler source" });
    }
    if (base === "cargo.toml") {
      patterns.push({ re: /git\s*=\s*"(http:\/\/[^"]+)"/g, label: "Cargo git dependency" });
    }
    if (base === "composer.json") {
      patterns.push({ re: /"url"\s*:\s*"(http:\/\/[^"]+)"/g, label: "Composer repository" });
    }
    if (base === "podfile") {
      patterns.push({ re: /:git\s*=>\s*["'](http:\/\/[^"']+)["']/g, label: "CocoaPods git dependency" });
    }
    for (const pattern of patterns) {
      for (const match of text.matchAll(pattern.re)) {
        findings.push(finding({
          repo,
          file,
          line: lineAt(text, new RegExp(match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).line,
          excerpt: match[0].slice(0, 300),
          ruleId: "det.supply.insecure_source",
          severity: pattern.severity || "high",
          title: `Insecure ${pattern.label} source`,
          impact: "The dependency is fetched over plain HTTP, git://, or a local path. The content is not protected by registry transport or a lockfile integrity hash, so a network attacker or local path substitution can change the code.",
          recommendation: "Use the HTTPS registry source and a lockfile integrity hash. Remove git:// and HTTP sources.",
          confidence: "high",
        }));
      }
    }
  }
  return findings;
}

export function supplyChainFindings(repo) {
  return [
    ...typosquatFindings(repo),
    ...lockfileIntegrityFindings(repo),
    ...registryTransportFindings(repo),
    ...insecureSourceFindings(repo),
  ];
}
