import fs from "node:fs";
import path from "node:path";

const MAX_CONFIG_BYTES = 2 * 1024 * 1024;
const MAX_LOCK_BYTES = 32 * 1024 * 1024;

// The shared walker skips dot-directories. Dependency source configuration is
// routinely stored there (.npmrc, .cargo/config.toml, .m2/settings.xml,
// .bundle/config, .swiftpm/...), so this module uses its own walker and only
// skips directories that cannot contain reviewable source configuration.
const SKIP_DIRS = new Set([
  ".git", ".hg", ".svn", "node_modules", "dist", "build", "coverage",
  ".next", ".nuxt", "vendor", "target", ".venv", "venv", "__pycache__",
  ".mypy_cache", ".pytest_cache", ".review", ".review-evidence", "_decompiled",
]);

const PUBLIC_HOSTS = {
  npm: ["registry.npmjs.org", "registry.yarnpkg.com", "npmjs.org", "npmjs.com", "yarnpkg.com"],
  pypi: ["pypi.org", "files.pythonhosted.org", "pypi.python.org", "pythonhosted.org"],
  nuget: ["api.nuget.org", "nuget.org", "globalcdn.nuget.org"],
  maven: [
    "repo.maven.apache.org", "repo1.maven.org", "central.sonatype.com",
    "plugins.gradle.org", "jcenter.bintray.com", "maven.google.com", "dl.google.com",
  ],
  go: ["proxy.golang.org", "sum.golang.org", "goproxy.io", "goproxy.cn"],
  rubygems: ["rubygems.org", "index.rubygems.org"],
  packagist: ["repo.packagist.org", "packagist.org"],
  pub: ["pub.dev", "pub.dartlang.org"],
  cocoapods: ["cdn.cocoapods.org", "cdn.cocoapods.com", "specs.cocoapods.org"],
  hex: ["hex.pm", "repo.hex.pm"],
  conan: ["center.conan.io", "conan.io", "conan.bintray.com"],
};

// Scopes that are known to publish publicly on npm. Everything else is treated
// as a potential private scope so a missing registry mapping is visible.
const NPM_PUBLIC_SCOPES = new Set([
  "@actions", "@angular", "@apollo", "@astrojs", "@auth0", "@aws-sdk", "@azure",
  "@babel", "@biomejs", "@capacitor", "@chakra-ui", "@clerk", "@cloudflare",
  "@codemirror", "@contentful", "@cypress", "@d3", "@dagrejs", "@deck.gl", "@electron",
  "@emotion", "@esbuild", "@eslint", "@eslint-community", "@expo", "@fastify",
  "@firebase", "@floating-ui", "@fontsource", "@fortawesome", "@google",
  "@google-cloud", "@grafana", "@graphql-tools", "@grpc", "@hapi", "@headlessui",
  "@heroicons", "@hookform", "@humanwhocodes", "@ionic", "@isaacs", "@istanbuljs",
  "@jest", "@jridgewell", "@kwsites", "@leichtgewicht", "@lezer", "@luma.gl",
  "@mapbox", "@math.gl", "@mdx-js", "@microsoft", "@monaco-editor", "@mui",
  "@napi-rs", "@nestjs", "@netlify", "@nicolo-ribaudo", "@nivo", "@node-rs",
  "@nodelib", "@npmcli", "@nuxt", "@observablehq", "@octokit", "@opentelemetry",
  "@parcel", "@pkgjs", "@playwright", "@pmmmwh", "@pnpm", "@popperjs", "@prisma",
  "@protobufjs", "@puppeteer", "@radix-ui", "@react", "@react-native",
  "@react-native-community", "@react-navigation", "@recharts", "@reduxjs",
  "@remix-run", "@rollup", "@rushstack", "@sanity", "@sentry", "@sentry-internal",
  "@shopify", "@sideway", "@sinclair", "@sindresorhus", "@slack", "@smithy",
  "@socket.io", "@storybook", "@stripe", "@supabase", "@sveltejs", "@svgr",
  "@swc", "@tailwindcss", "@tanstack", "@testing-library", "@tiptap", "@tootallnate",
  "@trpc", "@tsconfig", "@turf", "@twilio", "@types", "@typescript-eslint",
  "@ungap", "@upstash", "@urql", "@vercel", "@vis.gl", "@vitejs", "@vitest",
  "@vue", "@wdio", "@webassemblyjs", "@webpack", "@webpack-cli", "@xmldom",
  "@xterm", "@xtuc", "@xyflow", "@yarnpkg", "@zkochan", "@zod",
]);

function walkConfigFiles(root, maxFiles = 60000) {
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

function readFile(file, maxBytes = MAX_CONFIG_BYTES) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > maxBytes) return null;
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

function relative(repo, file) {
  return path.relative(repo, file).split(path.sep).join("/");
}

function linesOf(text) {
  return String(text ?? "").split(/\r?\n/);
}

function lineAt(text, pattern) {
  const lines = linesOf(text);
  for (let index = 0; index < lines.length; index += 1) {
    if (pattern.test(lines[index])) {
      return { line: index + 1, excerpt: lines[index].trim().slice(0, 300) };
    }
  }
  return null;
}

function lineOfIndex(text, index) {
  return String(text).slice(0, index).split(/\r?\n/).length;
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hostOf(value) {
  const raw = String(value ?? "").trim().replace(/^sparse\+/i, "").replace(/^git\+/i, "");
  if (!raw) return "";
  const scp = raw.match(/^[^@\s]+@([^:\s]+):/);
  if (scp) return scp[1].toLowerCase();
  try {
    return new URL(raw).hostname.toLowerCase();
  } catch {
    const match = raw.match(/^(?:[a-z][a-z0-9+.-]*:\/\/)?([^/:\s]+)/i);
    return match ? match[1].toLowerCase() : "";
  }
}

function isPublicUrl(value, ecosystem) {
  const host = hostOf(value);
  if (!host) return false;
  return (PUBLIC_HOSTS[ecosystem] || []).some((known) => host === known || host.endsWith(`.${known}`));
}

function isLocalUrl(value) {
  const raw = String(value ?? "").trim().toLowerCase();
  return raw.startsWith("file:") || raw.startsWith("./") || raw.startsWith("../") || raw.startsWith("/");
}

function makeFinding({
  repo,
  file,
  line = 1,
  excerpt = "",
  title,
  impact,
  recommendation,
  severity = "high",
  ruleId,
  confidence = "high",
  claim,
}) {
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
      excerpt: String(excerpt ?? "").slice(0, 300),
      claim: claim || "Dependency source configuration can resolve a private package name from a public registry.",
    }],
    recommendation,
    effort: "S",
    owner: "Supply chain",
    verification: "Confirm every private package name is pinned to its private source and that the public source cannot satisfy it.",
    confidence,
    status: "needs_validation",
  };
}

function filesNamed(ctx, ...names) {
  const wanted = new Set(names.map((name) => name.toLowerCase()));
  return ctx.files.filter((file) => wanted.has(path.basename(file).toLowerCase()));
}

function filesMatching(ctx, pattern) {
  return ctx.files.filter((file) => pattern.test(path.basename(file)));
}

function nearestConfig(dir, repo, map) {
  let current = dir;
  while (current.startsWith(repo)) {
    if (map.has(current)) return map.get(current);
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return null;
}

function readAll(files) {
  return files.map((file) => ({ file, text: readFile(file) })).filter((item) => item.text != null);
}

function configText(ctx, pattern) {
  return ctx.files
    .filter((file) => pattern.test(relative(ctx.repo, file)) || pattern.test(path.basename(file)))
    .map((file) => readFile(file))
    .filter(Boolean)
    .join("\n");
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((finding) => {
    const key = `${finding.rule_id}|${finding.evidence?.[0]?.path}|${finding.evidence?.[0]?.line_start}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// ---------------------------------------------------------------------------
// npm / yarn / pnpm / bun
// ---------------------------------------------------------------------------

function parseNpmrc(text) {
  const config = { registry: null, scopes: new Map() };
  for (const raw of linesOf(text)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const match = line.match(/^([^=]+?)\s*=\s*(.+)$/);
    if (!match) continue;
    const key = match[1].trim();
    const value = match[2].trim();
    if (/^@[^:]+:registry$/i.test(key)) {
      config.scopes.set(key.slice(0, key.indexOf(":")), value);
    } else if (key.toLowerCase() === "registry") {
      config.registry = value;
    }
  }
  return config;
}

function parseYarnrc(text) {
  const config = { registry: null, scopes: new Map() };
  let inScopes = false;
  let scopeIndent = 0;
  let currentScope = null;
  for (const raw of linesOf(text)) {
    const line = raw.replace(/\t/g, "  ");
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    if (/^npmRegistryServer\s*:/i.test(trimmed)) {
      const value = trimmed.slice(trimmed.indexOf(":") + 1).trim().replace(/^["']|["']$/g, "");
      if (currentScope) config.scopes.set(currentScope, value);
      else config.registry = value;
      continue;
    }
    if (/^npmScopes\s*:/i.test(trimmed)) {
      inScopes = true;
      scopeIndent = indent;
      currentScope = null;
      continue;
    }
    if (!inScopes) continue;
    if (indent <= scopeIndent) {
      inScopes = false;
      currentScope = null;
      continue;
    }
    const inline = trimmed.match(/^["']?(@?[A-Za-z0-9_.-]+)["']?\s*:\s*\{[^}]*npmRegistryServer\s*:\s*["']?([^"',}\s]+)/i);
    if (inline) {
      config.scopes.set(inline[1].startsWith("@") ? inline[1] : `@${inline[1]}`, inline[2]);
      continue;
    }
    const block = trimmed.match(/^["']?(@?[A-Za-z0-9_.-]+)["']?\s*:\s*$/);
    if (block) {
      currentScope = block[1].startsWith("@") ? block[1] : `@${block[1]}`;
    }
  }
  return config;
}

function parseBunfig(text) {
  const config = { registry: null, scopes: new Map() };
  let section = "";
  for (const raw of linesOf(text)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (/^\[install\.scopes\]$/i.test(line)) {
      section = "scopes";
      continue;
    }
    if (/^\[.*\]$/.test(line)) {
      section = "";
      continue;
    }
    const match = line.match(/^"?(@?[^"=\s]+)"?\s*=\s*"([^"]+)"/);
    if (!match) continue;
    if (section === "scopes") {
      config.scopes.set(match[1].startsWith("@") ? match[1] : `@${match[1]}`, match[2]);
    } else if (match[1].toLowerCase() === "registry") {
      config.registry = match[2];
    }
  }
  return config;
}

function npmDependencyNames(manifest) {
  return Object.keys({
    ...(manifest.dependencies || {}),
    ...(manifest.devDependencies || {}),
    ...(manifest.optionalDependencies || {}),
    ...(manifest.peerDependencies || {}),
  });
}

function npmFindings(ctx) {
  const findings = [];
  const manifests = readAll(filesNamed(ctx, "package.json"));
  const npmrcs = readAll(filesNamed(ctx, ".npmrc"));
  const yarnrcs = readAll(filesNamed(ctx, ".yarnrc.yml", ".yarnrc.yaml", ".yarnrc"));
  const bunfigs = readAll(filesNamed(ctx, "bunfig.toml"));
  const lockfiles = readAll(filesNamed(
    ctx, "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
  ));

  const npmrcByDir = new Map(npmrcs.map(({ file, text }) => [path.dirname(file), parseNpmrc(text)]));
  const yarnByDir = new Map(yarnrcs.map(({ file, text }) => [path.dirname(file), parseYarnrc(text)]));
  const bunByDir = new Map(bunfigs.map(({ file, text }) => [path.dirname(file), parseBunfig(text)]));

  const configFor = (dir) => ({
    npmrc: nearestConfig(dir, ctx.repo, npmrcByDir),
    yarn: nearestConfig(dir, ctx.repo, yarnByDir),
    bun: nearestConfig(dir, ctx.repo, bunByDir),
  });

  const privateScopes = new Set();
  for (const { file, text } of npmrcs) {
    const config = parseNpmrc(text);
    for (const [scope, url] of config.scopes) {
      if (!isPublicUrl(url, "npm")) privateScopes.add(scope);
      else if (!NPM_PUBLIC_SCOPES.has(scope)) {
        const line = lineAt(text, new RegExp(`^\\s*${escapeRegExp(scope)}:registry`, "i")) || { line: 1, excerpt: "" };
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: line.line,
          excerpt: line.excerpt,
          title: `npm scope ${scope} is mapped to the public registry`,
          impact: `The repository maps ${scope} to a public npm registry. If ${scope} is a private namespace, an attacker can publish a matching package and npm will install it.`,
          recommendation: `Point ${scope}:registry at the private registry, or remove the scope mapping and use a single private registry that proxies approved public packages.`,
          ruleId: "dependency-confusion-npm-scope-public",
        }));
      }
    }
  }

  for (const { file, text } of yarnrcs) {
    const config = parseYarnrc(text);
    for (const [scope, url] of config.scopes) {
      if (isPublicUrl(url, "npm") && !NPM_PUBLIC_SCOPES.has(scope)) {
        const line = lineAt(text, new RegExp(escapeRegExp(scope), "i")) || { line: 1, excerpt: "" };
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: line.line,
          excerpt: line.excerpt,
          title: `Yarn scope ${scope} is mapped to the public registry`,
          impact: `npmScopes maps ${scope} to a public registry, so a private package in that scope can be satisfied by a public package with the same name.`,
          recommendation: `Set npmScopes.${scope}.npmRegistryServer to the private registry and keep the public registry out of that scope.`,
          ruleId: "dependency-confusion-yarn-scope-public",
        }));
      }
    }
  }

  const parsedManifests = [];
  for (const { file, text } of manifests) {
    let manifest;
    try {
      manifest = JSON.parse(text);
    } catch {
      continue;
    }
    const dir = path.dirname(file);
    const config = configFor(dir);
    parsedManifests.push({ file, text, dir, manifest, config });

    if (typeof manifest.name === "string" && manifest.name.startsWith("@")) {
      const scope = manifest.name.split("/")[0];
      const mapped = config.npmrc?.scopes.get(scope) || config.yarn?.scopes.get(scope) || config.bun?.scopes.get(scope);
      if (mapped && !isPublicUrl(mapped, "npm")) privateScopes.add(scope);
      if (manifest.publishConfig?.registry && !isPublicUrl(manifest.publishConfig.registry, "npm")) {
        privateScopes.add(scope);
      }
      if (manifest.private === true) privateScopes.add(scope);
      if (manifest.private === true && manifest.publishConfig?.registry && isPublicUrl(manifest.publishConfig.registry, "npm")) {
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: lineAt(text, /"publishConfig"/i)?.line || 1,
          excerpt: lineAt(text, /"registry"/i)?.excerpt || "",
          title: `Private package ${manifest.name} is configured to publish to the public registry`,
          impact: `The package is marked private but publishConfig.registry points at a public registry. A publish from this tree can expose the private package name and code.`,
          recommendation: "Remove publishConfig.registry or point it at the private registry, and keep private: true.",
          ruleId: "dependency-confusion-npm-private-publish-public",
        }));
      }
      if (manifest.private === true && manifest.publishConfig?.access === "public") {
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: lineAt(text, /"access"/i)?.line || 1,
          excerpt: lineAt(text, /"access"/i)?.excerpt || "",
          title: `Private package ${manifest.name} requests public publish access`,
          impact: "publishConfig.access is public for a package marked private. If the private flag is ever removed, the package publishes under the public scope.",
          recommendation: "Remove publishConfig.access or set it to restricted for scoped private packages.",
          severity: "medium",
          ruleId: "dependency-confusion-npm-private-publish-access",
        }));
      }
    }

    for (const name of npmDependencyNames(manifest)) {
      const spec = manifest.dependencies?.[name] ?? manifest.devDependencies?.[name]
        ?? manifest.optionalDependencies?.[name] ?? manifest.peerDependencies?.[name];
      if (typeof spec === "string" && spec.startsWith("npm:")) {
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: lineAt(text, new RegExp(`"${escapeRegExp(name)}"`))?.line || 1,
          excerpt: lineAt(text, new RegExp(`"${escapeRegExp(name)}"`))?.excerpt || "",
          title: `npm alias replaces dependency ${name}`,
          impact: `${name} is declared as an npm: alias to another package. This can redirect a trusted private name to an attacker-controlled public package.`,
          recommendation: "Remove the npm: alias or pin it to a reviewed package and version.",
          severity: "medium",
          ruleId: "dependency-confusion-npm-alias",
        }));
        continue;
      }
      if (!name.startsWith("@")) continue;
      const scope = name.split("/")[0];
      if (NPM_PUBLIC_SCOPES.has(scope)) continue;
      const mapped = config.npmrc?.scopes.get(scope) || config.yarn?.scopes.get(scope) || config.bun?.scopes.get(scope);
      if (mapped) continue;
      const lockResolvesPrivate = lockfiles.some(({ text: lockText }) => {
        const escaped = escapeRegExp(scope);
        return new RegExp(`https?://(?!registry\\.npmjs\\.org|registry\\.yarnpkg\\.com)[^\\s"']+/${escaped}/`, "i").test(lockText);
      });
      if (lockResolvesPrivate) continue;
      const line = lineAt(text, new RegExp(`"${escapeRegExp(name)}"`)) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: `Scoped dependency ${name} has no private registry mapping`,
        impact: `Scoped packages are public by default on npm. This repository does not map ${scope} to a private registry, so if ${scope} is reserved for private packages, an attacker could publish a matching package and npm would install it.`,
        recommendation: `If ${scope} is a private namespace, add ${scope}:registry=<private registry> to .npmrc (or npmScopes in .yarnrc.yml) and publish the package there.`,
        severity: "low",
        confidence: "low",
        ruleId: "dependency-confusion-npm-unmapped-scope",
      }));
    }
  }

  // Only scopes explicitly mapped to a private registry are candidates for a
  // public-lockfile finding. A scoped package resolving from public npm is
  // normal and is not evidence that the scope is private; guessing from the
  // scope name produced critical false positives for ordinary public scopes.
  const candidateScopes = new Set(privateScopes);
  if (!candidateScopes.size) return findings;

  for (const { file, text } of lockfiles) {
    for (const scope of candidateScopes) {
      const escaped = escapeRegExp(scope);
      const match = new RegExp(
        `https?://(?:registry\\.npmjs\\.org|registry\\.yarnpkg\\.com|npmjs\\.org)/${escaped}/`,
        "i",
      ).exec(text);
      if (!match) continue;
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineOfIndex(text, match.index),
        excerpt: linesOf(text)[lineOfIndex(text, match.index) - 1]?.trim().slice(0, 300) || "",
        title: `Lockfile resolves private scope ${scope} from the public npm registry`,
        impact: `The lockfile pins a ${scope} package to a public npm registry URL. Either a private package was published publicly or the dependency was resolved from the wrong registry.`,
        recommendation: "Regenerate the lockfile with the private registry configured for the scope, then verify every resolved URL for the scope points at the private registry.",
        severity: "critical",
        ruleId: "dependency-confusion-npm-lockfile-public",
        claim: "A lockfile entry for a private package scope resolves from the public npm registry.",
      }));
      break;
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Python: pip, Poetry, uv, Pipenv
// ---------------------------------------------------------------------------

function pipIndexFindings(repo, file, text) {
  const findings = [];
  const index = text.match(/^\s*(?:index-url|-i|--index-url)\s*[=: ]\s*(\S+)/mi);
  const extras = [...text.matchAll(/^\s*(?:extra-index-url|--extra-index-url)\s*[=: ]\s*(\S+)/gmi)].map((match) => match[1]);
  const all = [index?.[1], ...extras].filter(Boolean);
  const privateIndexes = all.filter((url) => !isPublicUrl(url, "pypi") && !isLocalUrl(url));
  const publicIndexes = all.filter((url) => isPublicUrl(url, "pypi"));
  const implicitPublic = !index;
  if (privateIndexes.length && (publicIndexes.length || implicitPublic)) {
    const line = lineAt(text, /^\s*(?:extra-index-url|--extra-index-url)\s*[=: ]/i)
      || lineAt(text, /^\s*(?:index-url|-i|--index-url)\s*[=: ]/i)
      || { line: 1, excerpt: "" };
    findings.push(makeFinding({
      repo,
      file,
      line: line.line,
      excerpt: line.excerpt,
      title: "Python package index allows dependency confusion",
      impact: "The repository combines a private package index with a public index (or relies on the implicit PyPI default). pip may resolve a private package name from the public index.",
      recommendation: "Use a single private index that proxies approved public packages, or set index-url to the private index and remove public extra-index-url entries.",
      ruleId: "dependency-confusion-pip-public-extra-index",
    }));
  }
  return findings;
}

function parseTomlTables(text, headerPattern) {
  const tables = [];
  const lines = linesOf(text);
  let current = null;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (headerPattern.test(line.trim())) {
      if (current) tables.push(current);
      current = { header: line.trim(), body: [], line: index + 1 };
      continue;
    }
    if (current) {
      if (/^\s*\[/.test(line)) {
        tables.push(current);
        current = null;
        continue;
      }
      current.body.push(line);
    }
  }
  if (current) tables.push(current);
  return tables.map((table) => ({
    ...table,
    text: table.body.join("\n"),
    get(key) {
      const match = this.text.match(new RegExp(`^\\s*${key}\\s*=\\s*["']?([^"'\\n]+)["']?`, "mi"));
      return match ? match[1].trim() : null;
    },
  }));
}

function pythonFindings(ctx) {
  const findings = [];
  const indexFiles = [
    ...filesNamed(ctx, "pip.conf", "pip.ini"),
    ...filesMatching(ctx, /^requirements.*\.txt$/i),
    ...filesMatching(ctx, /^constraints.*\.txt$/i),
  ];
  for (const file of indexFiles) {
    const text = readFile(file);
    if (text != null) findings.push(...pipIndexFindings(ctx.repo, file, text));
  }

  for (const file of filesNamed(ctx, "pyproject.toml")) {
    const text = readFile(file);
    if (text == null) continue;
    const poetrySources = parseTomlTables(text, /^\[\[tool\.poetry\.source\]\]$/i)
      .map((table) => ({
        url: table.get("url"),
        priority: (table.get("priority") || "primary").toLowerCase(),
        line: table.line,
        excerpt: table.header,
      }))
      .filter((source) => source.url);
    const privateSources = poetrySources.filter((source) => !isPublicUrl(source.url, "pypi") && !isLocalUrl(source.url));
    const publicSources = poetrySources.filter((source) => isPublicUrl(source.url, "pypi"));
    if (privateSources.length && (!publicSources.length || !publicSources.every((source) => source.priority === "explicit"))) {
      const source = privateSources[0];
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: source.line,
        excerpt: source.excerpt,
        title: "Poetry sources allow dependency confusion",
        impact: "A private Poetry source is configured while PyPI remains an implicit or supplemental source. Poetry can resolve a private package name from PyPI.",
        recommendation: "Give the private source priority = \"explicit\" and pin private dependencies to it, or set priority = \"primary\" and mark PyPI priority = \"explicit\".",
        ruleId: "dependency-confusion-pip-poetry-public-source",
      }));
    }

    const uvIndexes = parseTomlTables(text, /^\[\[tool\.uv\.index\]\]$/i)
      .map((table) => ({
        url: table.get("url"),
        isDefault: /^\s*default\s*=\s*true\s*$/mi.test(table.text),
        name: table.get("name"),
        line: table.line,
        excerpt: table.header,
      }))
      .filter((index) => index.url);
    const privateUv = uvIndexes.filter((index) => !isPublicUrl(index.url, "pypi") && !isLocalUrl(index.url));
    if (privateUv.length && !privateUv.some((index) => index.isDefault)) {
      const index = privateUv[0];
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: index.line,
        excerpt: index.excerpt,
        title: "uv index configuration can fall back to PyPI",
        impact: "A private uv index is declared but is not the default index. Dependencies that do not name the index resolve from PyPI.",
        recommendation: "Mark the private index default = true, or set index = \"<private index>\" on every private dependency.",
        severity: "medium",
        ruleId: "dependency-confusion-pip-uv-public-fallback",
      }));
    }
  }

  for (const file of filesNamed(ctx, "Pipfile", "Pipfile.lock")) {
    const text = readFile(file);
    if (text == null) continue;
    let sources = [];
    if (path.basename(file).toLowerCase() === "pipfile.lock") {
      try {
        sources = (JSON.parse(text)._meta?.sources || []).map((source) => source.url).filter(Boolean);
      } catch {
        sources = [];
      }
    } else {
      sources = parseTomlTables(text, /^\[\[source\]\]$/i)
        .map((table) => table.get("url"))
        .filter(Boolean);
    }
    const privateSources = sources.filter((url) => !isPublicUrl(url, "pypi") && !isLocalUrl(url));
    const publicSources = sources.filter((url) => isPublicUrl(url, "pypi"));
    if (privateSources.length && publicSources.length) {
      const line = lineAt(text, /pypi\.org/i) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: "Pipenv sources allow dependency confusion",
        impact: "The Pipenv source list contains both a private index and PyPI. Pipenv can resolve a private package name from PyPI.",
        recommendation: "Keep only the private index in Pipfile sources and proxy approved public packages through it.",
        ruleId: "dependency-confusion-pip-pipenv-mixed-sources",
      }));
    }
  }

  for (const file of filesNamed(ctx, "setup.cfg", "tox.ini")) {
    const text = readFile(file);
    if (text != null) findings.push(...pipIndexFindings(ctx.repo, file, text));
  }

  const envText = configText(ctx, /(^|\/)(Dockerfile|Makefile|\.gitlab-ci\.yml|\.env[^/]*)$|\.github\/workflows\//i);
  const pipIndex = envText.match(/PIP_INDEX_URL\s*[=:]\s*["']?(\S+)/i)?.[1];
  const pipExtra = envText.match(/PIP_EXTRA_INDEX_URL\s*[=:]\s*["']?(\S+)/i)?.[1];
  if (pipIndex && pipExtra && !isPublicUrl(pipIndex, "pypi") && isPublicUrl(pipExtra, "pypi")) {
    const file = ctx.files.find((candidate) => /(^|\/)(Dockerfile|Makefile|\.gitlab-ci\.yml|\.env[^/]*)$|\.github\/workflows\//i.test(relative(ctx.repo, candidate)))
      || ctx.files[0];
    findings.push(makeFinding({
      repo: ctx.repo,
      file,
      line: 1,
      excerpt: `PIP_INDEX_URL=${pipIndex} PIP_EXTRA_INDEX_URL=${pipExtra}`,
      title: "CI environment adds PyPI to a private pip index",
      impact: "PIP_INDEX_URL points at a private index while PIP_EXTRA_INDEX_URL adds PyPI. Builds can resolve a private package name from PyPI.",
      recommendation: "Remove PIP_EXTRA_INDEX_URL and configure the private index to proxy approved public packages.",
      ruleId: "dependency-confusion-pip-ci-public-extra-index",
    }));
  }

  return findings;
}

// ---------------------------------------------------------------------------
// NuGet / Paket
// ---------------------------------------------------------------------------

function nugetFindings(ctx) {
  const findings = [];
  for (const file of filesNamed(ctx, "nuget.config")) {
    const text = readFile(file);
    if (text == null) continue;
    const sources = [...text.matchAll(/<add\s+key="([^"]+)"\s+value="([^"]+)"/gi)]
      .map((match) => ({ key: match[1], value: match[2] }));
    const publicSources = sources.filter((source) => isPublicUrl(source.value, "nuget"));
    const privateSources = sources.filter((source) => !isPublicUrl(source.value, "nuget") && !isLocalUrl(source.value));
    if (!privateSources.length) continue;

    const hasMapping = /<packageSourceMapping\b/i.test(text);
    if (publicSources.length && !hasMapping) {
      const line = lineAt(text, /<packageSources\b/i) || lineAt(text, /<add\s+key=/i) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: "NuGet sources allow dependency confusion",
        impact: "The repository enables a public NuGet source and a private source without package source mapping. A private package ID can be resolved from the public feed if an attacker publishes a matching ID.",
        recommendation: "Add <packageSourceMapping> and map every private package ID or prefix to the private source. Keep nuget.org only for packages that are intentionally public.",
        ruleId: "dependency-confusion-nuget-no-source-mapping",
      }));
      continue;
    }

    if (!hasMapping) continue;
    const mappings = [...text.matchAll(/<packageSource\s+key="([^"]+)"\s*>([\s\S]*?)<\/packageSource>/gi)]
      .map((match) => ({
        key: match[1],
        patterns: [...match[2].matchAll(/<package\s+pattern="([^"]+)"/gi)].map((item) => item[1]),
      }));
    for (const mapping of mappings) {
      const isPrivate = privateSources.some((source) => source.key === mapping.key);
      if (isPrivate && !mapping.patterns.length) {
        const line = lineAt(text, new RegExp(`<packageSource\\s+key="${escapeRegExp(mapping.key)}"`, "i")) || { line: 1, excerpt: "" };
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: line.line,
          excerpt: line.excerpt,
          title: `NuGet source ${mapping.key} has no package patterns`,
          impact: `The private source ${mapping.key} is declared in packageSourceMapping but maps no package IDs. Private packages fall through to the public source.`,
          recommendation: `Add <package pattern="Company.*" /> entries for every private package ID served by ${mapping.key}.`,
          severity: "medium",
          ruleId: "dependency-confusion-nuget-empty-private-mapping",
        }));
      }
      if (!isPrivate) {
        for (const pattern of mapping.patterns) {
          if (/^(?:company|internal|private|corp)[.\-_]/i.test(pattern)) {
            const line = lineAt(text, new RegExp(`pattern="${escapeRegExp(pattern)}"`, "i")) || { line: 1, excerpt: "" };
            findings.push(makeFinding({
              repo: ctx.repo,
              file,
              line: line.line,
              excerpt: line.excerpt,
              title: `Private NuGet pattern ${pattern} is mapped to a public source`,
              impact: `packageSourceMapping maps ${pattern} to ${mapping.key}, which is a public feed. A private package matching that pattern is resolved publicly.`,
              recommendation: `Map ${pattern} to the private source instead of ${mapping.key}.`,
              ruleId: "dependency-confusion-nuget-private-pattern-public",
            }));
          }
        }
      }
    }
  }

  for (const file of filesNamed(ctx, "paket.dependencies")) {
    const text = readFile(file);
    if (text == null) continue;
    const sources = [...text.matchAll(/^\s*source\s+(\S+)/gmi)].map((match) => match[1]);
    const publicSources = sources.filter((url) => isPublicUrl(url, "nuget"));
    const privateSources = sources.filter((url) => !isPublicUrl(url, "nuget") && !isLocalUrl(url));
    if (publicSources.length && privateSources.length) {
      const line = lineAt(text, /^\s*source\s+/i) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: "Paket sources allow dependency confusion",
        impact: "paket.dependencies lists both a public and a private NuGet source. Paket resolves a package from any listed source, so a private ID can be satisfied publicly.",
        recommendation: "Use a single private source that proxies approved public packages, or pin private packages with group/source restrictions.",
        ruleId: "dependency-confusion-paket-public-private-sources",
      }));
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Maven / Gradle
// ---------------------------------------------------------------------------

function xmlTag(block, name) {
  const match = block.match(new RegExp(`<${name}>([^<]*)</${name}>`, "i"));
  return match ? match[1].trim() : null;
}

function xmlBlocks(text, tagName) {
  const match = [...text.matchAll(new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)</${tagName}>`, "gi"))];
  return match.map((item) => item[1]);
}

function mavenFindings(ctx) {
  const findings = [];
  const settings = readAll(filesNamed(ctx, "settings.xml"));
  const mirrorInfo = [];
  for (const { file, text } of settings) {
    const mirrors = xmlBlocks(text, "mirror").map((block) => ({
      id: xmlTag(block, "id"),
      url: xmlTag(block, "url"),
      mirrorOf: xmlTag(block, "mirrorOf"),
    }));
    mirrorInfo.push(...mirrors);
    for (const mirror of mirrors) {
      if (!mirror.url || !mirror.mirrorOf) continue;
      const wildcard = /(^|,)\s*(?:\*|external:\*)\s*(,|$)/.test(mirror.mirrorOf);
      if (wildcard && isPublicUrl(mirror.url, "maven")) {
        const line = lineAt(text, new RegExp(escapeRegExp(mirror.url), "i")) || { line: 1, excerpt: "" };
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: line.line,
          excerpt: line.excerpt,
          title: "Maven wildcard mirror points at a public repository",
          impact: "The settings.xml mirror matches every repository but points at a public Maven repository. Private artifact requests are redirected to the public repository.",
          recommendation: "Point the wildcard mirror at the private repository manager and let it proxy approved public artifacts.",
          severity: "critical",
          ruleId: "dependency-confusion-maven-public-wildcard-mirror",
        }));
      }
    }
  }
  const hasWildcardMirror = mirrorInfo.some((mirror) => (
    mirror.mirrorOf && /(^|,)\s*(?:\*|external:\*)\s*(,|$)/.test(mirror.mirrorOf)
  ));

  const mavenFiles = [
    ...readAll(filesNamed(ctx, "pom.xml")),
    ...settings,
  ];
  for (const { file, text } of mavenFiles) {
    const repositoryBlocks = [
      ...xmlBlocks(text, "repositories"),
      ...xmlBlocks(text, "pluginRepositories"),
    ];
    if (!repositoryBlocks.length) continue;
    const urls = [];
    for (const block of repositoryBlocks) {
      for (const repository of xmlBlocks(block, "repository")) {
        const url = xmlTag(repository, "url");
        if (url) urls.push(url);
      }
      for (const repository of xmlBlocks(block, "pluginRepository")) {
        const url = xmlTag(repository, "url");
        if (url) urls.push(url);
      }
    }
    const publicUrls = urls.filter((url) => isPublicUrl(url, "maven"));
    const privateUrls = urls.filter((url) => !isPublicUrl(url, "maven") && !isLocalUrl(url));
    if (!privateUrls.length) continue;
    if (hasWildcardMirror) continue;
    const line = lineAt(text, new RegExp(escapeRegExp(privateUrls[0]), "i")) || { line: 1, excerpt: "" };
    findings.push(makeFinding({
      repo: ctx.repo,
      file,
      line: line.line,
      excerpt: line.excerpt,
      title: publicUrls.length
        ? "Maven repositories allow dependency confusion"
        : "Maven private repository falls back to Maven Central",
      impact: publicUrls.length
        ? "The build declares both public and private Maven repositories. If a private artifact is missing from the private repository, Maven resolves it from the public repository."
        : "The build declares a private Maven repository but no wildcard mirror. Maven Central remains an implicit fallback for private artifact IDs.",
      recommendation: "Use a single private repository manager with a wildcard mirror, and restrict public repositories to approved artifact groups.",
      severity: publicUrls.length ? "high" : "medium",
      ruleId: "dependency-confusion-maven-public-private-repositories",
    }));
  }

  const gradleFiles = readAll(filesNamed(
    ctx, "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "init.gradle", "init.gradle.kts",
  ));
  const gradlePublic = [];
  const gradlePrivate = [];
  let gradleHasFilter = false;
  for (const { file, text } of gradleFiles) {
    if (/includeGroup|includeGroupByRegex|exclusiveContent|mavenContent|content\s*\{/i.test(text)) {
      gradleHasFilter = true;
    }
    const publicMarkers = [
      /mavenCentral\s*\(/i.test(text) ? "https://repo.maven.apache.org/maven2" : null,
      /google\s*\(/i.test(text) ? "https://maven.google.com" : null,
      /gradlePluginPortal\s*\(/i.test(text) ? "https://plugins.gradle.org/m2" : null,
      /jcenter\s*\(/i.test(text) ? "https://jcenter.bintray.com" : null,
    ].filter(Boolean);
    for (const marker of publicMarkers) gradlePublic.push({ file, url: marker, text });
    const urlPatterns = [
      /maven\s*\(\s*["']([^"']+)["']\s*\)/gi,
      /maven\s*\{[^}]*?url\s*=?\s*(?:uri\()?\s*["']([^"']+)["']/gi,
      /maven\s*\{[^}]*?url\s+["']([^"']+)["']/gi,
    ];
    for (const pattern of urlPatterns) {
      for (const match of text.matchAll(pattern)) {
        const url = match[1];
        if (isPublicUrl(url, "maven")) gradlePublic.push({ file, url, text });
        else if (!isLocalUrl(url)) gradlePrivate.push({ file, url, text });
      }
    }
  }
  if (gradlePrivate.length && gradlePublic.length && !gradleHasFilter) {
    const target = gradlePrivate[0];
    findings.push(makeFinding({
      repo: ctx.repo,
      file: target.file,
      line: lineAt(target.text, new RegExp(escapeRegExp(target.url), "i"))?.line || 1,
      excerpt: lineAt(target.text, new RegExp(escapeRegExp(target.url), "i"))?.excerpt || target.url,
      title: "Gradle repositories allow dependency confusion",
      impact: "The build resolves from both public and private Maven repositories with no content filter. A private dependency name can be satisfied by the public repository.",
      recommendation: "Restrict each private repository with content { includeGroup(\"com.company\") } or exclusiveContent, or use a single private repository manager.",
      ruleId: "dependency-confusion-gradle-public-private-repositories",
    }));
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Go modules
// ---------------------------------------------------------------------------

const GO_PUBLIC_HOSTS = new Set([
  "github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "golang.org",
  "google.golang.org", "gopkg.in", "go.uber.org", "go.opentelemetry.io",
  "cloud.google.com", "k8s.io", "sigs.k8s.io", "go.etcd.io", "go.googlesource.com",
  "honnef.co", "mvdan.cc", "rsc.io", "gorm.io", "entgo.io", "goa.design",
]);

function goModulePathFromHost(modulePath) {
  const first = String(modulePath || "").split("/")[0];
  return first.includes(".") ? first.toLowerCase() : "";
}

function goPatternCovers(pattern, modulePath) {
  return String(pattern || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
    .some((item) => {
      const regex = new RegExp(`^${escapeRegExp(item).replace(/\\\*/g, ".*")}$`);
      return regex.test(modulePath);
    });
}

function goFindings(ctx) {
  const findings = [];
  const mods = readAll(filesNamed(ctx, "go.mod", "go.work"));
  if (!mods.length) return findings;
  const envText = configText(ctx, /(^|\/)(go\.env|Dockerfile|Makefile|\.gitlab-ci\.yml|\.env[^/]*)$|\.github\/workflows\//i);
  const goprivate = envText.match(/GOPRIVATE\s*[=:]\s*["']?([^\s"']+)/i)?.[1];
  const gonoproxy = envText.match(/GONOPROXY\s*[=:]\s*["']?([^\s"']+)/i)?.[1];
  const goproxy = envText.match(/GOPROXY\s*[=:]\s*["']?([^\s"']+)/i)?.[1];
  const proxyIsPublic = !goproxy || /proxy\.golang\.org|goproxy\.(?:io|cn)|direct/i.test(goproxy);

  for (const { file, text } of mods) {
    const modulePath = text.match(/^\s*module\s+(\S+)/m)?.[1] || "";
    const ownPrefix = modulePath.split("/").slice(0, 2).join("/");
    const replaced = new Set([...text.matchAll(/^\s*replace\s+(\S+)(?:\s+v\S+)?\s+=>/gm)].map((match) => match[1]));
    const requires = [];
    for (const block of [...text.matchAll(/^\s*require\s*\(([\s\S]*?)^\s*\)/gm)]) {
      for (const line of linesOf(block[1])) {
        const match = line.trim().match(/^(\S+)\s+v\S+/);
        if (match) requires.push(match[1]);
      }
    }
    for (const match of text.matchAll(/^\s*require\s+(\S+)\s+v\S+/gm)) requires.push(match[1]);

    for (const module of requires) {
      if (replaced.has(module)) continue;
      const host = goModulePathFromHost(module);
      if (host && GO_PUBLIC_HOSTS.has(host)) {
        if (!ownPrefix || !module.startsWith(`${ownPrefix}/`)) continue;
      }
      if (goprivate && goPatternCovers(goprivate, module)) continue;
      if (gonoproxy && goPatternCovers(gonoproxy, module)) continue;
      if (!proxyIsPublic) continue;
      const line = lineAt(text, new RegExp(`^\\s*${escapeRegExp(module)}\\s`, "m")) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: `Private Go module ${module} can be fetched from the public proxy`,
        impact: "The module has no replace directive and GOPRIVATE/GONOPROXY does not cover it. The Go toolchain may request the module path from the public module proxy.",
        recommendation: `Set GOPRIVATE or GONOPROXY to ${module} (or the organization prefix) and use a private module proxy for internal modules.`,
        severity: goproxy && /proxy\.golang\.org|goproxy\.(?:io|cn)/i.test(goproxy) ? "high" : "medium",
        confidence: goproxy ? "high" : "medium",
        ruleId: "dependency-confusion-go-public-proxy",
      }));
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Ruby / Bundler
// ---------------------------------------------------------------------------

function bundlerFindings(ctx) {
  const findings = [];
  for (const file of filesNamed(ctx, "Gemfile", "gems.rb")) {
    const text = readFile(file);
    if (text == null) continue;
    const sources = [...text.matchAll(/^\s*source\s+["']([^"']+)["']/gmi)].map((match) => match[1]);
    const publicSources = sources.filter((url) => isPublicUrl(url, "rubygems"));
    const privateSources = sources.filter((url) => !isPublicUrl(url, "rubygems") && !isLocalUrl(url));
    if (publicSources.length && privateSources.length) {
      const line = lineAt(text, /^\s*source\s+["']/i) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: "Bundler sources allow dependency confusion",
        impact: "The Gemfile declares both rubygems.org and a private gem source. A private gem name can be satisfied by a public gem with the same name.",
        recommendation: "Use a single private gem source, or place every private gem inside a source block pinned to the private source and set rubygems.org as the global source only for public gems.",
        ruleId: "dependency-confusion-bundler-public-private-sources",
      }));
    }
  }

  for (const file of filesNamed(ctx, "Gemfile.lock", "gems.locked")) {
    const text = readFile(file);
    if (text == null) continue;
    const remotes = [...text.matchAll(/^\s{2,4}remote:\s*(\S+)/gm)].map((match) => match[1].trim());
    const publicRemotes = remotes.filter((url) => isPublicUrl(url, "rubygems"));
    const privateRemotes = remotes.filter((url) => !isPublicUrl(url, "rubygems") && !isLocalUrl(url));
    if (publicRemotes.length && privateRemotes.length) {
      const line = lineAt(text, /rubygems\.org/i) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: "Gemfile.lock resolves from public and private remotes",
        impact: "The lockfile records both rubygems.org and a private gem remote. A private gem name can be resolved from the public remote.",
        recommendation: "Regenerate the lockfile with only the private remote for private gems, and verify each private gem's remote in Gemfile.lock.",
        ruleId: "dependency-confusion-bundler-lockfile-mixed-remotes",
      }));
    }
  }

  for (const file of filesNamed(ctx, ".gemrc")) {
    const text = readFile(file);
    if (text == null) continue;
    const sources = [...text.matchAll(/^\s*-\s*(\S+)/gm)].map((match) => match[1]);
    const publicSources = sources.filter((url) => isPublicUrl(url, "rubygems"));
    const privateSources = sources.filter((url) => !isPublicUrl(url, "rubygems") && !isLocalUrl(url));
    if (publicSources.length && privateSources.length) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, /rubygems\.org/i)?.line || 1,
        excerpt: lineAt(text, /rubygems\.org/i)?.excerpt || "",
        title: ".gemrc adds a public gem source beside a private source",
        impact: "The gem source list contains both rubygems.org and a private source. A private gem name can be resolved publicly.",
        recommendation: "Keep only the private gem source and proxy approved public gems through it.",
        ruleId: "dependency-confusion-bundler-gemrc-mixed-sources",
      }));
    }
  }

  for (const file of filesNamed(ctx, ".bundle/config", "config")) {
    if (!relative(ctx.repo, file).toLowerCase().includes(".bundle/")) continue;
    const text = readFile(file);
    if (text == null) continue;
    const values = [...text.matchAll(/^\s*(BUNDLE_[A-Z0-9_]+)\s*:\s*["']?([^"'\n]+)/gmi)]
      .map((match) => ({ key: match[1], value: match[2].trim() }));
    const sourceValues = values
      .filter((item) => /SOURCE|MIRROR/i.test(item.key))
      .map((item) => item.value);
    const publicValues = sourceValues.filter((url) => isPublicUrl(url, "rubygems"));
    const privateValues = sourceValues.filter((url) => !isPublicUrl(url, "rubygems") && !isLocalUrl(url));
    if (publicValues.length && privateValues.length) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: 1,
        excerpt: `BUNDLE source configuration mixes ${publicValues[0]} and ${privateValues[0]}`,
        title: "Bundler config mixes public and private gem sources",
        impact: "The local Bundler configuration adds a public gem source beside a private source, allowing a private gem name to resolve publicly.",
        recommendation: "Remove the public source override and keep the private source for internal gems.",
        ruleId: "dependency-confusion-bundler-config-mixed-sources",
      }));
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// PHP / Composer
// ---------------------------------------------------------------------------

function composerFindings(ctx) {
  const findings = [];
  for (const file of filesNamed(ctx, "composer.json")) {
    const text = readFile(file);
    if (text == null) continue;
    let manifest;
    try {
      manifest = JSON.parse(text);
    } catch {
      continue;
    }
    const repositories = Array.isArray(manifest.repositories)
      ? manifest.repositories
      : manifest.repositories && typeof manifest.repositories === "object"
        ? Object.entries(manifest.repositories).map(([key, value]) => (
          key === "packagist.org" ? { "packagist.org": value } : value
        ))
        : [];
    const packagistDisabled = repositories.some((repo) => repo && repo["packagist.org"] === false);
    const repoUrls = repositories
      .map((repo) => repo && typeof repo === "object" ? repo.url : null)
      .filter(Boolean);
    const privateRepos = repoUrls.filter((url) => !isPublicUrl(url, "packagist") && !isLocalUrl(url));
    const publicRepos = repoUrls.filter((url) => isPublicUrl(url, "packagist"));
    if (privateRepos.length && !packagistDisabled) {
      const line = lineAt(text, /"repositories"/i) || { line: 1, excerpt: "" };
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: line.line,
        excerpt: line.excerpt,
        title: "Composer falls back to Packagist for private packages",
        impact: "A private Composer repository is declared but Packagist is not disabled. If a private package name is absent from the private repository, Composer resolves it from Packagist.",
        recommendation: "Add \"packagist.org\": false to repositories, or configure the private repository as canonical and proxy approved public packages through it.",
        ruleId: "dependency-confusion-composer-packagist-fallback",
      }));
    }
    if (privateRepos.length && publicRepos.length) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, /"repositories"/i)?.line || 1,
        excerpt: lineAt(text, /"repositories"/i)?.excerpt || "",
        title: "Composer declares public and private repositories",
        impact: "The repository list contains both a private Composer repository and a public Packagist URL. A private package name can be resolved from the public repository.",
        recommendation: "Remove the public repository entry and disable Packagist, or scope private packages to the private repository.",
        ruleId: "dependency-confusion-composer-public-private-repositories",
      }));
    }
    if (manifest.config?.["secure-http"] === false) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, /"secure-http"/i)?.line || 1,
        excerpt: lineAt(text, /"secure-http"/i)?.excerpt || "",
        title: "Composer allows insecure package downloads",
        impact: "secure-http is disabled, so Composer can fetch packages over plain HTTP. A network attacker can substitute a package response.",
        recommendation: "Remove secure-http: false and use HTTPS for every Composer repository.",
        severity: "medium",
        ruleId: "dependency-confusion-composer-insecure-http",
      }));
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Rust / Cargo
// ---------------------------------------------------------------------------

function cargoFindings(ctx) {
  const findings = [];
  const configs = readAll(filesNamed(ctx, "config.toml", "config"));
  const cargoConfigs = configs.filter(({ file }) => /\.cargo\//i.test(relative(ctx.repo, file).replace(/\\/g, "/")));
  const registries = new Map();
  let cratesIoReplace = null;
  let cratesIoReplacePublic = false;
  let privateRegistries = [];
  for (const { text } of cargoConfigs) {
    for (const table of parseTomlTables(text, /^\[registries\.[^\]]+\]$/i)) {
      const name = table.header.match(/\[registries\.([^\]]+)\]/i)?.[1];
      const index = table.get("index");
      if (name && index) registries.set(name, index);
    }
    for (const table of parseTomlTables(text, /^\[source\.[^\]]+\]$/i)) {
      const name = table.header.match(/\[source\.([^\]]+)\]/i)?.[1];
      const replaceWith = table.get("replace-with");
      if (name === "crates-io" && replaceWith) cratesIoReplace = replaceWith;
      const registry = table.get("registry");
      if (registry) registries.set(name, registry);
    }
  }
  for (const [name, index] of registries) {
    if (name === "crates-io") continue;
    if (isCratesIo(index)) cratesIoReplacePublic = cratesIoReplace === name;
  }
  if (cratesIoReplacePublic) {
    const file = cargoConfigs[0]?.file || ctx.files[0];
    findings.push(makeFinding({
      repo: ctx.repo,
      file,
      line: 1,
      excerpt: `[source.crates-io] replace-with = "${cratesIoReplace}"`,
      title: "Cargo replaces crates.io with a public registry",
      impact: "The Cargo source replacement for crates.io points at a public registry. Private crate requests are redirected to the public registry.",
      recommendation: "Point the crates.io replacement at the private registry and proxy approved public crates through it.",
      severity: "critical",
      ruleId: "dependency-confusion-cargo-public-crates-io-replacement",
    }));
  } else if (registries.size) {
    privateRegistries = [...registries.entries()].filter(([, index]) => !isCratesIo(index));
    if (privateRegistries.length && !cratesIoReplace) {
      const file = cargoConfigs[0]?.file || ctx.files[0];
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: 1,
        excerpt: `[registries.${privateRegistries[0][0]}] index = "${privateRegistries[0][1]}"`,
        title: "Cargo private registry is not the crates.io source replacement",
        impact: "A private Cargo registry is configured but crates.io is not replaced. Dependencies that do not name the registry resolve from crates.io.",
        recommendation: "Set [source.crates-io] replace-with to the private source, or set registry = \"<name>\" on every private dependency.",
        severity: "medium",
        ruleId: "dependency-confusion-cargo-public-crates-io-fallback",
      }));
    }
  }

  for (const file of filesNamed(ctx, "Cargo.toml")) {
    const text = readFile(file);
    if (text == null) continue;
    const packageName = text.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1] || "";
    const prefix = packageName.split(/[-_]/)[0];
    const patched = new Set([...text.matchAll(/^\[patch\.crates-io\]([\s\S]*?)(?=\n\[|$)/gm)]
      .flatMap((match) => linesOf(match[1])
        .map((line) => line.match(/^\s*([A-Za-z0-9_-]+)\s*=/)?.[1])
        .filter(Boolean)));
    for (const table of parseTomlTables(text, /^\[(?:dependencies|dev-dependencies|build-dependencies)\]/i)) {
      for (const line of linesOf(table.text)) {
        const match = line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
        if (!match) continue;
        const name = match[1];
        const value = match[2];
        const registry = value.match(/registry\s*=\s*"([^"]+)"/)?.[1];
        if (registry && !registries.has(registry)) {
          findings.push(makeFinding({
            repo: ctx.repo,
            file,
            line: lineAt(text, new RegExp(`^\\s*${escapeRegExp(name)}\\s*=`, "m"))?.line || 1,
            excerpt: line.trim().slice(0, 300),
            title: `Cargo dependency ${name} names an undefined registry`,
            impact: `The dependency uses registry = "${registry}", but no .cargo/config.toml defines it. Cargo may fall back to the default registry or a globally configured registry with a different trust level.`,
            recommendation: `Define [registries.${registry}] in .cargo/config.toml and pin the dependency to it.`,
            severity: "medium",
            ruleId: "dependency-confusion-cargo-undefined-registry",
          }));
        }
        if (!registry && privateRegistries.length && prefix && name.startsWith(`${prefix}-`) && !patched.has(name)) {
          findings.push(makeFinding({
            repo: ctx.repo,
            file,
            line: lineAt(text, new RegExp(`^\\s*${escapeRegExp(name)}\\s*=`, "m"))?.line || 1,
            excerpt: line.trim().slice(0, 300),
            title: `Cargo dependency ${name} is not pinned to the private registry`,
            impact: `${name} looks like a private crate from the ${prefix} namespace but has no registry = attribute. Cargo resolves it from crates.io.`,
            recommendation: `Add registry = "${privateRegistries[0][0]}" to ${name}, or add a [patch.crates-io] entry for it.`,
            ruleId: "dependency-confusion-cargo-unpinned-private-crate",
          }));
        }
      }
    }
  }
  return findings;
}

function isCratesIo(value) {
  const raw = String(value || "");
  return /crates\.io/i.test(raw) || /rust-lang\/crates\.io-index/i.test(raw);
}

// ---------------------------------------------------------------------------
// Dart / Flutter
// ---------------------------------------------------------------------------

function parsePubspecDeps(text) {
  const deps = new Map();
  const lines = linesOf(text);
  let section = null;
  let current = null;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].replace(/\t/g, "  ");
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      section = trimmed.match(/^([A-Za-z_][\w-]*)\s*:/)?.[1] || null;
      current = null;
      continue;
    }
    if (!["dependencies", "dev_dependencies", "dependency_overrides"].includes(section)) continue;
    if (indent === 2) {
      const match = trimmed.match(/^([A-Za-z_][\w-]*)\s*:\s*(.*)$/);
      if (match) {
        current = match[1];
        deps.set(current, { hosted: null, line: index + 1, inline: match[2] });
      }
      continue;
    }
    if (indent >= 4 && current) {
      const match = trimmed.match(/^hosted\s*:\s*(.+)$/);
      if (match) deps.get(current).hosted = match[1].replace(/^["']|["']$/g, "").trim();
    }
  }
  return deps;
}

function dartFindings(ctx) {
  const findings = [];
  for (const file of filesNamed(ctx, "pubspec.yaml")) {
    const text = readFile(file);
    if (text == null) continue;
    const deps = parsePubspecDeps(text);
    const privateHosted = [...deps.entries()].filter(([, dep]) => dep.hosted && !isPublicUrl(dep.hosted, "pub") && !isLocalUrl(dep.hosted));
    if (!privateHosted.length) continue;
    const publicEnv = configText(ctx, /(^|\/)(Dockerfile|Makefile|\.gitlab-ci\.yml|\.env[^/]*)$|\.github\/workflows\//i)
      .match(/PUB_HOSTED_URL\s*[=:]\s*["']?(\S+)/i)?.[1];
    if (publicEnv && isPublicUrl(publicEnv, "pub")) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: 1,
        excerpt: `PUB_HOSTED_URL=${publicEnv}`,
        title: "CI environment overrides the private Dart package host",
        impact: "The pubspec declares a private hosted package source, but the build environment sets PUB_HOSTED_URL to pub.dev. Private dependencies resolve from the public host.",
        recommendation: "Remove PUB_HOSTED_URL from the build environment or point it at the private package host.",
        ruleId: "dependency-confusion-pub-ci-public-host",
      }));
    }
    for (const [name, dep] of privateHosted) {
      const unlockedPrivate = [...deps.entries()].filter(([other, value]) => (
        other !== name && !value.hosted && other.startsWith(name.split("_")[0])
      ));
      if (unlockedPrivate.length) {
        const other = unlockedPrivate[0];
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: other[1].line,
          excerpt: `${other[0]}: ${other[1].inline || ""}`.trim(),
          title: `Dart dependency ${other[0]} is not pinned to the private host`,
          impact: `${name} uses a private hosted source, but ${other[0]} has no hosted: entry and resolves from pub.dev. A private package name can be satisfied publicly.`,
          recommendation: `Add hosted: ${dep.hosted} to ${other[0]}, or set a dependency override that pins it to the private host.`,
          ruleId: "dependency-confusion-pub-unpinned-private-dependency",
        }));
      }
    }
  }

  for (const file of filesNamed(ctx, "pubspec.lock")) {
    const text = readFile(file);
    if (text == null) continue;
    const blocks = [...text.matchAll(/^\s{2}([A-Za-z_][\w-]*):\s*$([\s\S]*?)(?=^\s{2}[A-Za-z_][\w-]*:\s*$|^\S|(?![\s\S]))/gm)];
    const resolved = [];
    for (const block of blocks) {
      const url = block[2].match(/^\s+url:\s*["']?([^"'\n]+)["']?/m)?.[1];
      if (url) resolved.push({ name: block[1], url });
    }
    const publicResolved = resolved.filter((item) => isPublicUrl(item.url, "pub"));
    const privateResolved = resolved.filter((item) => !isPublicUrl(item.url, "pub") && !isLocalUrl(item.url));
    if (publicResolved.length && privateResolved.length) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, /pub\.dev/i)?.line || 1,
        excerpt: lineAt(text, /pub\.dev/i)?.excerpt || "",
        title: "pubspec.lock resolves packages from public and private hosts",
        impact: "The lockfile records both pub.dev and a private package host. A private package name can be resolved from pub.dev.",
        recommendation: "Regenerate the lockfile with the private host as the only source for private packages, and verify every hosted URL.",
        ruleId: "dependency-confusion-pub-lockfile-mixed-hosts",
      }));
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// CocoaPods / Swift package registry
// ---------------------------------------------------------------------------

function cocoapodsFindings(ctx) {
  const findings = [];
  for (const file of filesNamed(ctx, "Podfile")) {
    const text = readFile(file);
    if (text == null) continue;
    const sources = [...text.matchAll(/^\s*source\s+["']([^"']+)["']/gmi)].map((match) => match[1]);
    const publicSources = sources.filter((url) => isPublicUrl(url, "cocoapods"));
    const privateSources = sources.filter((url) => !isPublicUrl(url, "cocoapods") && !isLocalUrl(url));
    if (publicSources.length && privateSources.length) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, /^\s*source\s+["']/i)?.line || 1,
        excerpt: lineAt(text, /^\s*source\s+["']/i)?.excerpt || "",
        title: "CocoaPods sources allow dependency confusion",
        impact: "The Podfile declares both the public CocoaPods trunk and a private spec repository. A private pod name can be satisfied by a public pod with the same name.",
        recommendation: "Use a single private spec repository for private pods, or pin every private pod with an explicit :podspec or :git source.",
        ruleId: "dependency-confusion-cocoapods-public-private-sources",
      }));
    }
  }

  for (const file of filesNamed(ctx, "Podfile.lock")) {
    const text = readFile(file);
    if (text == null) continue;
    const specRepos = text.match(/SPEC REPOS:\s*\n([\s\S]*?)(?=\n[A-Z ]+:|(?![\s\S]))/)?.[1] || "";
    const sources = linesOf(specRepos)
      .map((line) => line.trim().replace(/:$/, ""))
      .filter((line) => line && !line.startsWith("-"));
    const publicSources = sources.filter((url) => /^(?:trunk|cdn\.cocoapods\.(?:org|com))$/i.test(url) || isPublicUrl(url, "cocoapods"));
    const privateSources = sources.filter((url) => !publicSources.includes(url));
    if (publicSources.length && privateSources.length) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, /SPEC REPOS:/i)?.line || 1,
        excerpt: lineAt(text, /SPEC REPOS:/i)?.excerpt || "",
        title: "Podfile.lock resolves from public and private spec repositories",
        impact: "The lockfile records both CocoaPods trunk and a private spec repository. A private pod name can be resolved from the public repository.",
        recommendation: "Regenerate the lockfile with only the private spec repository for private pods, and verify each pod's source.",
        ruleId: "dependency-confusion-cocoapods-lockfile-mixed-sources",
      }));
    }
  }

  for (const file of filesNamed(ctx, "registries.json")) {
    if (!relative(ctx.repo, file).toLowerCase().includes(".swiftpm/")) continue;
    const text = readFile(file);
    if (text == null) continue;
    let config;
    try {
      config = JSON.parse(text);
    } catch {
      continue;
    }
    const registries = config.registries || {};
    const defaultRegistry = registries["[default]"]?.url || null;
    const privateRegistries = Object.entries(registries)
      .filter(([name, value]) => name !== "[default]" && value?.url);
    const scopes = config.scope || {};
    if (defaultRegistry && privateRegistries.length) {
      const packageSwift = filesNamed(ctx, "Package.swift")
        .map((candidate) => readFile(candidate))
        .filter(Boolean)
        .join("\n");
      const registryIds = [...packageSwift.matchAll(/\.package\s*\(\s*id\s*:\s*"([^"]+)"/g)].map((match) => match[1]);
      const unmapped = registryIds.filter((id) => !Object.keys(scopes).some((scope) => id === scope || id.startsWith(`${scope}.`)));
      if (unmapped.length) {
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: lineAt(text, /"\[default\]"/i)?.line || 1,
          excerpt: lineAt(text, /"\[default\]"/i)?.excerpt || "",
          title: "Swift package registry falls back to the public default",
          impact: `The registry configuration has a public default and ${privateRegistries.length} private registry, but package IDs ${unmapped.slice(0, 3).join(", ")} are not mapped by scope.`,
          recommendation: "Add a scope mapping for each private package ID prefix and point it at the private registry.",
          severity: "medium",
          ruleId: "dependency-confusion-swift-registry-public-fallback",
        }));
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Elixir / Hex
// ---------------------------------------------------------------------------

function hexFindings(ctx) {
  const findings = [];
  const lockRepos = new Map();
  for (const file of filesNamed(ctx, "mix.lock")) {
    const text = readFile(file);
    if (text == null) continue;
    for (const match of text.matchAll(/"?([A-Za-z0-9_]+)"?\s*(?:=>|:)\s*\{:hex,\s*:[A-Za-z0-9_]+,\s*"[^"]*",\s*"[^"]*",\s*\[[^\]]*\],\s*\[[^\]]*\],\s*"([^"]+)"/g)) {
      lockRepos.set(match[1], match[2]);
    }
  }

  for (const file of filesNamed(ctx, "mix.exs")) {
    const text = readFile(file);
    if (text == null) continue;
    const deps = [...text.matchAll(/\{:\s*([A-Za-z0-9_]+)\s*,\s*"[^"]*"([^}]*)\}/g)].map((match) => ({
      name: match[1],
      options: match[2],
      organization: match[2].match(/organization\s*:\s*"([^"]+)"/)?.[1] || null,
      line: lineOfIndex(text, match.index),
    }));
    const privateDeps = deps.filter((dep) => dep.organization);
    for (const dep of privateDeps) {
      const locked = lockRepos.get(dep.name);
      if (locked === "hexpm") {
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: dep.line,
          excerpt: `{:${dep.name}, ..., organization: "${dep.organization}"}`,
          title: `Hex dependency ${dep.name} resolves from public hexpm`,
          impact: `${dep.name} is declared with a private Hex organization but the lockfile resolves it from hexpm. A public package with the same name can be installed.`,
          recommendation: "Regenerate mix.lock with the private Hex organization configured, and verify the repository field for every private dependency.",
          severity: "critical",
          ruleId: "dependency-confusion-hex-private-dependency-public-lock",
        }));
      }
    }
    if (privateDeps.length) {
      const privatePrefix = privateDeps[0].name.split("_")[0];
      const unpinned = deps.filter((dep) => (
        !dep.organization && dep.name !== privateDeps[0].name && dep.name.startsWith(`${privatePrefix}_`)
      ));
      if (unpinned.length) {
        findings.push(makeFinding({
          repo: ctx.repo,
          file,
          line: unpinned[0].line,
          excerpt: `{:${unpinned[0].name}, ...}`,
          title: `Hex dependency ${unpinned[0].name} is not pinned to the private organization`,
          impact: `Other ${privatePrefix} dependencies use a private Hex organization, but ${unpinned[0].name} does not. Hex resolves it from hexpm.`,
          recommendation: `Add organization: "${privateDeps[0].organization}" to ${unpinned[0].name}.`,
          ruleId: "dependency-confusion-hex-unpinned-private-dependency",
        }));
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Conan / vcpkg
// ---------------------------------------------------------------------------

function conanVcpkgFindings(ctx) {
  const findings = [];
  const remotes = readAll(filesNamed(ctx, "remotes.json", "conan.conf", "global.conf"));
  const remoteText = remotes.map((item) => item.text).join("\n");
  const publicRemote = /center\.conan\.io|conancenter|conan\.io/i.test(remoteText);
  const privateRemote = /https?:\/\/(?!center\.conan\.io|conan\.io)[^\s"']+/i.test(remoteText);
  if (publicRemote && privateRemote) {
    const file = remotes[0].file;
    findings.push(makeFinding({
      repo: ctx.repo,
      file,
      line: 1,
      excerpt: "Conan remotes include conancenter and a private remote",
      title: "Conan remotes allow dependency confusion",
      impact: "Conan is configured with both ConanCenter and a private remote. A private recipe or package reference can be resolved from ConanCenter.",
      recommendation: "Use a single private Conan remote that proxies approved public recipes, or pin every private reference to the private remote.",
      ruleId: "dependency-confusion-conan-public-private-remotes",
    }));
  }

  for (const file of filesNamed(ctx, "conanfile.py", "conanfile.txt")) {
    const text = readFile(file);
    if (text == null) continue;
    const requires = [...text.matchAll(/["']([A-Za-z0-9_.-]+\/[A-Za-z0-9_.+-]+(?:@[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)?)["']/g)].map((match) => match[1]);
    const privateRequires = requires.filter((ref) => /^(?:company|internal|private|corp)(?:[._/-]|$)/i.test(ref));
    if (privateRequires.length && !privateRemote) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, new RegExp(escapeRegExp(privateRequires[0]), "i"))?.line || 1,
        excerpt: lineAt(text, new RegExp(escapeRegExp(privateRequires[0]), "i"))?.excerpt || privateRequires[0],
        title: `Conan private requirement ${privateRequires[0]} has no private remote`,
        impact: "The recipe requires a private-looking reference but the repository does not configure a private Conan remote. Conan resolves from ConanCenter by default.",
        recommendation: "Configure a private Conan remote and pin private references to it.",
        severity: "medium",
        ruleId: "dependency-confusion-conan-unpinned-private-requirement",
      }));
    }
  }

  for (const file of filesNamed(ctx, "vcpkg.json", "vcpkg-configuration.json")) {
    const text = readFile(file);
    if (text == null) continue;
    let manifest;
    try {
      manifest = JSON.parse(text);
    } catch {
      continue;
    }
    const registries = manifest.registries || manifest["registries"] || [];
    const privateRegistries = registries.filter((registry) => (
      registry && typeof registry === "object"
      && (registry.repository || registry.path || registry.url)
      && !/microsoft\/vcpkg/i.test(registry.repository || "")
    ));
    if (!privateRegistries.length) continue;
    const defaultRegistry = manifest["default-registry"];
    const defaultPublic = !defaultRegistry || defaultRegistry.kind === "builtin" || /microsoft\/vcpkg/i.test(defaultRegistry.repository || "");
    const unscoped = privateRegistries.filter((registry) => !Array.isArray(registry.packages) || !registry.packages.length);
    if (defaultPublic && unscoped.length) {
      findings.push(makeFinding({
        repo: ctx.repo,
        file,
        line: lineAt(text, /"registries"/i)?.line || 1,
        excerpt: lineAt(text, /"registries"/i)?.excerpt || "",
        title: "vcpkg registry falls back to the public baseline",
        impact: "A private vcpkg registry is declared without package patterns while the default registry is public. A private port name can be resolved from the public baseline.",
        recommendation: "Add packages patterns to each private registry and set the default-registry to the private registry, or remove the public baseline.",
        ruleId: "dependency-confusion-vcpkg-registry-public-fallback",
      }));
    }
  }
  return findings;
}

/**
 * Deterministic dependency-confusion checks across every ecosystem the scanner
 * audits: npm/yarn/pnpm/bun, pip/Poetry/uv/Pipenv, NuGet/Paket, Maven/Gradle,
 * Go modules, Bundler, Composer, Cargo, Dart/Flutter, CocoaPods, Swift package
 * registries, Hex, Conan, and vcpkg.
 *
 * The checks are configuration-level and lockfile-level. They do not try to
 * prove exploitability; they identify a private name that a public source can
 * satisfy and a lockfile that already resolved one publicly.
 */
export function dependencyConfusionFindings(repo) {
  if (!repo) return [];
  const ctx = { repo, files: walkConfigFiles(repo) };
  const findings = [
    ...npmFindings(ctx),
    ...pythonFindings(ctx),
    ...nugetFindings(ctx),
    ...mavenFindings(ctx),
    ...goFindings(ctx),
    ...bundlerFindings(ctx),
    ...composerFindings(ctx),
    ...cargoFindings(ctx),
    ...dartFindings(ctx),
    ...cocoapodsFindings(ctx),
    ...hexFindings(ctx),
    ...conanVcpkgFindings(ctx),
  ];
  return dedupe(findings);
}
