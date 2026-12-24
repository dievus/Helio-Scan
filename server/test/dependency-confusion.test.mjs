import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { dependencyConfusionFindings } from "../src/review/dependency-confusion.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-depconf-"));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function ids(findings) {
  return findings.map((finding) => finding.rule_id);
}

function assertRule(repo, ruleId, severity) {
  const findings = dependencyConfusionFindings(repo);
  const finding = findings.find((item) => item.rule_id === ruleId);
  assert.ok(finding, `expected ${ruleId}; got ${ids(findings).join(", ") || "none"}`);
  if (severity) assert.equal(finding.severity, severity);
  return finding;
}

// --- npm / yarn / pnpm / bun ------------------------------------------------

test("detects an npm scope explicitly mapped to the public registry", () => {
  const repo = tempRepo();
  write(repo, ".npmrc", "@acme:registry=https://registry.npmjs.org/\n");
  assertRule(repo, "dependency-confusion-npm-scope-public", "high");
});

test("detects a scoped npm dependency with no private registry mapping", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    name: "acme-app",
    dependencies: { "@acme/private-lib": "^1.0.0" },
  }, null, 2));
  assertRule(repo, "dependency-confusion-npm-unmapped-scope", "low");
});

test("does not flag public scopes as private dependency confusion", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    dependencies: { "@dagrejs/dagre": "^3.1.3", "@xyflow/react": "^12.12.1" },
  }, null, 2));
  write(repo, "package-lock.json", JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "node_modules/@dagrejs/dagre": {
        version: "3.1.3",
        resolved: "https://registry.npmjs.org/@dagrejs/dagre/-/dagre-3.1.3.tgz",
      },
      "node_modules/@xyflow/react": {
        version: "12.12.1",
        resolved: "https://registry.npmjs.org/@xyflow/react/-/react-12.12.1.tgz",
      },
    },
  }, null, 2));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

test("does not treat an unmapped scope as private in the lockfile", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    dependencies: { "@example/lib": "1.0.0" },
  }, null, 2));
  write(repo, "package-lock.json", JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "node_modules/@example/lib": {
        resolved: "https://registry.npmjs.org/@example/lib/-/lib-1.0.0.tgz",
      },
    },
  }, null, 2));
  assert.equal(dependencyConfusionFindings(repo).some((finding) => finding.rule_id === "dependency-confusion-npm-lockfile-public"), false);
});

test("detects a lockfile resolving a private npm scope from the public registry", () => {
  const repo = tempRepo();
  write(repo, ".npmrc", "@acme:registry=https://npm.example.com/\n");
  write(repo, "package.json", JSON.stringify({
    name: "@acme/app",
    private: true,
    dependencies: { "@acme/lib": "1.0.0" },
  }, null, 2));
  write(repo, "package-lock.json", JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "node_modules/@acme/lib": {
        version: "1.0.0",
        resolved: "https://registry.npmjs.org/@acme/lib/-/lib-1.0.0.tgz",
      },
    },
  }, null, 2));
  assertRule(repo, "dependency-confusion-npm-lockfile-public", "critical");
});

test("does not flag an npm private scope resolved from the private registry", () => {
  const repo = tempRepo();
  write(repo, ".npmrc", "@acme:registry=https://npm.example.com/\n");
  write(repo, "package.json", JSON.stringify({
    name: "@acme/app",
    private: true,
    dependencies: { "@acme/lib": "1.0.0" },
  }, null, 2));
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "node_modules/@acme/lib": {
        resolved: "https://npm.example.com/@acme/lib/-/lib-1.0.0.tgz",
      },
    },
  }, null, 2));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

test("detects a private npm package configured to publish publicly", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    name: "@acme/app",
    private: true,
    publishConfig: { registry: "https://registry.npmjs.org/" },
  }, null, 2));
  assertRule(repo, "dependency-confusion-npm-private-publish-public", "high");
});

test("detects an npm alias that redirects a dependency", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    dependencies: { "@acme/lib": "npm:evil@1.0.0" },
  }, null, 2));
  assertRule(repo, "dependency-confusion-npm-alias", "medium");
});

test("detects a yarn scope mapped to the public registry", () => {
  const repo = tempRepo();
  write(repo, ".yarnrc.yml", `npmScopes:\n  acme:\n    npmRegistryServer: "https://registry.yarnpkg.com"\n`);
  assertRule(repo, "dependency-confusion-yarn-scope-public", "high");
});

test("does not flag a known public npm scope", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    dependencies: { "@types/node": "^20.0.0" },
  }, null, 2));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

// --- Python ----------------------------------------------------------------

test("detects pip requirements with a private index and public extra index", () => {
  const repo = tempRepo();
  write(repo, "requirements.txt", [
    "--index-url https://pypi.org/simple",
    "--extra-index-url https://pkgs.example.com/simple",
    "requests==2.32.0",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-pip-public-extra-index", "high");
});

test("does not flag a requirements file with only a private index", () => {
  const repo = tempRepo();
  write(repo, "requirements.txt", [
    "--index-url https://pkgs.example.com/simple",
    "requests==2.32.0",
  ].join("\n"));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

test("detects Poetry private source with implicit PyPI", () => {
  const repo = tempRepo();
  write(repo, "pyproject.toml", [
    "[tool.poetry]",
    'name = "app"',
    "",
    "[[tool.poetry.source]]",
    'name = "private"',
    'url = "https://pkgs.example.com/simple"',
    'priority = "supplemental"',
  ].join("\n"));
  assertRule(repo, "dependency-confusion-pip-poetry-public-source", "high");
});

test("detects Pipenv with public and private sources", () => {
  const repo = tempRepo();
  write(repo, "Pipfile", [
    "[[source]]",
    'name = "pypi"',
    'url = "https://pypi.org/simple"',
    "verify_ssl = true",
    "",
    "[[source]]",
    'name = "private"',
    'url = "https://pkgs.example.com/simple"',
    "verify_ssl = true",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-pip-pipenv-mixed-sources", "high");
});

test("does not flag Pipenv with only a private source", () => {
  const repo = tempRepo();
  write(repo, "Pipfile", [
    "[[source]]",
    'name = "private"',
    'url = "https://pkgs.example.com/simple"',
    "verify_ssl = true",
  ].join("\n"));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

// --- NuGet / Paket ---------------------------------------------------------

test("detects NuGet public and private sources without package source mapping", () => {
  const repo = tempRepo();
  write(repo, "NuGet.config", `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="private" value="https://pkgs.example.com/v3/index.json" />
  </packageSources>
</configuration>
`);
  assertRule(repo, "dependency-confusion-nuget-no-source-mapping", "high");
});

test("does not flag NuGet when package source mapping covers private packages", () => {
  const repo = tempRepo();
  write(repo, "NuGet.config", `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="private" value="https://pkgs.example.com/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="private">
      <package pattern="Company.*" />
    </packageSource>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
  </packageSourceMapping>
</configuration>
`);
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

test("detects a private NuGet pattern mapped to the public feed", () => {
  const repo = tempRepo();
  write(repo, "NuGet.config", `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="private" value="https://pkgs.example.com/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="private">
      <package pattern="Other.*" />
    </packageSource>
    <packageSource key="nuget.org">
      <package pattern="Company.*" />
    </packageSource>
  </packageSourceMapping>
</configuration>
`);
  assertRule(repo, "dependency-confusion-nuget-private-pattern-public", "high");
});

test("detects Paket with public and private sources", () => {
  const repo = tempRepo();
  write(repo, "paket.dependencies", [
    "source https://api.nuget.org/v3/index.json",
    "source https://pkgs.example.com/v3/index.json",
    "nuget FSharp.Core",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-paket-public-private-sources", "high");
});

// --- Maven / Gradle --------------------------------------------------------

test("detects Maven public and private repositories", () => {
  const repo = tempRepo();
  write(repo, "pom.xml", `<project>
  <repositories>
    <repository><id>central</id><url>https://repo.maven.apache.org/maven2</url></repository>
    <repository><id>private</id><url>https://maven.example.com/releases</url></repository>
  </repositories>
</project>
`);
  assertRule(repo, "dependency-confusion-maven-public-private-repositories", "high");
});

test("detects a Maven wildcard mirror pointing at a public repository", () => {
  const repo = tempRepo();
  write(repo, ".m2/settings.xml", `<settings>
  <mirrors>
    <mirror>
      <id>central</id>
      <mirrorOf>*</mirrorOf>
      <url>https://repo.maven.apache.org/maven2</url>
    </mirror>
  </mirrors>
</settings>
`);
  assertRule(repo, "dependency-confusion-maven-public-wildcard-mirror", "critical");
});

test("detects Gradle public and private repositories", () => {
  const repo = tempRepo();
  write(repo, "build.gradle", `repositories {
  mavenCentral()
  maven { url 'https://maven.example.com/releases' }
}
`);
  assertRule(repo, "dependency-confusion-gradle-public-private-repositories", "high");
});

test("does not flag Gradle when the private repository has a content filter", () => {
  const repo = tempRepo();
  write(repo, "build.gradle", `repositories {
  mavenCentral()
  maven {
    url 'https://maven.example.com/releases'
    content { includeGroup 'com.acme' }
  }
}
`);
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

// --- Go --------------------------------------------------------------------

test("detects a private Go module with no GOPRIVATE or GONOPROXY", () => {
  const repo = tempRepo();
  write(repo, "go.mod", [
    "module acme.com/app",
    "go 1.22",
    "require (",
    "  acme.com/internal v1.0.0",
    "  github.com/pkg/errors v0.9.1",
    ")",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-go-public-proxy", "medium");
});

test("does not flag a private Go module covered by GOPRIVATE", () => {
  const repo = tempRepo();
  write(repo, "go.mod", [
    "module acme.com/app",
    "go 1.22",
    "require acme.com/internal v1.0.0",
  ].join("\n"));
  write(repo, ".github/workflows/ci.yml", "env:\n  GOPRIVATE: acme.com/*\n");
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

test("does not flag a Go module pinned with a replace directive", () => {
  const repo = tempRepo();
  write(repo, "go.mod", [
    "module acme.com/app",
    "go 1.22",
    "require acme.com/internal v1.0.0",
    "replace acme.com/internal => ../internal",
  ].join("\n"));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

// --- Ruby / Bundler --------------------------------------------------------

test("detects Bundler with public and private gem sources", () => {
  const repo = tempRepo();
  write(repo, "Gemfile", [
    'source "https://rubygems.org"',
    'source "https://gems.example.com"',
    'gem "rails"',
    'gem "acme-private"',
  ].join("\n"));
  assertRule(repo, "dependency-confusion-bundler-public-private-sources", "high");
});

test("detects a Gemfile.lock with public and private remotes", () => {
  const repo = tempRepo();
  write(repo, "Gemfile.lock", [
    "GEM",
    "  remote: https://rubygems.org/",
    "  remote: https://gems.example.com/",
    "  specs:",
    "    rails (7.0.0)",
    "",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-bundler-lockfile-mixed-remotes", "high");
});

test("does not flag a Gemfile with only a private source", () => {
  const repo = tempRepo();
  write(repo, "Gemfile", [
    'source "https://gems.example.com"',
    'gem "acme-private"',
  ].join("\n"));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

// --- PHP / Composer --------------------------------------------------------

test("detects Composer private repository with Packagist fallback", () => {
  const repo = tempRepo();
  write(repo, "composer.json", JSON.stringify({
    repositories: [{ type: "composer", url: "https://packages.example.com" }],
    require: { "acme/lib": "^1.0" },
  }, null, 2));
  assertRule(repo, "dependency-confusion-composer-packagist-fallback", "high");
});

test("does not flag Composer when Packagist is disabled", () => {
  const repo = tempRepo();
  write(repo, "composer.json", JSON.stringify({
    repositories: {
      "packagist.org": false,
      private: { type: "composer", url: "https://packages.example.com" },
    },
    require: { "acme/lib": "^1.0" },
  }, null, 2));
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});

test("detects Composer insecure HTTP downloads", () => {
  const repo = tempRepo();
  write(repo, "composer.json", JSON.stringify({
    config: { "secure-http": false },
  }, null, 2));
  assertRule(repo, "dependency-confusion-composer-insecure-http", "medium");
});

// --- Rust / Cargo ----------------------------------------------------------

test("detects a Cargo private registry without crates.io replacement", () => {
  const repo = tempRepo();
  write(repo, ".cargo/config.toml", [
    "[registries.private]",
    'index = "https://private.example.com/index"',
  ].join("\n"));
  assertRule(repo, "dependency-confusion-cargo-public-crates-io-fallback", "medium");
});

test("detects Cargo replacing crates.io with a public registry", () => {
  const repo = tempRepo();
  write(repo, ".cargo/config.toml", [
    "[source.crates-io]",
    'replace-with = "public"',
    "",
    "[source.public]",
    'registry = "https://index.crates.io"',
  ].join("\n"));
  assertRule(repo, "dependency-confusion-cargo-public-crates-io-replacement", "critical");
});

test("detects an unpinned private Cargo dependency", () => {
  const repo = tempRepo();
  write(repo, ".cargo/config.toml", [
    "[registries.private]",
    'index = "https://private.example.com/index"',
  ].join("\n"));
  write(repo, "Cargo.toml", [
    "[package]",
    'name = "acme-app"',
    "",
    "[dependencies]",
    'acme-lib = "1.0"',
  ].join("\n"));
  assertRule(repo, "dependency-confusion-cargo-unpinned-private-crate", "high");
});

test("detects a Cargo dependency naming an undefined registry", () => {
  const repo = tempRepo();
  write(repo, "Cargo.toml", [
    "[package]",
    'name = "acme-app"',
    "",
    "[dependencies]",
    'acme-lib = { version = "1.0", registry = "private" }',
  ].join("\n"));
  assertRule(repo, "dependency-confusion-cargo-undefined-registry", "medium");
});

// --- Dart / Flutter --------------------------------------------------------

test("detects a Dart private hosted package with an unpinned sibling", () => {
  const repo = tempRepo();
  write(repo, "pubspec.yaml", [
    "name: acme_app",
    "dependencies:",
    "  flutter:",
    "    sdk: flutter",
    "  company_private:",
    "    hosted: https://pub.example.com",
    "    version: ^1.0.0",
    "  company_utils: ^1.0.0",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-pub-unpinned-private-dependency", "high");
});

test("detects a pubspec.lock mixing public and private hosts", () => {
  const repo = tempRepo();
  write(repo, "pubspec.lock", [
    "packages:",
    "  company_private:",
    '    dependency: "direct main"',
    "    description:",
    "      name: company_private",
    '      url: "https://pub.example.com"',
    "    source: hosted",
    '    version: "1.0.0"',
    "  http:",
    '    dependency: "direct main"',
    "    description:",
    "      name: http",
    '      url: "https://pub.dev"',
    "    source: hosted",
    '    version: "1.0.0"',
  ].join("\n"));
  assertRule(repo, "dependency-confusion-pub-lockfile-mixed-hosts", "high");
});

// --- CocoaPods / Swift -----------------------------------------------------

test("detects CocoaPods with public and private spec sources", () => {
  const repo = tempRepo();
  write(repo, "Podfile", [
    "source 'https://cdn.cocoapods.org/'",
    "source 'https://private.example.com/specs.git'",
    "pod 'AcmePod'",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-cocoapods-public-private-sources", "high");
});

test("detects a Podfile.lock with public and private spec repositories", () => {
  const repo = tempRepo();
  write(repo, "Podfile.lock", [
    "SPEC REPOS:",
    "  trunk:",
    "    - Alamofire",
    "  https://private.example.com/specs.git:",
    "    - AcmePod",
    "",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-cocoapods-lockfile-mixed-sources", "high");
});

test("detects a Swift package registry falling back to the public default", () => {
  const repo = tempRepo();
  write(repo, ".swiftpm/configuration/registries.json", JSON.stringify({
    registries: {
      "[default]": { url: "https://public.example.com" },
      private: { url: "https://private.example.com" },
    },
    scope: {},
  }, null, 2));
  write(repo, "Package.swift", [
    "let package = Package(",
    '  dependencies: [.package(id: "com.acme.private", from: "1.0.0")]',
    ")",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-swift-registry-public-fallback", "medium");
});

// --- Elixir / Hex ----------------------------------------------------------

test("detects a private Hex dependency locked to public hexpm", () => {
  const repo = tempRepo();
  write(repo, "mix.exs", [
    "defp deps do",
    "  [",
    '    {:company_private, "~> 1.0", organization: "acme"}',
    "  ]",
    "end",
  ].join("\n"));
  write(repo, "mix.lock", [
    "%{",
    '  "company_private" => {:hex, :company_private, "1.0.0", "hash", [:mix], [], "hexpm", "hash"}',
    "}",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-hex-private-dependency-public-lock", "critical");
});

test("detects a Hex dependency missing its private organization", () => {
  const repo = tempRepo();
  write(repo, "mix.exs", [
    "defp deps do",
    "  [",
    '    {:company_private, "~> 1.0", organization: "acme"},',
    '    {:company_utils, "~> 1.0"}',
    "  ]",
    "end",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-hex-unpinned-private-dependency", "high");
});

// --- Conan / vcpkg ---------------------------------------------------------

test("detects Conan with public and private remotes", () => {
  const repo = tempRepo();
  write(repo, "remotes.json", JSON.stringify({
    remotes: [
      { name: "conancenter", url: "https://center.conan.io" },
      { name: "private", url: "https://conan.example.com" },
    ],
  }, null, 2));
  assertRule(repo, "dependency-confusion-conan-public-private-remotes", "high");
});

test("detects a private Conan requirement without a private remote", () => {
  const repo = tempRepo();
  write(repo, "conanfile.py", [
    "from conan import ConanFile",
    "class App(ConanFile):",
    "    requires = \"company-private/1.0\"",
  ].join("\n"));
  assertRule(repo, "dependency-confusion-conan-unpinned-private-requirement", "medium");
});

test("detects a vcpkg private registry without package patterns", () => {
  const repo = tempRepo();
  write(repo, "vcpkg.json", JSON.stringify({
    registries: [{ kind: "git", repository: "https://github.com/acme/vcpkg-registry" }],
    "default-registry": { kind: "builtin" },
  }, null, 2));
  assertRule(repo, "dependency-confusion-vcpkg-registry-public-fallback", "high");
});

// --- Clean repository ------------------------------------------------------

test("does not flag a repository with only public dependencies", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    name: "public-app",
    dependencies: { react: "^18.0.0", "@types/react": "^18.0.0" },
  }, null, 2));
  write(repo, "requirements.txt", "--index-url https://pypi.org/simple\nrequests==2.32.0\n");
  assert.deepEqual(dependencyConfusionFindings(repo), []);
});
