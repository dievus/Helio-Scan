import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  collectContainerAudit,
  containerFindings,
  containerImageReferences,
  parseOsvImageAudit,
} from "../src/review/container-audit.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-container-"));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function ids(findings) {
  return findings.map((finding) => finding.rule_id);
}

test("detects an unpinned Dockerfile base image", () => {
  const repo = tempRepo();
  write(repo, "Dockerfile", "FROM node\nUSER node\nCMD [\"node\", \"app.js\"]\n");
  assert.ok(ids(containerFindings(repo)).includes("det.container.image_unpinned"));
});

test("does not flag a digest-pinned base image", () => {
  const repo = tempRepo();
  write(repo, "Dockerfile", "FROM node:22@sha256:abc123\nUSER node\nCMD [\"node\", \"app.js\"]\n");
  assert.deepEqual(containerFindings(repo), []);
});

test("detects a literal secret in a Dockerfile", () => {
  const repo = tempRepo();
  write(repo, "Dockerfile", "FROM node:22\nARG API_TOKEN=super-secret-value\nUSER node\n");
  const findings = containerFindings(repo);
  assert.ok(ids(findings).includes("det.container.secret_literal"));
  assert.equal(findings.find((finding) => finding.rule_id === "det.container.secret_literal").severity, "high");
});

test("detects privileged Compose services and the Docker socket", () => {
  const repo = tempRepo();
  write(repo, "docker-compose.yml", [
    "services:",
    "  app:",
    "    image: ghcr.io/acme/app:1.2.3",
    "    privileged: true",
    "    network_mode: host",
    "    volumes:",
    "      - /var/run/docker.sock:/var/run/docker.sock",
    "    cap_add:",
    "      - SYS_ADMIN",
    "",
  ].join("\n"));
  const ruleIds = ids(containerFindings(repo));
  assert.ok(ruleIds.includes("det.container.privileged"));
  assert.ok(ruleIds.includes("det.container.host_network"));
  assert.ok(ruleIds.includes("det.container.docker_socket"));
  assert.ok(ruleIds.includes("det.container.capability"));
});

test("does not treat cap_drop ALL as a capability grant", () => {
  const repo = tempRepo();
  write(repo, "docker-compose.yml", [
    "services:",
    "  app:",
    "    image: ghcr.io/acme/app:1.2.3",
    "    cap_drop:",
    "      - ALL",
    "",
  ].join("\n"));
  assert.equal(ids(containerFindings(repo)).includes("det.container.capability"), false);
});

test("extracts image references from Dockerfiles and Compose", () => {
  const repo = tempRepo();
  write(repo, "Dockerfile", "FROM alpine:3.20\n");
  write(repo, "compose.yaml", "services:\n  db:\n    image: postgres:16\n");
  const images = containerImageReferences(repo).map((item) => item.image);
  assert.ok(images.includes("alpine:3.20"));
  assert.ok(images.includes("postgres:16"));
});

test("parses osv-scanner image output into audit rows", () => {
  const parsed = parseOsvImageAudit(JSON.stringify({
    results: [{
      packages: [{
        package: { name: "openssl", version: "3.0.0", ecosystem: "Debian" },
        vulnerabilities: [{
          id: "CVE-2026-0001",
          summary: "OpenSSL issue",
          severity: [{ type: "CVSS_V3", score: "9.1" }],
        }],
      }],
    }],
  }));
  assert.equal(parsed.total, 1);
  assert.equal(parsed.packages[0].name, "openssl");
  assert.equal(parsed.packages[0].severity, "critical");
  assert.deepEqual(parsed.packages[0].via, ["CVE-2026-0001"]);
});

test("container audit reports a scan error without throwing", async () => {
  const repo = tempRepo();
  write(repo, "Dockerfile", "FROM alpine:3.20\n");
  const socket = path.join(repo, "docker.sock");
  fs.writeFileSync(socket, "");
  const previous = process.env.DOCKER_SOCKET;
  process.env.DOCKER_SOCKET = socket;
  try {
    const runLogged = async () => ({ status: "failed", stdout: "not json", stderr: "scan failed" });
    const audits = await collectContainerAudit(repo, runLogged, { commandAvailable: async () => true });
    assert.equal(audits.length, 1);
    assert.match(audits[0].error, /did not return parseable JSON/);
  } finally {
    if (previous == null) delete process.env.DOCKER_SOCKET;
    else process.env.DOCKER_SOCKET = previous;
  }
});

test("container audit skips image scans when the Docker socket is unavailable", async () => {
  const repo = tempRepo();
  write(repo, "Dockerfile", "FROM alpine:3.20\n");
  const previous = process.env.DOCKER_SOCKET;
  process.env.DOCKER_SOCKET = path.join(repo, "missing.sock");
  let commands = 0;
  try {
    const runLogged = async () => {
      commands += 1;
      return { status: "passed", stdout: "", stderr: "" };
    };
    const audits = await collectContainerAudit(repo, runLogged, { commandAvailable: async () => true });
    assert.equal(audits.length, 1);
    assert.equal(audits[0].skipped, true);
    assert.match(audits[0].error, /no Docker daemon/);
    assert.equal(commands, 0);
  } finally {
    if (previous == null) delete process.env.DOCKER_SOCKET;
    else process.env.DOCKER_SOCKET = previous;
  }
});
