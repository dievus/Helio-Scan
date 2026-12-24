import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { infrastructureFindings } from "../src/review/infrastructure.js";

function repoWithWorkflow(body) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-infra-test-"));
  fs.mkdirSync(path.join(root, ".github", "workflows"), { recursive: true });
  fs.writeFileSync(path.join(root, ".github", "workflows", "ci.yml"), body);
  return root;
}

const finding = (findings, needle) => findings.find((item) => item.title.includes(needle));

test("detects unpinned actions in list-item and bare form", () => {
  const root = repoWithWorkflow([
    "name: ci",
    "jobs:",
    "  build:",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - name: setup",
    "        uses: actions/setup-node@v4",
    "      - uses: actions/pinned@8ade135a41bc03ea155e62e844d188df1ea18608",
    "      - uses: ./local-action",
    "      - uses: docker://alpine:3.20",
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  const unpinned = finding(findings, "pinned to mutable tags");
  assert.ok(unpinned, "unpinned actions are reported");
  assert.equal(unpinned.evidence.length, 2, "SHA-pinned, local, and docker uses are ignored");
  assert.match(unpinned.evidence[0].excerpt, /actions\/checkout@v4/);
  assert.match(unpinned.evidence[1].excerpt, /actions\/setup-node@v4/);
});

test("detects shell injection in a run step", () => {
  const root = repoWithWorkflow([
    "name: deploy",
    "on: workflow_dispatch",
    "jobs:",
    "  deploy:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - name: Resolve tag",
    "        run: |",
    '          echo "value=${{ github.event.inputs.image_tag }}" >> "$GITHUB_OUTPUT"',
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  assert.ok(finding(findings, "interpolates untrusted context"), "expression injection is reported");
});

test("flags job-level concurrency on a fork pull request", () => {
  const root = repoWithWorkflow([
    "name: pr",
    "on: pull_request",
    "jobs:",
    "  build:",
    "    concurrency:",
    "      group: ${{ github.workflow }}-${{ github.ref }}",
    "      cancel-in-progress: true",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo build",
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  assert.ok(finding(findings, "Job-level concurrency on a fork pull request"));
});

test("does not flag job-level concurrency on a non-fork workflow", () => {
  const root = repoWithWorkflow([
    "name: main",
    "on: push",
    "jobs:",
    "  build:",
    "    concurrency:",
    "      group: ${{ github.workflow }}",
    "      cancel-in-progress: true",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo build",
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  assert.ok(!finding(findings, "Job-level concurrency on a fork pull request"));
});

test("flags workflow_run jobs with secrets", () => {
  const root = repoWithWorkflow([
    "name: follow-up",
    "on:",
    "  workflow_run:",
    "    workflows: [ci]",
    "    types: [completed]",
    "jobs:",
    "  publish:",
    "    runs-on: ubuntu-latest",
    "    secrets: inherit",
    "    steps:",
    "      - run: echo publish",
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  assert.ok(finding(findings, "workflow_run job with secrets or write permissions"));
});

test("flags pull_request_target without explicit permissions", () => {
  const root = repoWithWorkflow([
    "name: pr-target",
    "on: pull_request_target",
    "jobs:",
    "  label:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo label",
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  assert.ok(finding(findings, "does not declare token permissions"));
});

test("flags a CI action version with a known advisory", () => {
  const root = repoWithWorkflow([
    "name: ci",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: tj-actions/changed-files@v45",
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  assert.ok(finding(findings, "Vulnerable CI action"));
});

test("does not flag the fixed CI action version", () => {
  const root = repoWithWorkflow([
    "name: ci",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: tj-actions/changed-files@v46.0.1",
    "",
  ].join("\n"));
  const findings = infrastructureFindings({}, root);
  assert.ok(!finding(findings, "Vulnerable CI action"));
});

test("flags a container that never sets a non-root user", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-infra-test-"));
  fs.writeFileSync(path.join(root, "Dockerfile"), "FROM node:22\nWORKDIR /app\nCMD [\"node\", \"x.js\"]\n");
  const findings = infrastructureFindings({}, root);
  assert.ok(finding(findings, "runs as root"));
});
