import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import { gitHistoryFindings } from "../src/review/git-history.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-git-history-"));
}

test("detects a secret that was removed from the working tree", () => {
  const repo = tempRepo();
  execFileSync("git", ["init"], { cwd: repo, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: repo });
  execFileSync("git", ["config", "user.name", "Test"], { cwd: repo });
  fs.writeFileSync(path.join(repo, ".env"), "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n");
  execFileSync("git", ["add", ".env"], { cwd: repo });
  execFileSync("git", ["commit", "-m", "add config"], { cwd: repo, stdio: "ignore" });
  fs.writeFileSync(path.join(repo, ".env"), "AWS_ACCESS_KEY_ID=\n");
  execFileSync("git", ["add", ".env"], { cwd: repo });
  execFileSync("git", ["commit", "-m", "remove secret"], { cwd: repo, stdio: "ignore" });

  const findings = gitHistoryFindings(repo);
  assert.ok(findings.some((finding) => finding.rule_id === "det.secret.git_history"));
  assert.ok(findings.every((finding) => /commit /.test(finding.evidence[0].excerpt)));
});

test("does not flag a repository without git history", () => {
  const repo = tempRepo();
  assert.deepEqual(gitHistoryFindings(repo), []);
});
