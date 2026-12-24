import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  mergeOpengrepFindings,
  opengrepFindings,
  sarifToFindings,
  staticFindingClass,
} from "../src/review/opengrep.js";

function fixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-opengrep-test-"));
  fs.mkdirSync(path.join(root, ".github", "workflows"), { recursive: true });
  fs.mkdirSync(path.join(root, "src"), { recursive: true });
  fs.writeFileSync(path.join(root, "Dockerfile"), "FROM node:22\nWORKDIR /app\nCMD [\"node\", \"server.js\"]\n");
  fs.writeFileSync(path.join(root, ".github", "workflows", "deploy.yml"), "jobs:\n  deploy:\n    steps:\n      - uses: actions/checkout@v4\n");
  fs.writeFileSync(path.join(root, "src", "app.js"), "const name = req.query.name;\nnew RegExp(name);\n");
  return root;
}

function sarifFor(results) {
  return {
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "Opengrep OSS",
          version: "1.25.0",
          rules: [
            {
              id: "dockerfile.security.missing-user.missing-user",
              defaultConfiguration: { level: "error" },
              fullDescription: { text: "By not specifying a USER, a program in the container may run as 'root'. This is a security hazard." },
              help: { markdown: "Add a USER instruction before the final CMD. References: https://example.test" },
              properties: { precision: "very-high", tags: ["security", "CWE-250"] },
            },
            {
              id: "yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag",
              defaultConfiguration: { level: "warning" },
              fullDescription: { text: "GitHub Actions step uses a mutable tag or branch reference." },
              properties: { precision: "high", tags: ["security"] },
            },
            {
              id: "javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp",
              defaultConfiguration: { level: "warning" },
              fullDescription: { text: "RegExp() called with a non-literal argument might allow ReDoS." },
              properties: { precision: "medium", tags: ["security", "CWE-1333"] },
            },
          ],
        },
      },
      results,
    }],
  };
}

function result(ruleId, uri, line, level) {
  return {
    ruleId,
    level,
    locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line, endLine: line } } }],
  };
}

test("maps SARIF results to findings with stable evidence", () => {
  const root = fixture();
  const sarif = sarifFor([
    result("dockerfile.security.missing-user.missing-user", "Dockerfile", 3, "error"),
    result("yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag", ".github/workflows/deploy.yml", 4, "warning"),
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", "src/app.js", 2, "warning"),
  ]);
  const findings = sarifToFindings(sarif, root, { max: 0 });
  assert.equal(findings.length, 3);

  const docker = findings.find((finding) => finding.rule_id === "det.docker.root");
  assert.ok(docker, "docker rule maps to the existing catalog id");
  assert.equal(docker.severity, "high");
  assert.equal(docker.status, "confirmed");
  assert.equal(docker.confidence, "high");
  assert.equal(docker.evidence[0].path, "Dockerfile");
  assert.equal(docker.evidence[0].line_start, 3);
  assert.match(docker.evidence[0].excerpt, /CMD/);

  const workflow = findings.find((finding) => finding.rule_id === "det.ci.unpinned");
  assert.ok(workflow);
  assert.equal(workflow.severity, "medium");
  assert.equal(workflow.status, "needs_validation");

  const regex = findings.find((finding) => finding.rule_id === "det.sast.opengrep");
  assert.ok(regex);
  assert.match(regex.title, /RegExp/);
  assert.match(regex.recommendation, /https:\/\/example\.test|rule/i);

  for (const finding of findings) {
    assert.ok(finding.title);
    assert.ok(finding.impact);
    assert.ok(finding.recommendation);
    assert.ok(finding.evidence[0].claim);
  }
});

test("marks known safe patterns as false positives", () => {
  const root = fixture();
  fs.mkdirSync(path.join(root, "server", "src", "routes"), { recursive: true });
  fs.writeFileSync(path.join(root, "server", "src", "routes", "reviews.js"), "return res.send(data);\n");
  fs.mkdirSync(path.join(root, "web", "src"), { recursive: true });
  fs.writeFileSync(
    path.join(root, "web", "src", "App.jsx"),
    "const prop = (name) => dumpValue(props.text, new RegExp(name));\n",
  );
  const findings = sarifToFindings(sarifFor([
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", "server/src/routes/reviews.js", 1, "warning"),
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", "web/src/App.jsx", 1, "warning"),
  ]), root, { max: 0 });
  assert.equal(findings.length, 2);
  assert.ok(findings.every((finding) => finding.false_positive === true));
  assert.ok(findings.every((finding) => /safe content type|hardcoded device-property/i.test(finding.false_positive_reason)));
});

test("drops results outside the repository and in excluded directories", () => {
  const root = fixture();
  const sarif = sarifFor([
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", "/etc/passwd", 1, "warning"),
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", "node_modules/pkg/index.js", 1, "warning"),
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", "src/app.js", 2, "warning"),
  ]);
  const findings = sarifToFindings(sarif, root, { max: 0 });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].path, "src/app.js");
});

test("decodes absolute percent-encoded URIs", () => {
  const root = fixture();
  const encoded = `file://${root.replace(/ /g, "%20")}/src/app.js`;
  const findings = sarifToFindings(sarifFor([
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", encoded, 2, "warning"),
  ]), root, { max: 0 });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].path, "src/app.js");
});

test("caps findings by severity", () => {
  const root = fixture();
  const sarif = sarifFor([
    result("javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp", "src/app.js", 2, "warning"),
    result("dockerfile.security.missing-user.missing-user", "Dockerfile", 3, "error"),
  ]);
  const findings = sarifToFindings(sarif, root, { max: 1 });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "high");
});

test("merges corroborating findings instead of duplicating them", () => {
  const root = fixture();
  const base = [{
    severity: "medium",
    category: "security",
    title: "Container image runs as root",
    impact: "The image has no USER instruction.",
    evidence: [{ path: "Dockerfile", line_start: 1, line_end: 1, excerpt: "FROM node:22", claim: "No USER instruction is present." }],
    recommendation: "Add a non-root USER.",
    effort: "S",
    owner: "Security",
    verification: "Confirm the final USER is non-root.",
    confidence: "high",
    status: "confirmed",
    source: "deterministic",
  }];
  const incoming = sarifToFindings(sarifFor([
    result("dockerfile.security.missing-user.missing-user", "Dockerfile", 3, "error"),
    result("yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag", ".github/workflows/deploy.yml", 4, "warning"),
  ]), root, { max: 0 });

  assert.equal(staticFindingClass(incoming[0]), "container-root");
  const added = mergeOpengrepFindings(base, incoming);
  assert.equal(added.length, 1, "only the workflow finding is new");
  assert.equal(added[0].rule_id, "det.ci.unpinned");
  assert.equal(base[0].evidence.length, 2, "engine evidence is appended");
  assert.ok(base[0].sources.includes("opengrep"));
  assert.ok(base[0].sources.includes("deterministic"));
});

test("opengrepFindings returns a defensive copy", () => {
  const context = { sast: { findings: [{ title: "t", evidence: [{ path: "a.js", line_start: 1 }] }] } };
  const findings = opengrepFindings(context);
  findings[0].evidence[0].path = "changed";
  assert.equal(context.sast.findings[0].evidence[0].path, "a.js");
  assert.deepEqual(opengrepFindings({}), []);
});
