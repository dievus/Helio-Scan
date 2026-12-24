import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const reviewKitDir = path.resolve(here, "..", "..", "review-kit");
const rawAwsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

const sharedDataDir = tempDir("ai-access-data-");
process.env.REVIEW_KIT_DIR = reviewKitDir;
process.env.DATA_DIR = sharedDataDir;
process.env.WORKSPACES_DIR = path.join(sharedDataDir, "workspaces");
process.env.DATABASE_URL = "";

function secretIndexFor(value = rawAwsKey) {
  return import("../src/secrets/firewall.js").then(({ createSecretIndex }) => createSecretIndex({
    hits: [{
      kind: "aws-access-key",
      value,
      preview: "AKIA************MPLE",
      path: "app.js",
      line: 1,
      source: "source",
    }],
  }));
}

test("AI workspace raw mode exposes secret text while default mode redacts and stubs", async () => {
  const { buildAiWorkspace } = await import("../src/secrets/workspace.js");
  const repo = tempDir("ai-access-repo-");
  const workspaceDefault = tempDir("ai-access-work-default-");
  const workspaceRaw = tempDir("ai-access-work-raw-");
  fs.writeFileSync(path.join(repo, "app.js"), `const key = "${rawAwsKey}";\n`);
  fs.writeFileSync(path.join(repo, ".env"), `AWS_ACCESS_KEY_ID=${rawAwsKey}\n`);
  const index = await secretIndexFor();
  try {
    const normal = buildAiWorkspace({ repo, workspaceRoot: workspaceDefault, index });
    assert.equal(fs.readFileSync(path.join(normal.aiRepo, "app.js"), "utf8").includes(rawAwsKey), false);
    assert.match(fs.readFileSync(path.join(normal.aiRepo, ".env"), "utf8"), /sensitive artifact omitted/);
    const normalConfig = JSON.parse(fs.readFileSync(path.join(workspaceDefault, "opencode.json"), "utf8"));
    assert.ok(normalConfig.permissions.some((item) => item.action === "read" && item.resource === "*.env" && item.effect === "deny"));

    const raw = buildAiWorkspace({ repo, workspaceRoot: workspaceRaw, index, allowSecrets: true });
    assert.equal(fs.readFileSync(path.join(raw.aiRepo, "app.js"), "utf8").includes(rawAwsKey), true);
    assert.equal(fs.readFileSync(path.join(raw.aiRepo, ".env"), "utf8").includes(rawAwsKey), true);
    const rawConfig = JSON.parse(fs.readFileSync(path.join(workspaceRaw, "opencode.json"), "utf8"));
    assert.equal(rawConfig.permissions.some((item) => item.action === "read" && item.resource === "*.env"), false);
    assert.equal(rawConfig.permissions.find((item) => item.action === "shell")?.effect, "deny");
    assert.equal(rawConfig.permissions.find((item) => item.action === "webfetch")?.effect, "deny");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(workspaceDefault, { recursive: true, force: true });
    fs.rmSync(workspaceRaw, { recursive: true, force: true });
  }
});

test("credential broker includes review secrets, excludes artifacts, and markers resolve only when attached", async () => {
  const { createSecretIndex } = await import("../src/secrets/firewall.js");
  const { reviewCredentialEntries, credentialPromptBlock, credentialById } = await import("../src/secrets/ai-access.js");
  const { replacePlaceholders, CREDENTIAL_VALUES } = await import("../src/dynamic/http-runner.js");
  const index = createSecretIndex({
    hits: [
      { kind: "password", value: "ReviewSecret123!", label: "test password", source: "android-scan-credentials", path: "prefs.xml", line: 2 },
      { kind: "artifact", value: "not-a-credential", source: "runtime" },
    ],
  });
  const entries = reviewCredentialEntries({ secretIndex: index });
  assert.equal(entries.length, 1);
  assert.equal(entries[0].value, "ReviewSecret123!");
  assert.equal(credentialById(entries, `credential:${entries[0].id}`)?.value, "ReviewSecret123!");
  assert.match(credentialPromptBlock(entries), /ReviewSecret123!/);
  assert.match(credentialPromptBlock(entries), /never send them to any host other than the authorized target/i);

  const token = `credential:${entries[0].id}`;
  const varsWithout = { TOKEN: "x" };
  assert.equal(replacePlaceholders(`Bearer ${token}`, varsWithout, "https://example.test"), `Bearer ${token}`);
  const vars = { ...varsWithout };
  Object.defineProperty(vars, CREDENTIAL_VALUES, {
    value: { [token.toLowerCase()]: entries[0].value },
    enumerable: true,
  });
  assert.equal(replacePlaceholders(`Bearer ${token}`, vars, "https://example.test"), "Bearer ReviewSecret123!");
});

test("raw single-pass mode sends secrets to the model but scrubs persisted findings", async () => {
  const { analyzeRepository } = await import("../src/review/analyze.js");
  const repo = tempDir("ai-access-single-repo-");
  const reviewDir = tempDir("ai-access-single-review-");
  fs.writeFileSync(path.join(repo, "app.js"), `const key = "${rawAwsKey}";\nexport function run() { return key; }\n`);
  const prompts = [];
  const server = http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/api/chat") {
      res.writeHead(404);
      res.end();
      return;
    }
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      const payload = JSON.parse(body || "{}");
      const user = String(payload?.messages?.find((message) => message.role === "user")?.content || "");
      prompts.push(user);
      const document = {
        findings: [{
          id: "FN-01",
          severity: "high",
          category: "security",
          title: "Hardcoded cloud access key in source",
          impact: "The embedded key can be reused by anyone with the source.",
          recommendation: "Rotate the key and move it to a secret manager.",
          effort: "S",
          owner: "app.js",
          verification: "Remove the key and rotate it.",
          confidence: "high",
          status: "confirmed",
          evidence: [{ path: "app.js", line_start: 1, line_end: 1, excerpt: `const key = "${rawAwsKey}";`, claim: "The literal is embedded in source." }],
        }],
        summary: {
          release_recommendation: "no-go",
          title: "Mock raw review",
          subtitle: "Mock",
          bottom_line: "Rotate the key.",
          narrative: "The mock model returned a finding citing the raw key.",
          top_actions: ["Rotate the key."],
        },
      };
      const content = JSON.stringify(document);
      res.writeHead(200, { "Content-Type": "application/x-ndjson" });
      res.write(`${JSON.stringify({ message: { content }, done: false })}\n`);
      res.end(`${JSON.stringify({ done: true, prompt_eval_count: 100, eval_count: 50 })}\n`);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const index = await secretIndexFor();
    const document = await analyzeRepository({
      repo,
      aiRepo: repo,
      secretIndex: index,
      aiAccess: { allowSecrets: true },
      context: {
        app_name: "Raw Mock",
        stack: "Node.js",
        stats: { files_scanned: 1, loc: 2 },
        files: [{ path: "app.js" }],
        project: "Raw Mock",
      },
      reviewDir,
      enrich: false,
      requestedReviewMode: "ai",
      limits: { ai: "single-pass", llmTimeoutMs: 15000, llmMaxFiles: 10, llmMaxBytes: 100000, dispositionMaxFindings: 0, enrichRepair: false, enrichRepairMax: 0 },
      llm: { provider: "ollama", providerKey: "ollama", baseUrl: `http://127.0.0.1:${port}`, model: "mock", label: "Mock" },
      onEvent: () => {},
    });
    assert.ok(prompts.length >= 1);
    assert.equal(prompts.some((prompt) => prompt.includes(rawAwsKey)), true);
    const serialized = JSON.stringify(document);
    assert.equal(serialized.includes(rawAwsKey), false);
    assert.ok(document.findings.some((finding) => /Hardcoded cloud access key/.test(finding.title)));
  } finally {
    server.close();
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(reviewDir, { recursive: true, force: true });
  }
});

test("agent and disposition prompts include raw secrets only when raw access is enabled", async () => {
  const { agentPrompt } = await import("../src/review/agent.js");
  const { buildDispositionPrompt } = await import("../src/review/opencode.js");
  const { rawSecretIndex } = await import("../src/secrets/firewall.js");
  const index = await secretIndexFor();
  const rawIndex = rawSecretIndex(index);
  const credentialBlock = "REVIEW CREDENTIALS (authorized for this review only):\n- credential:vault-1 | test password | value: \"ReviewSecret123!\"";
  const context = {
    project: "Mock",
    stack: "Node.js",
    stats: { files_scanned: 1, loc: 2 },
    files: [{ path: "app.js" }],
    review_context: null,
    apk: {
      package: "com.example.mock",
      dex: { files: 1, strings_scanned: 10, api_hits: {}, urls: [], secret_hits: [{ kind: "aws-access-key", path: "app.js", line: 1, value: rawAwsKey, preview: "AKIA************MPLE", confidence: "high" }] },
    },
  };
  const repo = tempDir("ai-access-agent-repo-");
  fs.writeFileSync(path.join(repo, "app.js"), `const key = "${rawAwsKey}";\n`);
  try {
    const rawPrompt = agentPrompt(context, repo, { type: "object", properties: { findings: { type: "array", items: { type: "object" } } } }, {
      aiSecretsAllowed: true,
      aiCredentialBlock: credentialBlock,
    }, rawIndex);
    assert.equal(rawPrompt.user.includes(rawAwsKey), true);
    assert.equal(rawPrompt.user.includes("ReviewSecret123!"), true);
    assert.equal(rawPrompt.system.includes("Raw secret values"), true);

    const redactedPrompt = agentPrompt(context, repo, { type: "object", properties: { findings: { type: "array", items: { type: "object" } } } }, {}, index);
    assert.equal(redactedPrompt.user.includes(rawAwsKey), false);

    const disposition = buildDispositionPrompt(context, [{
      id: "FN-01",
      severity: "high",
      category: "security",
      title: "Hardcoded key",
      impact: "Key reuse.",
      recommendation: "Rotate it.",
      status: "needs_validation",
      confidence: "high",
      evidence: [{ path: "app.js", line_start: 1, line_end: 1, excerpt: `const key = "${rawAwsKey}";`, claim: "Key present." }],
    }], rawIndex, { tools: false, allowSecrets: true, credentialBlock });
    assert.equal(disposition.includes(rawAwsKey), true);
    assert.equal(disposition.includes("ReviewSecret123!"), true);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("project AI credential/secret access setting persists and defaults to false", async () => {
  const accounts = await import("../src/accounts.js");
  const user = accounts.createUser({
    name: "Project Owner",
    email: `owner-${Date.now()}@example.test`,
    password: "Correct horse battery staple 123!",
  });
  const project = accounts.createProject({ name: "AI Access Test", ownerId: user.id });
  assert.equal(Boolean(project.allow_ai_credentials_and_secrets), false);
  const enabled = accounts.updateProjectSettings(project.id, { allowAiCredentialsAndSecrets: true });
  assert.equal(enabled.allow_ai_credentials_and_secrets, true);
  const disabled = accounts.updateProjectSettings(project.id, { allowAiCredentialsAndSecrets: false });
  assert.equal(disabled.allow_ai_credentials_and_secrets, false);
});

test("final evidence repair fills missing artifact excerpts so validation cannot fail on an empty string", async () => {
  const { repairEvidencePaths } = await import("../src/review/runner.js");
  const dir = tempDir("ai-access-repair-");
  const file = path.join(dir, "findings.json");
  fs.writeFileSync(file, JSON.stringify({
    findings: [{
      id: "FN-01",
      title: "Restored live finding",
      evidence: [{ path: "missing/live-evidence.java", line_start: 1, line_end: 1, excerpt: "", claim: "" }],
    }],
  }));
  try {
    const changed = repairEvidencePaths(file, dir);
    assert.ok(changed >= 1);
    const evidence = JSON.parse(fs.readFileSync(file, "utf8")).findings[0].evidence[0];
    assert.ok(evidence.excerpt.trim().length > 0);
    assert.ok(evidence.claim.trim().length > 0);
    assert.equal(evidence.artifact, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("browser, Android, and attack-path execution resolve credential markers in memory", async () => {
  const { buildBrowserPoC } = await import("../src/dynamic/browser-runner.js");
  const { buildAndroidPoC } = await import("../src/dynamic/android-runner.js");
  const { executeHttpStep } = await import("../src/review/attack-paths.js");
  const { CREDENTIAL_VALUES } = await import("../src/dynamic/credential-markers.js");
  const variables = { [CREDENTIAL_VALUES]: { "credential:vault-1": "ReviewSecret123!" } };

  const browser = buildBrowserPoC({
    title: "Browser login with stored credential",
    proof_of_concept: {
      type: "browser",
      title: "Browser login",
      safety: "read_only",
      request: {
        steps: [
          { action: "goto", path: "/login" },
          { action: "fill", selector: "#password", value: "credential:vault-1" },
        ],
      },
    },
  }, { target: { origin: "https://example.test", basePath: "" }, variables });
  assert.equal(browser.skip, undefined);
  assert.equal(browser.steps[1].value, "ReviewSecret123!");

  const android = buildAndroidPoC({
    title: "Launch with stored API key",
    impact: "The activity accepts an extra.",
    proof_of_concept: {
      type: "adb",
      title: "Launch",
      status: "ready_for_manual_validation",
      safety: "read_only",
      request: {
        commands: [{ argv: ["shell", "am", "start", "-n", "com.example.app/.MainActivity", "--es", "api_key", "credential:vault-1"] }],
      },
    },
  }, { allowStateChanging: false, variables });
  assert.equal(android.skip, undefined);
  assert.equal(android.commands.some((command) => (command.argv || []).includes("ReviewSecret123!")), true);

  let seenHeader = null;
  const server = http.createServer((req, res) => {
    seenHeader = req.headers.authorization || null;
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const events = [];
    const result = await executeHttpStep({
      kind: "http",
      target: `http://127.0.0.1:${port}/admin`,
      action: "Request admin endpoint with stored API key",
      method: "GET",
      safety: "read_only",
      headers: { Authorization: "Bearer credential:vault-1" },
    }, {
      variables,
      session: { authorization: null, credentials: [], cookies: [], requests: [] },
      previousSteps: [],
      onEvent: (event) => events.push(event),
    });
    assert.equal(seenHeader, "Bearer ReviewSecret123!");
    assert.equal(result.status, "succeeded");
    assert.equal(events.some((event) => String(event.message || "").includes("ReviewSecret123!")), false);
    assert.equal(JSON.stringify(result).includes("ReviewSecret123!"), false);
  } finally {
    server.close();
  }
});

test("agent get_credential tool returns only supplied review credentials", async () => {
  const { executeTool } = await import("../src/review/agent.js");
  const rawIndex = await secretIndexFor();
  const credentials = [{ id: "vault-1", kind: "password", label: "test account", username: "alice", value: "ReviewSecret123!" }];
  const found = executeTool(tempDir("ai-tool-"), "get_credential", { id: "credential:vault-1" }, rawIndex, credentials);
  assert.equal(found.ok, true);
  assert.equal(found.value, "ReviewSecret123!");
  const missing = executeTool(tempDir("ai-tool-"), "get_credential", { id: "credential:not-present" }, rawIndex, credentials);
  assert.equal(missing.ok, false);
});

test("disabling AI secret access during a review stops further chunked model calls", async () => {
  const { analyzeRepository } = await import("../src/review/analyze.js");
  const repo = tempDir("ai-access-revoke-repo-");
  const reviewDir = tempDir("ai-access-revoke-review-");
  for (let index = 1; index <= 4; index += 1) {
    fs.writeFileSync(path.join(repo, `file-${index}.js`), `export const value${index} = "file${index}";\n`);
  }
  let allowed = true;
  const requests = [];
  const server = http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/api/chat") {
      res.writeHead(404);
      res.end();
      return;
    }
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      const payload = JSON.parse(body || "{}");
      const user = String(payload?.messages?.find((message) => message.role === "user")?.content || "");
      requests.push(user);
      allowed = false;
      const files = [...user.matchAll(/### FILE: ([^\n]+)/g)].map((match) => match[1].trim());
      const findings = files.map((filePath) => ({
        severity: "high",
        category: "security",
        title: `Issue in ${filePath}`,
        impact: `Issue in ${filePath}.`,
        recommendation: "Fix it.",
        effort: "S",
        owner: "app.js",
        verification: "Retest.",
        confidence: "high",
        status: "needs_validation",
        evidence: [{ path: filePath, line_start: 1, line_end: 1, excerpt: `export const value${filePath.match(/file-(\d+)/)?.[1]} = "file${filePath.match(/file-(\d+)/)?.[1]}";`, claim: "Source." }],
      }));
      const content = JSON.stringify({ findings });
      res.writeHead(200, { "Content-Type": "application/x-ndjson" });
      res.write(`${JSON.stringify({ message: { content }, done: false })}\n`);
      res.end(`${JSON.stringify({ done: true, prompt_eval_count: 10, eval_count: 5 })}\n`);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const events = [];
    const document = await analyzeRepository({
      repo,
      aiRepo: repo,
      aiAccess: { allowSecrets: true, canUseSecrets: () => allowed },
      context: {
        app_name: "Revoke Mock",
        stack: "Node.js",
        stats: { files_scanned: 4, loc: 4 },
        files: [{ path: "file-1.js" }],
        project: "Revoke Mock",
      },
      reviewDir,
      enrich: false,
      requestedReviewMode: "ai",
      limits: { ai: "single-pass", llmTimeoutMs: 15000, llmMaxFiles: 10, llmMaxBytes: 100000, llmChunkFiles: 2, llmChunkBytes: 100000, dispositionMaxFindings: 0, enrichRepair: false, enrichRepairMax: 0 },
      llm: { provider: "ollama", providerKey: "ollama", baseUrl: `http://127.0.0.1:${port}`, model: "mock", label: "Mock" },
      onEvent: (event) => events.push(event),
    });
    assert.equal(requests.length, 1);
    assert.ok(events.some((event) => /AI secret access was disabled/.test(event.message || "")));
    assert.ok(Array.isArray(document.findings));
  } finally {
    server.close();
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(reviewDir, { recursive: true, force: true });
  }
});
