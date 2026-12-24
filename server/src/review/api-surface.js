import fs from "node:fs";
import path from "node:path";
import { parse as parseYaml } from "yaml";

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt", "vendor",
  "target", ".venv", "venv", "__pycache__", ".review", ".review-evidence", "_decompiled",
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

function read(file, max = 4 * 1024 * 1024) {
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

function finding({ repo, file, line, excerpt, ruleId, severity, title, impact, recommendation, confidence = "medium" }) {
  return {
    rule_id: ruleId,
    severity,
    category: "security",
    title,
    impact,
    evidence: [{
      path: relative(repo, file),
      line_start: line,
      line_end: line,
      excerpt,
      claim: "The API surface or server configuration was inspected directly.",
    }],
    recommendation,
    effort: "M",
    owner: "Backend",
    verification: "Re-run the check after the API or server configuration change and verify the behavior at runtime.",
    confidence,
    status: "needs_validation",
  };
}

function isOpenApiFile(file) {
  return /^(?:openapi|swagger)(?:[.-][^/]*)?\.(?:json|ya?ml)$/i.test(path.basename(file));
}

function openApiFindings(repo, file, text) {
  let spec;
  try {
    spec = path.extname(file).toLowerCase() === ".json" ? JSON.parse(text) : parseYaml(text);
  } catch {
    return [];
  }
  if (!spec || typeof spec !== "object" || (!spec.openapi && !spec.swagger)) return [];
  const findings = [];

  for (const server of spec.servers || []) {
    if (server?.url && /^http:\/\//i.test(server.url)) {
      findings.push(finding({
        repo, file, line: lineAt(text, new RegExp(server.url.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).line,
        excerpt: `servers: ${server.url}`, ruleId: "det.api.openapi_http_server", severity: "high",
        title: "OpenAPI server uses plain HTTP",
        impact: "The published API base URL is HTTP. Clients that follow the specification send credentials and data without transport encryption.",
        recommendation: "Change the server URL to HTTPS and redirect HTTP at the edge.",
      }));
    }
  }

  const securitySchemes = spec.components?.securitySchemes || spec.securityDefinitions || {};
  for (const [name, scheme] of Object.entries(securitySchemes)) {
    if (scheme?.type === "apiKey" && scheme?.in === "query") {
      findings.push(finding({
        repo, file, line: lineAt(text, new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).line,
        excerpt: `${name}: apiKey in query`, ruleId: "det.api.openapi_query_key", severity: "medium",
        title: `API key ${name} is accepted in the query string`,
        impact: "Query-string credentials are recorded in access logs, proxies, browser history, and referrer headers.",
        recommendation: "Move the API key to an Authorization header and reject query-string credentials.",
      }));
    }
  }

  const globalSecurity = spec.security;
  const paths = spec.paths && typeof spec.paths === "object" ? spec.paths : {};
  for (const [routePath, methods] of Object.entries(paths)) {
    if (!methods || typeof methods !== "object") continue;
    for (const method of ["get", "post", "put", "patch", "delete", "options", "head"]) {
      const operation = methods[method];
      if (!operation || typeof operation !== "object") continue;
      const operationSecurity = operation.security;
      const effectiveSecurity = operationSecurity === undefined ? globalSecurity : operationSecurity;
      const unauthenticated = Array.isArray(effectiveSecurity) && effectiveSecurity.length === 0;
      const missing = effectiveSecurity === undefined || effectiveSecurity === null;
      if (unauthenticated || missing) {
        const severity = method === "get" ? "medium" : "high";
        findings.push(finding({
          repo, file, line: lineAt(text, new RegExp(`${method}:`)).line,
          excerpt: `${method.toUpperCase()} ${routePath}`, ruleId: "det.api.openapi_unauthenticated", severity,
          title: `OpenAPI operation has no security requirement: ${method.toUpperCase()} ${routePath}`,
          impact: `The specification declares ${method.toUpperCase()} ${routePath} without a security requirement. If the implementation follows the spec, the operation is anonymous or protected only by an undocumented control.`,
          recommendation: "Add a security requirement at the operation or document level, or explicitly mark the operation as public with a documented reason.",
        }));
      }
      const bodySchema = operation.requestBody?.content?.["application/json"]?.schema;
      if (bodySchema?.additionalProperties === true) {
        findings.push(finding({
          repo, file, line: lineAt(text, new RegExp(`${method}:`)).line,
          excerpt: `${method.toUpperCase()} ${routePath} additionalProperties: true`, ruleId: "det.api.openapi_mass_assignment", severity: "medium",
          title: `OpenAPI request body allows arbitrary properties: ${method.toUpperCase()} ${routePath}`,
          impact: "additionalProperties: true accepts fields the handler may not expect. A framework that binds the body to a model can mass-assign privileged fields.",
          recommendation: "Set additionalProperties: false and declare the allowed fields explicitly.",
        }));
      }
    }
  }
  return findings;
}

function graphqlFindings(repo, file, text) {
  if (!/\.(?:graphql|gql)$/i.test(file)) return [];
  const findings = [];
  const mutationBlock = text.match(/type\s+Mutation\s*\{([\s\S]*?)\}/);
  if (mutationBlock) {
    const fields = [...mutationBlock[1].matchAll(/^\s*([A-Za-z_][\w]*)\s*(?:\([^)]*\))?\s*:\s*[^\n]+$/gm)];
    const authDirective = /@(?:auth|authenticated|hasRole|requiresAuth|isAuthenticated)/i;
    const blockHasAuth = authDirective.test(mutationBlock[1]);
    if (fields.length && !blockHasAuth) {
      findings.push(finding({
        repo, file, line: lineAt(text, /type\s+Mutation/i).line,
        excerpt: `type Mutation { ${fields.slice(0, 5).map((field) => field[1]).join(", ")} }`,
        ruleId: "det.api.graphql_mutation_auth", severity: "medium",
        title: "GraphQL mutations have no visible authorization directive",
        impact: "The schema does not declare an authorization directive on any mutation. If resolver-level checks are missing, any caller can invoke state-changing operations.",
        recommendation: "Apply an authorization directive to every mutation or enforce authorization in a resolver middleware and test it per mutation.",
        confidence: "low",
      }));
    }
  }
  return findings;
}

function codeFindings(repo, file, text) {
  const findings = [];
  const ext = path.extname(file).toLowerCase();
  if (![".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go"].includes(ext)) return findings;

  if (/introspection\s*:\s*true/i.test(text)) {
    findings.push(finding({
      repo, file, line: lineAt(text, /introspection\s*:\s*true/i).line,
      excerpt: "introspection: true", ruleId: "det.api.graphql_introspection", severity: "medium",
      title: "GraphQL introspection is enabled in production code",
      impact: "Introspection exposes the full schema, types, fields, and mutations to unauthenticated callers and simplifies attack planning.",
      recommendation: "Disable introspection outside development, or require authentication for the introspection query.",
    }));
  }

  if (/\bnew\s+WebSocketServer\s*\(|\bnew\s+Server\s*\(\s*\{[^}]*\bws\b|socket\.io|from\s+["']ws["']/i.test(text)) {
    const hasOrigin = /verifyClient|allowRequest|origin\s*[:=]|origin\s*\(|checkOrigin|allowedOrigins/i.test(text);
    const hasAuth = /authorization|bearer|token|jwt|session|authenticate|auth\s*\(/i.test(text);
    const hasLimit = /maxPayload|maxHttpBufferSize|max_message_size|maxMessageSize/i.test(text);
    const line = lineAt(text, /WebSocketServer|new\s+Server|socket\.io|from\s+["']ws["']/i).line;
    if (!hasOrigin) {
      findings.push(finding({
        repo, file, line, excerpt: "WebSocket server without origin validation", ruleId: "det.api.websocket_origin", severity: "high",
        title: "WebSocket server has no visible origin validation",
        impact: "A browser page on any origin can open a WebSocket to this server and ride the user's ambient cookies unless the server validates Origin.",
        recommendation: "Validate the Origin header against an allowlist during the upgrade and reject cross-origin connections.",
      }));
    }
    if (!hasAuth) {
      findings.push(finding({
        repo, file, line, excerpt: "WebSocket server without visible authentication", ruleId: "det.api.websocket_auth", severity: "medium",
        title: "WebSocket server has no visible authentication",
        impact: "The connection handler does not show an authentication check. Any client that reaches the endpoint can subscribe to events or send messages.",
        recommendation: "Authenticate the upgrade request and authorize each channel or message.",
      }));
    }
    if (!hasLimit) {
      findings.push(finding({
        repo, file, line, excerpt: "WebSocket server without a message size limit", ruleId: "det.api.websocket_limit", severity: "low",
        title: "WebSocket server has no message size limit",
        impact: "An unauthenticated or authenticated client can send very large frames and exhaust memory.",
        recommendation: "Set maxPayload or maxHttpBufferSize and enforce per-connection rate limits.",
      }));
    }
  }

  if (/grpc\.NewServer\s*\(\s*\)/.test(text) && !/grpc\.Creds\s*\(/.test(text)) {
    findings.push(finding({
      repo, file, line: lineAt(text, /grpc\.NewServer\s*\(\s*\)/).line,
      excerpt: "grpc.NewServer() without grpc.Creds", ruleId: "det.api.grpc_plaintext", severity: "high",
      title: "gRPC server is created without transport credentials",
      impact: "A gRPC server without grpc.Creds accepts plaintext HTTP/2. Credentials and messages are exposed to anyone on the network path.",
      recommendation: "Pass grpc.Creds with a TLS configuration, or terminate TLS at a trusted proxy and disable direct plaintext access.",
    }));
  }
  if (/insecure\.NewCredentials\s*\(\s*\)/.test(text)) {
    findings.push(finding({
      repo, file, line: lineAt(text, /insecure\.NewCredentials\s*\(\s*\)/).line,
      excerpt: "insecure.NewCredentials()", ruleId: "det.api.grpc_insecure", severity: "high",
      title: "gRPC client uses insecure credentials",
      impact: "The client sends plaintext gRPC traffic and does not authenticate the server.",
      recommendation: "Use credentials.NewTLS with a verified certificate chain.",
    }));
  }
  if (/reflection\.Register\s*\(/.test(text)) {
    findings.push(finding({
      repo, file, line: lineAt(text, /reflection\.Register\s*\(/).line,
      excerpt: "reflection.Register(...)", ruleId: "det.api.grpc_reflection", severity: "medium",
      title: "gRPC reflection is registered",
      impact: "Reflection exposes every service, method, and message schema to any client that can reach the server.",
      recommendation: "Disable reflection in production or require authentication for the reflection service.",
    }));
  }
  return findings;
}

export function apiSurfaceFindings(repo) {
  if (!repo) return [];
  const findings = [];
  for (const file of walk(repo)) {
    const text = read(file);
    if (!text) continue;
    if (isOpenApiFile(file)) {
      findings.push(...openApiFindings(repo, file, text));
      continue;
    }
    if (/\.(?:graphql|gql)$/i.test(file)) {
      findings.push(...graphqlFindings(repo, file, text));
      continue;
    }
    findings.push(...codeFindings(repo, file, text));
  }
  return findings;
}
