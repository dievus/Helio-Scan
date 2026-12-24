import fs from "node:fs";
import path from "node:path";
import { parse as babelParse } from "@babel/parser";

// First-party route/middleware analysis for Express-style applications.
//
// Opengrep answers "does this line look dangerous?". This module answers a
// different question: "for this route, what middleware actually runs before
// the handler, and does the handler touch a sensitive sink?" It builds the
// app -> router -> route chain across files so a global limiter or auth guard
// is credited even when it is declared outside the route file.
//
// The analysis is intentionally conservative: findings are
// needs_validation candidates with the exact middleware chain as evidence.

const CODE_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"]);
const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt",
  "vendor", "target", "__pycache__", ".venv", "venv", ".cache",
  "test", "tests", "__tests__", "spec", "specs", "fixtures", "test-data",
]);

const RATE_NAME = /rate.?limit|limiter|throttle|slow.?down/i;
const AUTH_NAME = /require.?auth|require.?admin|require.?org|require.?super|require.?any|authenticate|isAuthenticated|passport|authorize|capability|orgContext|session|blockMustChangePassword|blockIncompleteMfa|auth/i;
const OWNERSHIP_NAME = /owner|ownership|tenant|account.?id|org.?id|user.?id|project.?id|workspace.?id|canAccess|accessible|accessibleReview|canViewReview|canAccessSession|canManageReview|assertOwner|checkOwnership|belongsTo|scopeTo|orgManager|superAdmin|admins\.manage|req\.user\.(?:id|sub)|ctx\.user\.(?:id|sub)/i;
const PATH_ALLOWLIST = /(?:ALLOWED|allowlist|whitelist|basename|resolveDocPath|isAllowed|safeName|sanitize.*(?:name|file|path))/i;
const CSRF_NAME = /csrf|csurf/i;
const MASS_ASSIGNMENT = /\breq\.body\.(?:role|isAdmin|is_admin|ownerId|owner_id|accountId|account_id|tenantId|tenant_id|userId|user_id|permissions|scopes)\b|\brequest\.body\.(?:role|isAdmin|ownerId|accountId|tenantId|userId|permissions)\b/i;
const MASS_ASSIGNMENT_GUARD = /\b(?:allowlist|whitelist|pick|only|sanitize|schema\.validate|zod|joi|celebrate|assertDelegableRole|roleRow|isPublicId|resolveByUuid|getRoleBy)\b/i;
const VALIDATION_NAME = /validate|celebrate|joi|zod|express-validator|body\(|query\(|param\(/i;

const SENSITIVE_FILE = /fs\.|readFile|writeFile|appendFile|sendFile|createReadStream|createWriteStream|readFileSync|writeFileSync|unlink|rmSync|mkdir|rename|readdir|statSync|openSync|copyFile|readFileSync/i;
const SENSITIVE_DB = /\.query\s*\(|sequelize|prisma|knex|mongoose|\bdb\s*\./i;
const STATE_CHANGING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function walk(root) {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < 20000) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) stack.push(full);
      } else if (entry.isFile()
        && CODE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())
        && !/\.(?:test|spec)\.[^.]+$/i.test(entry.name)) {
        files.push(full);
      }
    }
  }
  return files;
}

function readCall(text, openIndex) {
  let depth = 0;
  let quote = null;
  let escaped = false;
  for (let index = openIndex; index < text.length; index += 1) {
    const char = text[index];
    if (char === "/" && text[index + 1] === "/") {
      const end = text.indexOf("\n", index);
      index = end < 0 ? text.length : end;
      continue;
    }
    if (char === "/" && text[index + 1] === "*") {
      const end = text.indexOf("*/", index + 2);
      index = end < 0 ? text.length : end + 1;
      continue;
    }
    if (quote) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'" || char === "`") { quote = char; continue; }
    if (char === "(") depth += 1;
    else if (char === ")") {
      depth -= 1;
      if (depth === 0) return { args: text.slice(openIndex + 1, index), end: index + 1 };
    }
  }
  return { args: text.slice(openIndex + 1), end: text.length };
}

function splitArgs(args) {
  const parts = [];
  let depth = 0;
  let quote = null;
  let escaped = false;
  let start = 0;
  for (let index = 0; index < args.length; index += 1) {
    const char = args[index];
    if (char === "/" && args[index + 1] === "/") {
      const end = args.indexOf("\n", index);
      index = end < 0 ? args.length : end;
      continue;
    }
    if (char === "/" && args[index + 1] === "*") {
      const end = args.indexOf("*/", index + 2);
      index = end < 0 ? args.length : end + 1;
      continue;
    }
    if (quote) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'" || char === "`") { quote = char; continue; }
    if (char === "(" || char === "[" || char === "{") depth += 1;
    else if (char === ")" || char === "]" || char === "}") depth -= 1;
    else if (char === "," && depth === 0) {
      parts.push(args.slice(start, index).trim());
      start = index + 1;
    }
  }
  const tail = args.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function firstString(value) {
  const match = String(value || "").match(/^\s*(['"`])([\s\S]*?)\1/);
  return match ? match[2] : null;
}

function controlNames(items) {
  const text = items.join(" ");
  return {
    rate: RATE_NAME.test(text),
    auth: AUTH_NAME.test(text),
    ownership: OWNERSHIP_NAME.test(text),
    csrf: CSRF_NAME.test(text),
    validation: VALIDATION_NAME.test(text),
  };
}

function routeCalls(text, routers) {
  const calls = [];
  const re = /\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all|use)\s*\(/g;
  let match;
  while ((match = re.exec(text))) {
    if (!routers.has(match[1]) && !["app", "server", "router"].includes(match[1])) continue;
    const open = text.indexOf("(", match.index);
    const { args, end } = readCall(text, open);
    const line = text.slice(0, match.index).split("\n").length;
    calls.push({ object: match[1], method: match[2].toUpperCase(), args, line, index: match.index });
    re.lastIndex = end;
  }
  return calls;
}

function astRouteCalls(text, routers) {
  let ast;
  try {
    ast = babelParse(text, {
      sourceType: "unambiguous",
      errorRecovery: true,
      plugins: ["jsx", "typescript", "classProperties", "decorators-legacy"],
    });
  } catch {
    return null;
  }
  const calls = [];
  const visit = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (node.type === "CallExpression"
      && node.callee?.type === "MemberExpression"
      && !node.callee.computed
      && node.callee.property?.name
      && node.callee.object?.type === "Identifier") {
      const method = node.callee.property.name;
      if (/^(get|post|put|patch|delete|all|use)$/.test(method)
        && (routers.has(node.callee.object.name) || ["app", "server", "router"].includes(node.callee.object.name))) {
        const argList = node.arguments.map((argument) => text.slice(argument.start, argument.end));
        calls.push({
          object: node.callee.object.name,
          method: method.toUpperCase(),
          args: argList.join(", "),
          argList,
          line: node.loc?.start?.line || 1,
          index: node.start,
        });
      }
    }
    for (const key of Object.keys(node)) {
      if (["loc", "start", "end", "leadingComments", "trailingComments", "innerComments"].includes(key)) continue;
      visit(node[key]);
    }
  };
  visit(ast);
  return calls.sort((left, right) => left.index - right.index);
}

function routerNames(text) {
  const names = new Set(["router", "app", "server"]);
  const re = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express\s*\.\s*)?(?:Router|router|express)\s*\(/g;
  let match;
  while ((match = re.exec(text))) names.add(match[1]);
  return names;
}

function importsFor(text) {
  const map = new Map();
  const patterns = [
    /import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["']/g,
    /import\s+([A-Za-z_$][\w$]*)\s+from\s*["']([^"']+)["']/g,
    /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*["']([^"']+)["']\s*\)/g,
    /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*["']([^"']+)["']\s*\)/g,
  ];
  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(text))) {
      const names = match[1].split(",").map((item) => item.trim().split(/\s+as\s+/)[0].trim()).filter(Boolean);
      for (const name of names) map.set(name, match[2]);
    }
  }
  return map;
}

function resolveImport(fromFile, specifier) {
  if (!specifier.startsWith(".")) return null;
  const base = path.resolve(path.dirname(fromFile), specifier);
  const candidates = [base, `${base}.js`, `${base}.mjs`, `${base}.cjs`, `${base}.ts`, `${base}.jsx`, `${base}.tsx`, path.join(base, "index.js")];
  return candidates.find((candidate) => fs.existsSync(candidate)) || null;
}

function callFactoryName(args) {
  const match = String(args || "").match(/\b([A-Za-z_$][\w$]*)\s*\(/);
  return match ? match[1] : null;
}

function requiredSpecifier(args) {
  const value = String(args || "").trim();
  const match = value.match(/^require\(\s*["']([^"']+)["']\s*\)$/);
  return match ? match[1] : null;
}

export function routeControlFindings({ repo, maxRoutes = 500 } = {}) {
  const findings = [];
  const observations = [];
  const rateLimitedRoutes = [];
  if (!repo || !fs.existsSync(repo)) {
    return { summary: { routes: 0, findings: 0, note: "Source workspace is unavailable." }, findings, observations };
  }
  const files = walk(repo);
  const parsed = [];
  const globalMiddleware = [];
  const mounts = new Map(); // factory file -> [{ prefix, middleware }]

  for (const file of files) {
    let text;
    try { text = fs.readFileSync(file, "utf8"); } catch { continue; }
    if (!text || text.length > 2 * 1024 * 1024) continue;
    const lines = text.split(/\r?\n/);
    if (lines.length > 0 && lines.reduce((sum, line) => sum + line.length, 0) / lines.length > 500) continue;
    const routers = routerNames(text);
    const calls = astRouteCalls(text, routers) || routeCalls(text, routers);
    const imports = importsFor(text);
    parsed.push({ file, text, calls, imports, routers });
  }

  // Global app.use("/prefix", ...middleware) guards and factory mounts.
  for (const entry of parsed) {
    for (const call of entry.calls) {
      if (call.method !== "USE" || !["app", "server"].includes(call.object)) continue;
      const args = call.argList || splitArgs(call.args);
      const prefix = firstString(args[0]);
      if (!prefix || !prefix.startsWith("/")) continue;
      const middleware = args.slice(1);
      const factory = middleware.map(callFactoryName).find((name) => (
        name
        && entry.imports.has(name)
        && !RATE_NAME.test(name)
        && !AUTH_NAME.test(name)
        && !CSRF_NAME.test(name)
        && !VALIDATION_NAME.test(name)
      ));
      if (factory) {
        const target = resolveImport(entry.file, entry.imports.get(factory));
        if (target) {
          const list = mounts.get(target) || [];
          list.push({ prefix, middleware });
          mounts.set(target, list);
        }
      } else {
        let mounted = false;
        for (const arg of middleware) {
          const specifier = requiredSpecifier(arg);
          const target = specifier ? resolveImport(entry.file, specifier) : null;
          if (!target) continue;
          const list = mounts.get(target) || [];
          list.push({ prefix, middleware });
          mounts.set(target, list);
          mounted = true;
        }
        if (!mounted) globalMiddleware.push({ prefix, middleware });
      }
    }
  }

  for (const entry of parsed) {
    const fileMounts = mounts.get(entry.file) || [];
    const fileMiddleware = [];
    for (const call of entry.calls) {
      if (call.method !== "USE") continue;
      const args = call.argList || splitArgs(call.args);
      if (args.length && !firstString(args[0])) fileMiddleware.push(...args);
    }
    for (const call of entry.calls) {
      if (call.method === "USE") continue;
      const args = call.argList || splitArgs(call.args);
      const routePath = firstString(args[0]);
      if (!routePath) continue;
      const mountPrefix = fileMounts[0]?.prefix || "";
      const fullPath = `${mountPrefix}${routePath.startsWith("/") ? routePath : `/${routePath}`}`;
      const routeMiddleware = args.slice(1, Math.max(1, args.length - 1));
      const handlerText = args.slice(1).join(",");
      const chain = [
        ...globalMiddleware.filter((item) => fullPath.startsWith(item.prefix)).flatMap((item) => item.middleware),
        ...fileMounts.flatMap((item) => item.middleware),
        ...fileMiddleware,
        ...routeMiddleware,
      ];
      const controls = controlNames(chain);
      const fileSensitive = SENSITIVE_FILE.test(handlerText);
      const dbSensitive = SENSITIVE_DB.test(handlerText);
      const stateChanging = STATE_CHANGING.has(call.method);
      const routeParams = [...routePath.matchAll(/:([A-Za-z_][\w]*)/g)].map((match) => match[1]);
      const objectRoute = routeParams.length > 0;
      const ownership = controls.ownership || OWNERSHIP_NAME.test(handlerText);
      const pathAllowlisted = PATH_ALLOWLIST.test(handlerText);
      const setupRoute = /(^|\/)setup(?:\/|$)/i.test(fullPath);
      const publicRoute = /(^|\/)(?:login|register|request-link|forgot-password|reset-password|set-password|health|ready|metrics)(?:\/|$)/i.test(fullPath);
      const tokenAuth = routeParams.includes("token") || /\/session\/:token(?:\/|$)/i.test(fullPath);
      const authenticated = controls.auth || setupRoute || publicRoute || tokenAuth;
      const rateSensitive = stateChanging || /auth|setup|login|password|register|token|evidence|upload|import|export/i.test(fullPath);
      const route = {
        file: path.relative(repo, entry.file).split(path.sep).join("/"),
        line: call.line,
        method: call.method,
        path: fullPath,
        middleware: chain.map((item) => String(item).slice(0, 80)),
        controls: { ...controls, ownership },
        params: routeParams,
        sensitive: { file: fileSensitive, database: dbSensitive, state_changing: stateChanging },
      };
      observations.push(route);
      if (MASS_ASSIGNMENT.test(handlerText) && !MASS_ASSIGNMENT_GUARD.test(handlerText)) {
        findings.push(routeFinding({
          key: `det.route.mass_assignment.${route.file}.${call.line}`,
          title: `Mass assignment of authorization fields: ${call.method} ${fullPath}`,
          severity: "high",
          impact: `The handler for ${call.method} ${fullPath} reads an authorization field (role, owner, tenant, user, permissions, or scopes) directly from the request body. A caller can change the field to escalate privileges or move the object to another owner.`,
          recommendation: "Allowlist writable fields and derive role, owner, tenant, and permissions from the authenticated session. Never bind the request body directly to a model that contains authorization fields.",
          wstg: ["WSTG-BUSL-01", "WSTG-ATHZ-01"],
          owasp: ["A01"],
          cwe: ["CWE-915"],
          route,
          handlerText,
        }));
      }
      if (objectRoute && (fileSensitive || dbSensitive) && !ownership && !pathAllowlisted) {
        findings.push(routeFinding({
          key: `det.route.idor.${route.file}.${call.line}`,
          title: `Object route lacks an ownership check: ${call.method} ${fullPath}`,
          severity: "high",
          impact: `The route ${call.method} ${fullPath} takes an object identifier but no ownership, tenant, or scope check is visible in the middleware chain or handler. A caller may be able to access or change another user's object by changing the identifier.`,
          recommendation: "Resolve the object through an ownership/tenant filter (for example where({ id, userId: req.user.id })) and return 404 when it is not found.",
          wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-04"],
          owasp: ["A01"],
          cwe: ["CWE-639"],
          route,
          handlerText,
        }));
      }
      if ((fileSensitive || dbSensitive) && !controls.rate && rateSensitive) {
        rateLimitedRoutes.push({ route, handlerText });
      }
      if ((fileSensitive || dbSensitive) && !authenticated) {
        findings.push(routeFinding({
          key: `det.route.auth.${route.file}.${call.line}`,
          title: `Sensitive route lacks authentication: ${call.method} ${fullPath}`,
          severity: "high",
          impact: `The route ${call.method} ${fullPath} performs a filesystem or database operation but no authentication middleware is visible in its app/router chain.`,
          recommendation: "Require authentication and authorization before the handler, and verify the check with an anonymous request.",
          wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02"],
          owasp: ["A01"],
          cwe: ["CWE-862"],
          route,
          handlerText,
        }));
      }
      if (findings.length >= 100 || observations.length >= maxRoutes) break;
    }
  }

  if (rateLimitedRoutes.length) {
    const sample = rateLimitedRoutes.slice(0, 12);
    const finding = routeFinding({
      key: "det.route.rate_limit",
      title: `Missing rate limiting on ${rateLimitedRoutes.length} sensitive route${rateLimitedRoutes.length === 1 ? "" : "s"}`,
      severity: "medium",
      impact: `${rateLimitedRoutes.length} sensitive route${rateLimitedRoutes.length === 1 ? " performs" : "s perform"} filesystem, database, authentication, or upload work but have no visible rate-limiting middleware. The routes include: ${sample.map(({ route }) => `${route.method} ${route.path}`).join(", ")}${rateLimitedRoutes.length > sample.length ? ", and others" : ""}. Apply a limiter at the app, router, or route level before exposing the service.`,
      recommendation: "Apply a rate limiter at the app, router, or route level and return 429 with Retry-After when the budget is exhausted. Verify the limit with repeated authentication and upload requests.",
      wstg: ["WSTG-BUSL-05", "WSTG-ATHN-03"],
      owasp: ["A04", "A05"],
      cwe: ["CWE-770"],
      route: sample[0].route,
      handlerText: sample[0].handlerText,
    });
    finding.evidence = sample.map(({ route, handlerText }) => ({
      path: route.file,
      line_start: route.line,
      line_end: route.line,
      excerpt: `${route.method} ${route.path}\nMiddleware: ${route.middleware.join(", ") || "(none)"}\n${String(handlerText || "").slice(0, 300)}`,
      claim: "This route performs sensitive work without a visible rate limiter.",
    }));
    findings.push(finding);
  }

  const summary = {
    routes: observations.length,
    findings: findings.length,
    covered: {
      rate_limit: observations.filter((route) => route.controls.rate).length,
      auth: observations.filter((route) => route.controls.auth).length,
      ownership: observations.filter((route) => route.controls.ownership).length,
      csrf: observations.filter((route) => route.controls.csrf).length,
      validation: observations.filter((route) => route.controls.validation).length,
    },
  };
  return { summary, findings, observations };
}

function routeFinding({ key, title, severity, impact, recommendation, wstg, owasp, cwe, route, handlerText }) {
  const excerpt = `${route.method} ${route.path}\nMiddleware: ${route.middleware.join(", ") || "(none)"}\n${String(handlerText || "").slice(0, 500)}`;
  return {
    id: null,
    key,
    title,
    severity,
    category: "security",
    impact,
    evidence: [{
      path: route.file,
      line_start: route.line,
      line_end: route.line,
      excerpt,
      claim: "The route/middleware chain was reconstructed from the source.",
    }],
    recommendation,
    effort: "S",
    owner: "Backend",
    verification: "The control is present in the actual middleware chain and verified with an anonymous or repeated request.",
    confidence: "medium",
    status: "needs_validation",
    source: "deterministic",
    wstg,
    owasp,
    cwe,
    rule_id: key.split(".").slice(0, 3).join("."),
  };
}
