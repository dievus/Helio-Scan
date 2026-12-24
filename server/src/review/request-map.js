import fs from "node:fs";
import path from "node:path";

import { parse as parseYaml } from "yaml";

import { walkFiles } from "../../../review-kit/scripts/lib.mjs";

// The request map is an inventory of first-party request surfaces and the
// values that move through them. It is deliberately conservative: an edge is
// only added when a source expression or a variable derived from it appears in
// a sink call. It is not a formal taint engine and never turns a graph edge
// into a confirmed vulnerability.

const MAX_FILES = 6000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_ROUTES = 500;
const MAX_INPUTS = 2000;
const MAX_SINKS = 1200;
const MAX_FLOWS = 2000;
const MAX_NODES = 2000;
const MAX_EDGES = 4000;

const SOURCE_EXTENSIONS = [
  ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
  ".py", ".java", ".kt", ".kts", ".php", ".go", ".rb", ".cs",
  ".swift", ".m", ".mm",
];

const SKIP_PATH = /(^|\/)(?:node_modules|vendor|dist|build|coverage|\.git|\.next|\.nuxt|target|out|bin|obj|__pycache__|\.venv|venv|test|tests|testing|unittest|unittests|spec|specs|fixtures|mocks)(\/|$)/i;
const SKIP_FILE = /(?:\.min\.|\.map$|\.lock$|package-lock|yarn\.lock|pnpm-lock|\.generated\.|\.d\.ts$|(?:^|\/)(?:test_[^/]+|[^/]+_test|[^/]+\.(?:test|spec))\.[A-Za-z0-9]+$)/i;

const ROUTE_METHOD = (value) => String(value || "GET").toUpperCase();

function readText(file) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return null;
    const text = fs.readFileSync(file, "utf8");
    if (!text || text.includes("\u0000")) return null;
    return text;
  } catch {
    return null;
  }
}

function lineAt(text, index) {
  return String(text || "").slice(0, Math.max(0, index)).split("\n").length;
}

function clean(value, max = 400) {
  return String(value ?? "").replace(/\s+/g, " ").trim().slice(0, max);
}

function relativePath(root, file) {
  return path.relative(root, file).split(path.sep).join("/");
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function idPart(value, max = 160) {
  return clean(value, max).replace(/[^A-Za-z0-9_.:@/()[\]{}-]+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "") || "item";
}

function matchDelimiter(text, start, open = "(", close = ")") {
  let depth = 0;
  let quote = null;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = start; index < text.length; index += 1) {
    const character = text[index];
    const next = text[index + 1];
    if (lineComment) {
      if (character === "\n") lineComment = false;
      continue;
    }
    if (blockComment) {
      if (character === "*" && next === "/") {
        blockComment = false;
        index += 1;
      }
      continue;
    }
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (character === "\\") {
        escaped = true;
      } else if (character === quote) {
        quote = null;
      }
      continue;
    }
    if (character === "/" && next === "/") {
      lineComment = true;
      index += 1;
      continue;
    }
    if (character === "/" && next === "*") {
      blockComment = true;
      index += 1;
      continue;
    }
    if (character === "'" || character === '"' || character === "`") {
      quote = character;
      continue;
    }
    if (character === open) depth += 1;
    else if (character === close) {
      depth -= 1;
      if (depth === 0) return index;
    }
  }
  return -1;
}

function methodBlock(text, start, { maxLines = 140 } = {}) {
  const brace = text.indexOf("{", start);
  if (brace >= 0 && brace - start < 2000) {
    const end = matchDelimiter(text, brace, "{", "}");
    if (end > brace) return text.slice(start, end + 1);
  }
  const lines = text.slice(start).split("\n").slice(0, maxLines);
  return lines.join("\n");
}

function pythonBlock(text, start, maxLines = 160) {
  const lines = text.slice(start).split("\n");
  const output = [];
  let decoratorLine = true;
  for (const line of lines.slice(0, maxLines)) {
    if (!decoratorLine && /^@/.test(line) && output.some((item) => /^\s*def\s+/.test(item))) break;
    output.push(line);
    if (/^\s*def\s+/.test(line)) decoratorLine = false;
    if (decoratorLine && !/^\s*@/.test(line) && line.trim()) decoratorLine = false;
  }
  return output.join("\n");
}

function routeRecord({ file, relative, line, method, path: routePath, framework, start, text, handlerText }) {
  return {
    id: `route:${ROUTE_METHOD(method)}:${routePath}`,
    method: ROUTE_METHOD(method),
    path: routePath.startsWith("/") ? routePath : `/${routePath}`,
    framework,
    file: relative,
    line,
    start,
    flowFile: relative,
    flowLine: line,
    text: String(text || ""),
    handler: handlerText || "",
  };
}

function extractRoutes(file, relative, text) {
  const routes = [];
  const seen = new Set();
  const add = (record) => {
    if (!record?.path || !record?.method) return;
    const key = `${record.method}\u0000${record.path}\u0000${record.file}\u0000${record.line}`;
    if (seen.has(key)) return;
    seen.add(key);
    routes.push(record);
  };

  // Express / Fastify / Koa-style calls.
  const jsCall = /\b(?:app|router|server|route|fastify|api|group)\s*\.\s*(get|post|put|patch|delete|options|head|all)\s*\(\s*(['"`])([^'"`]+)\2/g;
  for (const match of text.matchAll(jsCall)) {
    const open = text.indexOf("(", match.index);
    const close = open >= 0 ? matchDelimiter(text, open) : -1;
    const handlerText = close > open ? text.slice(open + 1, close) : text.slice(match.index, match.index + 1200);
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method: match[1], path: match[3],
      framework: "express", start: match.index, text, handlerText,
    }));
  }

  // Next.js file routes.
  if (/(?:^|\/)(?:pages|app)\/api\//i.test(relative) && /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(relative)) {
    const pathPart = relative
      .replace(/^.*\/(?:pages|app)\//i, "/")
      .replace(/\/route\.(?:js|jsx|ts|tsx|mjs|cjs)$/i, "")
      .replace(/\.(?:js|jsx|ts|tsx|mjs|cjs)$/i, "")
      .replace(/\[\.\.\.([^\]]+)\]/g, "*$1")
      .replace(/\[([^\]]+)\]/g, ":$1");
    const methods = [...text.matchAll(/export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b/g)].map((match) => match[1]);
    for (const method of methods.length ? methods : ["ANY"]) {
      add(routeRecord({
        file, relative, line: 1, method, path: pathPart || "/", framework: "next",
        start: 0, text, handlerText: text,
      }));
    }
  }

  // Flask / FastAPI decorators.
  const pyDecorator = /@(\w+)\.(route|get|post|put|patch|delete)\(\s*(['"])([^'"]+)\3([^)]*)\)/g;
  for (const match of text.matchAll(pyDecorator)) {
    const methods = match[2] === "route"
      ? [...match[5].matchAll(/['"]([A-Za-z]+)['"]/g)].map((item) => item[1]).filter((item) => /^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)$/i.test(item))
      : [match[2]];
    for (const method of methods.length ? methods : ["GET"]) {
      add(routeRecord({
        file, relative, line: lineAt(text, match.index), method, path: match[4],
        framework: /fastapi/i.test(relative) || /@\w+\.(get|post|put|patch|delete)/.test(match[0]) ? "fastapi" : "flask",
        start: match.index, text, handlerText: pythonBlock(text, match.index),
      }));
    }
  }

  // Django URL declarations.
  const django = /\b(?:path|re_path)\(\s*(['"])([^'"]+)\1/g;
  for (const match of text.matchAll(django)) {
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method: "ANY", path: match[2],
      framework: "django", start: match.index, text, handlerText: methodBlock(text, match.index, { maxLines: 100 }),
    }));
  }

  // Spring MVC / JAX-RS annotations.
  const spring = /@(Get|Post|Put|Patch|Delete)Mapping\s*\(\s*(?:value\s*=\s*)?(?:"([^"]+)"|path\s*=\s*"([^"]+)")/g;
  for (const match of text.matchAll(spring)) {
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method: match[1], path: match[2] || match[3],
      framework: "spring", start: match.index, text, handlerText: methodBlock(text, match.index),
    }));
  }
  const springAny = /@RequestMapping\s*\((?:[^)]*?)(?:value\s*=\s*)?(?:"([^"]+)"|path\s*=\s*"([^"]+)")[^)]*\)/g;
  for (const match of text.matchAll(springAny)) {
    const segment = match[0];
    const method = (segment.match(/RequestMethod\.(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)/i) || [])[1] || "ANY";
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method, path: match[1] || match[2],
      framework: "spring", start: match.index, text, handlerText: methodBlock(text, match.index),
    }));
  }
  const jax = /@Path\s*\(\s*"([^"]+)"\s*\)/g;
  for (const match of text.matchAll(jax)) {
    const window = text.slice(match.index, Math.min(text.length, match.index + 800));
    const method = (window.match(/@(GET|POST|PUT|PATCH|DELETE)\b/) || [])[1] || "ANY";
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method, path: match[1],
      framework: "jax-rs", start: match.index, text, handlerText: methodBlock(text, match.index),
    }));
  }

  // Laravel / Slim / PHP route calls.
  const php = /\b(?:Route::|\$app->|->)(get|post|put|patch|delete|any)\s*\(\s*(['"])([^'"]+)\2/g;
  for (const match of text.matchAll(php)) {
    const open = text.indexOf("(", match.index);
    const close = open >= 0 ? matchDelimiter(text, open) : -1;
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method: match[1] === "any" ? "ANY" : match[1],
      path: match[3], framework: "php", start: match.index, text,
      handlerText: close > open ? text.slice(open + 1, close) : text.slice(match.index, match.index + 1200),
    }));
  }

  // Gin / Echo / Fiber / net/http.
  const go = /\b(?:r|router|mux|app|g|e|s|m)\s*\.\s*(GET|POST|PUT|PATCH|DELETE|ANY|HandleFunc|Handle)\s*\(\s*"([^"]+)"/gi;
  for (const match of text.matchAll(go)) {
    const open = text.indexOf("(", match.index);
    const close = open >= 0 ? matchDelimiter(text, open) : -1;
    const rawMethod = match[1].toUpperCase();
    const method = rawMethod === "ANY" ? "ANY" : rawMethod === "HANDLEFUNC" ? "GET" : rawMethod === "HANDLE" ? "ANY" : rawMethod;
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method,
      path: match[2], framework: "go", start: match.index, text,
      handlerText: close > open ? text.slice(open + 1, close) : text.slice(match.index, match.index + 1200),
    }));
  }

  // Rails / Sinatra.
  const ruby = /^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]/gm;
  for (const match of text.matchAll(ruby)) {
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method: match[1], path: match[2],
      framework: "ruby", start: match.index, text,
      handlerText: text.slice(match.index, Math.min(text.length, match.index + 4000)),
    }));
  }

  // ASP.NET attributes and minimal APIs.
  const dotnet = /\[Http(Get|Post|Put|Patch|Delete)\s*(?:\(\s*"([^"]*)"\s*\))?\]/g;
  for (const match of text.matchAll(dotnet)) {
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method: match[1], path: match[2] || "/",
      framework: "aspnet", start: match.index, text, handlerText: methodBlock(text, match.index),
    }));
  }
  const minimal = /\b(?:app|routes|endpoints)\s*\.\s*Map(Get|Post|Put|Patch|Delete)\s*\(\s*"([^"]+)"/g;
  for (const match of text.matchAll(minimal)) {
    add(routeRecord({
      file, relative, line: lineAt(text, match.index), method: match[1], path: match[2],
      framework: "aspnet", start: match.index, text, handlerText: methodBlock(text, match.index),
    }));
  }

  return routes;
}

const SOURCE_PATTERNS = [
  { re: /\breq\.query\.([A-Za-z_$][\w$]*)/g, kind: "query" },
  { re: /\breq\.query\[['"]([^'"]+)['"]\]/g, kind: "query" },
  { re: /\breq\.params\.([A-Za-z_$][\w$]*)/g, kind: "path" },
  { re: /\breq\.params\[['"]([^'"]+)['"]\]/g, kind: "path" },
  { re: /\breq\.body\.([A-Za-z_$][\w$]*)/g, kind: "body" },
  { re: /\breq\.body\[['"]([^'"]+)['"]\]/g, kind: "body" },
  { re: /\breq\.headers\[['"]([^'"]+)['"]\]/g, kind: "header" },
  { re: /\breq\.headers\.([A-Za-z0-9_-]+)/g, kind: "header" },
  { re: /\breq\.(?:get|header)\(\s*['"]([^'"]+)['"]\s*\)/g, kind: "header" },
  { re: /\breq\.cookies\.([A-Za-z_$][\w$]*)/g, kind: "cookie" },
  { re: /\breq\.cookies\[['"]([^'"]+)['"]\]/g, kind: "cookie" },
  { re: /\brequest\.args\.get\(\s*['"]([^'"]+)['"]/g, kind: "query" },
  { re: /\brequest\.args\[['"]([^'"]+)['"]\]/g, kind: "query" },
  { re: /\brequest\.form\.get\(\s*['"]([^'"]+)['"]/g, kind: "body" },
  { re: /\brequest\.form\[['"]([^'"]+)['"]\]/g, kind: "body" },
  { re: /\brequest\.(?:json|get_json\(\))\.get\(\s*['"]([^'"]+)['"]/g, kind: "body" },
  { re: /\brequest\.(?:json|get_json\(\))\[['"]([^'"]+)['"]\]/g, kind: "body" },
  { re: /\brequest\.headers\.get\(\s*['"]([^'"]+)['"]/g, kind: "header" },
  { re: /\brequest\.headers\[['"]([^'"]+)['"]\]/g, kind: "header" },
  { re: /\brequest\.cookies\.get\(\s*['"]([^'"]+)['"]/g, kind: "cookie" },
  { re: /\brequest\.cookies\[['"]([^'"]+)['"]\]/g, kind: "cookie" },
  { re: /@RequestParam\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/g, kind: "query" },
  { re: /@PathVariable\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/g, kind: "path" },
  { re: /@RequestHeader\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/g, kind: "header" },
  { re: /@CookieValue\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/g, kind: "cookie" },
  { re: /\$_GET\[['"]([^'"]+)['"]\]/g, kind: "query" },
  { re: /\$_POST\[['"]([^'"]+)['"]\]/g, kind: "body" },
  { re: /\$_REQUEST\[['"]([^'"]+)['"]\]/g, kind: "body" },
  { re: /\$_COOKIE\[['"]([^'"]+)['"]\]/g, kind: "cookie" },
  { re: /\$_SERVER\[['"]HTTP_([A-Z0-9_]+)['"]\]/g, kind: "header", name: (value) => value.replace(/_/g, "-").toLowerCase() },
  { re: /\b\w+\.URL\.Query\(\)\.Get\(\s*"([^"]+)"/g, kind: "query" },
  { re: /\b\w+\.FormValue\(\s*"([^"]+)"/g, kind: "body" },
  { re: /\b\w+\.PostFormValue\(\s*"([^"]+)"/g, kind: "body" },
  { re: /\b\w+\.Header\.Get\(\s*"([^"]+)"/g, kind: "header" },
  { re: /\b\w+\.Cookie\(\s*"([^"]+)"/g, kind: "cookie" },
  { re: /\b(?:c|ctx|context)\.Query\(\s*"([^"]+)"/g, kind: "query" },
  { re: /\b(?:c|ctx|context)\.Param\(\s*"([^"]+)"/g, kind: "path" },
  { re: /\b(?:c|ctx|context)\.GetHeader\(\s*"([^"]+)"/g, kind: "header" },
  { re: /\b(?:c|ctx|context)\.Cookie\(\s*"([^"]+)"/g, kind: "cookie" },
  { re: /\b(?:c|ctx|context)\.(?:FormString|FormValue|FormInt|FormBool|FormStrings)\(\s*"([^"]+)"/g, kind: "body" },
  { re: /\b(?:c|ctx|context)\.PathParam\(\s*"([^"]+)"/g, kind: "path" },
  { re: /\b(?:c|ctx|context)\.Req\.FormValue\(\s*"([^"]+)"/g, kind: "body" },
  { re: /\b(?:c|ctx|context)\.Req\.PostFormValue\(\s*"([^"]+)"/g, kind: "body" },
  { re: /\b(?:c|ctx|context)\.Req\.Header\.Get\(\s*"([^"]+)"/g, kind: "header" },
  { re: /\b(?:c|ctx|context)\.Req\.URL\.Query\(\)\.Get\(\s*"([^"]+)"/g, kind: "query" },
  { re: /\bparams\[:([A-Za-z_][\w]*)\]/g, kind: "param" },
  { re: /\brequest\.headers\[['"]([^'"]+)['"]\]/g, kind: "header" },
  { re: /\bcookies\[:([A-Za-z_][\w]*)\]/g, kind: "cookie" },
  { re: /\bRequest\.Query\["?([A-Za-z0-9_]+)"?\]/g, kind: "query" },
  { re: /\bRequest\.Form\["?([A-Za-z0-9_]+)"?\]/g, kind: "body" },
  { re: /\bRequest\.Headers\["?([A-Za-z0-9_-]+)"?\]/g, kind: "header" },
  { re: /\bRequest\.Cookies\["?([A-Za-z0-9_]+)"?\]/g, kind: "cookie" },
  // Swift / Objective-C request surfaces.
  { re: /forHTTPHeaderField:\s*"([^"]+)"/g, kind: "header" },
  { re: /forHTTPHeaderField:@\s*"([^"]+)"/g, kind: "header" },
  { re: /HTTPCookie\([^)]*\.name:\s*"([^"]+)"/g, kind: "cookie" },
  { re: /NSHTTPCookie[^\n]*name:@\s*"([^"]+)"/g, kind: "cookie" },
  // Android Intent / URI request surfaces.
  { re: /\.getStringExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getIntExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getLongExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getBooleanExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getByteExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getCharExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getFloatExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getDoubleExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getCharSequenceExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getStringArrayExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getParcelableExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getSerializableExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getBundleExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getParcelableArrayListExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getCharSequenceArrayListExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getIntegerArrayListExtra\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getExtras\(\)\.get(?:String|Int|Long|Boolean|Parcelable|Serializable)?\(\s*"([^"]+)"/g, kind: "extra" },
  { re: /\.getQueryParameter\(\s*"([^"]+)"/g, kind: "query" },
  { re: /\.getQueryParameters\(\s*"([^"]+)"/g, kind: "query" },
  { re: /Uri\.parse\([^)]*\)\.getQueryParameter\(\s*"([^"]+)"/g, kind: "query" },
];

const FASTAPI_PARAM = /([A-Za-z_]\w*)\s*:\s*[^,=]+=\s*(Query|Header|Cookie|Path|Body|Form|File)\(/g;

const ANDROID_COMPONENT_KIND = {
  activities: "activity",
  services: "service",
  receivers: "receiver",
  providers: "provider",
};



function indexFunctions(files, repo) {
  const index = new Map();
  const add = (name, start, text, relative, python = false) => {
    if (!name || index.has(name)) return;
    index.set(name, {
      file: relative,
      line: lineAt(text, start),
      text: python ? pythonBlock(text, start) : methodBlock(text, start),
    });
  };
  for (const file of files) {
    const relative = relativePath(repo, file);
    if (SKIP_PATH.test(relative) || SKIP_FILE.test(relative)) continue;
    const text = readText(file);
    if (!text) continue;
    for (const match of text.matchAll(/(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g)) {
      add(match[1], match.index, text, relative);
    }
    for (const match of text.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/g)) {
      add(match[1], match.index, text, relative);
    }
    for (const match of text.matchAll(/\bfunc\s+([A-Za-z_]\w*)\s*\(/g)) {
      add(match[1], match.index, text, relative);
    }
    for (const match of text.matchAll(/^\s*def\s+([A-Za-z_]\w*)\s*\(/gm)) {
      add(match[1], match.index, text, relative, true);
    }
    for (const match of text.matchAll(/\bfunction\s+([A-Za-z_]\w*)\s*\(/g)) {
      add(match[1], match.index, text, relative);
    }
    for (const match of text.matchAll(/^\s*def\s+([A-Za-z_]\w*)/gm)) {
      add(match[1], match.index, text, relative);
    }
  }
  return index;
}

function resolveIndexedHandler(handlerText, index) {
  const candidate = String(handlerText || "");
  if (!candidate || /[{}]|=>/.test(candidate)) return null;
  const identifiers = [...candidate.matchAll(/\b([A-Za-z_$][\w$]*)\b/g)]
    .map((match) => match[1])
    .filter((name) => !/^(?:async|await|function|return|new|this|true|false|null|undefined|require|get|post|put|patch|delete)$/i.test(name));
  for (const name of identifiers.reverse()) {
    if (index.has(name)) return index.get(name);
  }
  return null;
}

function resolveHandlerText(text, handlerText) {
  const candidate = String(handlerText || "");
  if (!candidate || /[{}]|=>/.test(candidate)) return candidate;
  const identifiers = [...candidate.matchAll(/\b([A-Za-z_$][\w$]*)\b/g)]
    .map((match) => match[1])
    .filter((name) => !/^(?:async|await|function|return|new|this|true|false|null|undefined|require|get|post|put|patch|delete)$/i.test(name));
  for (const name of identifiers.reverse()) {
    const escaped = escapeRegExp(name);
    const patterns = [
      new RegExp(`(?:async\\s+)?function\\s+${escaped}\\s*\\(`),
      new RegExp(`(?:const|let|var)\\s+${escaped}\\s*=\\s*(?:async\\s*)?(?:\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>`),
      new RegExp(`\\bdef\\s+${escaped}\\s*\\(`),
      new RegExp(`\\bfunc\\s+${escaped}\\s*\\(`),
    ];
    for (const pattern of patterns) {
      const match = pattern.exec(text);
      if (!match) continue;
      return pattern.source.includes("def\\s")
        ? pythonBlock(text, match.index)
        : methodBlock(text, match.index);
    }
  }
  return candidate;
}

function extractSources(text) {
  const sources = [];
  const seen = new Set();
  const add = (kind, name, expression, index) => {
    const cleaned = clean(name, 120);
    if (!cleaned) return;
    const key = `${kind}:${cleaned}:${index}`;
    if (seen.has(key)) return;
    seen.add(key);
    sources.push({ kind, name: cleaned, expression: clean(expression, 240), index, line: lineAt(text, index) });
  };
  for (const pattern of SOURCE_PATTERNS) {
    for (const match of text.matchAll(pattern.re)) {
      const rawName = match[1] || "";
      const name = pattern.name ? pattern.name(rawName) : rawName;
      add(pattern.kind, name, match[0], match.index);
    }
  }
  for (const match of text.matchAll(FASTAPI_PARAM)) {
    const kind = { Query: "query", Header: "header", Cookie: "cookie", Path: "path", Body: "body", Form: "body", File: "file" }[match[2]];
    if (kind) add(kind, match[1], match[0], match.index);
  }
  return sources;
}

const SINK_PATTERNS = [
  { kind: "sql", re: /\b(?:db|database|conn|connection|pool|client|knex|sequelize|prisma|jdbcTemplate|entityManager|statement|stmt|cursor|pdo|mysqli|pg|sqlite3)\s*\.\s*(?:query|Query|QueryRow|Exec|exec|raw|execute|all|get|run|prepare|execSQL|createQuery|createNativeQuery|queryForObject|queryForList)\s*\(/g },
  { kind: "sql", re: /\b(?:rawQuery|execSQL|queryForObject|queryForList|createNativeQuery|createQuery|mysql_query|mysqli_query|pg_query|sqlite_query)\s*\(/g },
  { kind: "command", re: /\b(?:exec|execSync|spawn|spawnSync|system|popen|shell_exec|passthru|proc_open|Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(/g },
  { kind: "command", re: /\b(?:subprocess\.(?:run|Popen|call)|os\.system|os\.popen|child_process)\s*\(/g },
  { kind: "file", re: /\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|sendFile|file_get_contents|file_put_contents|fopen|fwrite|readfile|Files\.read|Files\.write|File\.ReadAllText|File\.WriteAllText|os\.Open|os\.ReadFile|os\.WriteFile)\s*\(/g },
  { kind: "http", re: /\b(?:fetch|axios\.(?:get|post|put|patch|delete)|http\.(?:get|Get|post|Post)|https\.(?:get|Get|post|Post)|requests\.(?:get|post|put|patch|delete)|HttpClient|RestTemplate|curl_exec|urllib\.request)\s*\(/g },
  { kind: "template", re: /\b(?:render|renderToString|innerHTML|dangerouslySetInnerHTML|template\.render)\s*\(/g },
  { kind: "response", re: /\bres\.(?:json|send|end|write)\s*\(/g },
  { kind: "log", re: /\b(?:console\.log|logger\.\w+|log\.\w+|System\.out\.println)\s*\(/g },
  { kind: "auth", re: /\b(?:jwt\.verify|verifyToken|verifyJwt|authorize|isAuthenticated|canAccess|hasPermission|requireAuth|ensureAuthenticated|bcrypt\.compare)\s*\(/g },
  { kind: "http", re: /\b(?:URLSession\.shared\.(?:dataTask|uploadTask)|Alamofire\.(?:request|session)|\.dataTask|NSURLSession|NSURLRequest)\s*\(/g },
  { kind: "template", re: /WKWebView[^\n]*\.load(?:HTMLString|Request)?\s*\(/g },
  { kind: "file", re: /FileManager\.default\.(?:contentsOfFile|createFile|removeItem|copyItem)\s*\(/g },
  { kind: "sql", re: /\bsqlite3_(?:exec|prepare_v2|open)\s*\(/g },
  { kind: "command", re: /\b(?:Process|NSTask)\s*\(/g },
  // Android sinks.
  { kind: "webview", re: /\.loadUrl\s*\(/g },
  { kind: "webview", re: /\.loadData(?:WithBaseURL)?\s*\(/g },
  { kind: "webview", re: /\.evaluateJavascript\s*\(/g },
  { kind: "http", re: /\.openConnection\s*\(/g },
  { kind: "http", re: /\bOkHttpClient\b[^\n]{0,80}\.(?:newCall|execute)\s*\(/g },
  { kind: "sql", re: /\.(?:rawQuery|execSQL|compileStatement)\s*\(/g },
  { kind: "file", re: /\b(?:openFileInput|openFileOutput|getExternalFilesDir|Environment\.getExternalStorageDirectory)\s*\(/g },
  { kind: "command", re: /\bRuntime\.getRuntime\(\)\.exec\s*\(/g },
  { kind: "intent", re: /\b(?:startActivity|startActivities|startService|bindService|sendBroadcast|sendOrderedBroadcast)\s*\(/g },
];

function extractSinks(text) {
  const sinks = [];
  const seen = new Set();
  for (const pattern of SINK_PATTERNS) {
    for (const match of text.matchAll(pattern.re)) {
      // Prefer the "(" that belongs to the matched call, not an earlier nested
      // one such as Runtime.getRuntime().exec(...).
      const localOpen = match[0].lastIndexOf("(");
      const open = localOpen >= 0 ? match.index + localOpen : text.indexOf("(", match.index);
      const close = open >= 0 ? matchDelimiter(text, open) : -1;
      const call = close > open ? text.slice(match.index, close + 1) : text.slice(match.index, match.index + 240);
      const args = close > open ? text.slice(open + 1, close) : "";
      const key = `${pattern.kind}:${match.index}:${clean(call, 80)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      sinks.push({
        kind: pattern.kind,
        call: clean(call, 400),
        args: clean(args, 500),
        index: match.index,
        line: lineAt(text, match.index),
      });
    }
  }
  return sinks;
}

const HEADER_WRITE_PATTERNS = [
  /(?:res|response|reply)\.(?:set|header|setHeader)\(\s*['"]([^'"]+)['"]/g,
  /(?:res|response)\.setHeader\(\s*['"]([^'"]+)['"]/g,
  /\bheader\(\s*['"]([^'"]+)['"]\s*:/g,
  /\b\w+\.Header\(\)\.Set\(\s*"([^"]+)"/g,
  /\bResponse\.Headers\.(?:Add|Append)\(\s*"([^"]+)"/g,
  /forHTTPHeaderField:\s*"([^"]+)"/g,
  /forHTTPHeaderField:@\s*"([^"]+)"/g,
];

const COOKIE_WRITE_PATTERNS = [
  /(?:res|response|reply)\.cookie\(\s*['"]([^'"]+)['"]/g,
  /Set-Cookie:?\s*([A-Za-z0-9_-]+)=/g,
];

function extractWrites(text) {
  const headers = [];
  const cookies = [];
  for (const pattern of HEADER_WRITE_PATTERNS) {
    for (const match of text.matchAll(pattern)) {
      const name = clean(match[1], 120);
      if (name && !/^set-cookie$/i.test(name)) headers.push(name);
    }
  }
  for (const pattern of COOKIE_WRITE_PATTERNS) {
    for (const match of text.matchAll(pattern)) {
      const name = clean(match[1], 120);
      if (name) cookies.push(name);
    }
  }
  return { headers: [...new Set(headers)], cookies: [...new Set(cookies)] };
}


function extractWriteEvents(text) {
  const events = [];
  for (const pattern of HEADER_WRITE_PATTERNS) {
    for (const match of text.matchAll(pattern)) {
      const name = clean(match[1], 120);
      if (name && !/^set-cookie$/i.test(name)) events.push({ kind: "header", name, index: match.index, line: lineAt(text, match.index) });
    }
  }
  for (const pattern of COOKIE_WRITE_PATTERNS) {
    for (const match of text.matchAll(pattern)) {
      const name = clean(match[1], 120);
      if (name) events.push({ kind: "cookie", name, index: match.index, line: lineAt(text, match.index) });
    }
  }
  return events;
}


const URL_LITERAL_RE = /https?:\/\/[^\s"'`<>()\\]+/g;
const SOURCE_URL_LIMIT = 500;

function discoverUrlLiterals(graph, file, text) {
  if (!text || (graph.nodes?.size || 0) >= MAX_NODES) return;
  let count = Number(graph.sourceUrls) || 0;
  for (const match of String(text).matchAll(URL_LITERAL_RE)) {
    if (count >= SOURCE_URL_LIMIT || (graph.nodes?.size || 0) >= MAX_NODES) break;
    const value = match[0].replace(/[),.;]+$/, "");
    if (!value || /\$\{|\.\.\.|<|>/.test(value)) continue;
    let url;
    try { url = new URL(value); } catch { continue; }
    if (!["http:", "https:"].includes(url.protocol)) continue;
    const safeUrl = safeExchangeUrl(url);
    const id = eventNodeId("endpoint", safeUrl);
    const existing = graph.nodes.get(id);
    if (existing) {
      if (file && !(existing.data?.files || []).includes(file)) {
        existing.data.files = [...(existing.data.files || []), file].slice(0, 20);
      }
      continue;
    }
    addNode(graph, {
      id,
      type: "endpoint",
      label: `${url.host}${url.pathname}`,
      data: { kind: "endpoint", url: safeUrl, file, line: lineAt(text, match.index), source: "source" },
    });
    count += 1;
  }
  graph.sourceUrls = count;
}

function discoverGlobalSurfaces(graph, file, text, routes = []) {
  const routeForName = (name) => routes.find((route) => {
    const handler = String(route.handler || route.text || "");
    return new RegExp(escapeRegExp(name), "i").test(handler);
  }) || null;
  for (const source of extractSources(text)) {
    if (!["header", "cookie"].includes(source.kind)) continue;
    const node = ensureNamedNode(graph, source.kind, source.name);
    if (!node) continue;
    node.data.reads = (Number(node.data.reads) || 0) + 1;
    if (!node.data.file) {
      node.data.file = file;
      node.data.line = source.line;
      node.data.expression = source.expression;
    }
    const route = routeForName(source.name);
    if (route) {
      const routeNode = ensureRoute(graph, route);
      if (routeNode) addEdge(graph, routeNode.id, node.id, "reads", source.kind);
    }
  }
  for (const event of extractWriteEvents(text)) {
    const node = ensureNamedNode(graph, event.kind, event.name);
    if (!node) continue;
    node.data.sets = (Number(node.data.sets) || 0) + 1;
    if (!node.data.file) {
      node.data.file = file;
      node.data.line = event.line;
      node.data.expression = `${event.kind} write`;
    }
    const route = routeForName(event.name);
    if (route) {
      const routeNode = ensureRoute(graph, route);
      if (routeNode) addEdge(graph, routeNode.id, node.id, "sets", event.kind);
    }
  }
}

function routePathParams(routePath) {
  const params = [];
  for (const match of String(routePath || "").matchAll(/:([A-Za-z_][\w]*)|{([A-Za-z_][\w]*)}|<([A-Za-z_][\w]*)>/g)) {
    params.push(match[1] || match[2] || match[3]);
  }
  return [...new Set(params)];
}

function sourceVariable(text, source) {
  const before = text.slice(Math.max(0, source.index - 240), source.index);
  const assignment = before.match(/(?:const|let|var|final|val)?\s*([A-Za-z_$][\w$]*)\s*(?::=|=)\s*[^;\n]*$/);
  if (assignment) return assignment[1];
  // Java / Kotlin typed locals: String value = getStringExtra("x")
  const typed = before.match(/(?:[\w.$<>[\]]+\s+)+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*$/);
  if (typed) return typed[1];
  const destructure = before.match(/(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*[^;\n]*$/);
  if (destructure && destructure[1].split(",").some((item) => item.trim() === source.name)) return source.name;
  return null;
}

function aliasVariables(scope, source) {
  const names = new Set();
  if (source.variable) names.add(source.variable);
  if (!source.variable) return names;
  const re = new RegExp(
    `(?:const|let|var|final|val)?\\s*(?:[\\w.$<>[\\]]+\\s+)?([A-Za-z_$][\\w$]*)\\s*=\\s*[^;\\n]*\\b${escapeRegExp(source.variable)}\\b`,
    "g",
  );
  for (const match of String(scope || "").matchAll(re)) {
    if (match[1] && match[1] !== source.variable) names.add(match[1]);
  }
  return names;
}

function destinationFor(sink, text) {
  if (sink.kind === "sql") {
    const table = (sink.call.match(/\b(?:FROM|INTO|UPDATE)\s+["'`]?([A-Za-z0-9_.]+)/i) || [])[1];
    return { kind: "sql", label: table ? `SQL table ${table}` : "SQL query" };
  }
  if (sink.kind === "http") {
    const target = (sink.call.match(/["'`](https?:\/\/[^"'`\s]+)["'`]/i) || [])[1];
    if (target) {
      try {
        const url = new URL(target);
        return { kind: "http", label: `HTTP ${url.host}${url.pathname}` };
      } catch {
        return { kind: "http", label: `HTTP ${clean(target, 180)}` };
      }
    }
    return { kind: "http", label: "Outbound HTTP request" };
  }
  if (sink.kind === "file") {
    const file = (sink.call.match(/["'`]([^"'`]{1,240})["'`]/) || [])[1];
    return { kind: "file", label: file ? `File ${clean(file, 180)}` : "Filesystem operation" };
  }
  if (sink.kind === "command") return { kind: "command", label: "Command execution" };
  if (sink.kind === "template") return { kind: "response", label: "HTML/template response" };
  if (sink.kind === "response") return { kind: "response", label: "HTTP response" };
  if (sink.kind === "log") return { kind: "log", label: "Log output" };
  if (sink.kind === "auth") return { kind: "auth", label: "Authentication/authorization check" };
  if (sink.kind === "webview") {
    const target = (
      sink.call.match(/["'`](https?:\/\/[^"'`\s]+)["'`]/i)
      || sink.args.match(/["'`](https?:\/\/[^"'`\s]+)["'`]/i)
      || []
    )[1];
    return { kind: "webview", label: target ? `WebView ${clean(target, 160)}` : "WebView load" };
  }
  if (sink.kind === "intent") return { kind: "intent", label: "Android Intent dispatch" };
  if (sink.kind === "call") {
    const name = (sink.call.match(/^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/) || [])[1];
    return { kind: "call", label: name ? `Function call ${name}` : "Function call" };
  }
  return { kind: sink.kind, label: clean(sink.call, 120) };
}

function sinkNodeId(sink, file) {
  return `sink:${sink.kind}:${idPart(file, 80)}:${sink.line}:${idPart(sink.call, 60)}`;
}

function inputLabel(kind, name) {
  const prefix = {
    query: "Query parameter",
    body: "Body parameter",
    path: "Path parameter",
    header: "Header",
    cookie: "Cookie",
    file: "File upload",
    param: "Parameter",
    extra: "Intent extra",
  }[kind] || "Parameter";
  return `${prefix}: ${name}`;
}

function sinkLabel(kind) {
  return {
    sql: "SQL query",
    command: "Command execution",
    file: "File access",
    http: "HTTP request",
    template: "HTML/template response",
    response: "HTTP response",
    log: "Log write",
    auth: "Auth/authorization check",
    webview: "WebView load",
    intent: "Intent dispatch",
    call: "Service/function call",
  }[kind] || "Sink";
}

function inputNodeId(kind, name, routeId) {
  return `input:${kind}:${idPart(name, 80)}:${idPart(routeId, 120)}`;
}

function eventNodeId(prefix, value) {
  return `${prefix}:${idPart(value, 140)}`;
}

function addNode(graph, node) {
  if (!node?.id || graph.nodes.has(node.id)) return graph.nodes.get(node.id) || null;
  if (graph.nodes.size >= MAX_NODES) {
    graph.truncated = true;
    return null;
  }
  graph.nodes.set(node.id, node);
  return node;
}

function addEdge(graph, from, to, type, label = "") {
  if (!from || !to || graph.edges.size >= MAX_EDGES) {
    if (graph.edges.size >= MAX_EDGES) graph.truncated = true;
    return;
  }
  const id = `${from}->${to}:${type}`;
  if (graph.edgeIds.has(id)) return;
  graph.edgeIds.add(id);
  graph.edges.set(id, { id, from, to, type, label });
}

function ensureRoute(graph, route) {
  const existing = graph.nodes.get(route.id);
  if (existing) {
    if (route.file && route.file !== existing.data.file) {
      existing.data.files = [...new Set([...(existing.data.files || []), existing.data.file, route.file].filter(Boolean))].slice(0, 20);
    }
    existing.data.observed = Boolean(existing.data.observed || route.observed);
    return existing;
  }
  return addNode(graph, {
    id: route.id,
    type: "route",
    label: `${route.method} ${route.host ? `${route.host}${route.path}` : route.path}`,
    data: {
      kind: "route",
      method: route.method,
      path: route.path,
      host: route.host || null,
      origin: route.origin || null,
      framework: route.framework,
      file: route.file,
      line: route.line,
      observed: Boolean(route.observed),
      source: route.framework === "observed" ? "runtime" : "static",
      middleware: route.middleware || [],
    },
  });
}

function ensureNamedNode(graph, kind, name) {
  const id = eventNodeId(kind, String(name).toLowerCase());
  const existing = graph.nodes.get(id);
  if (existing) {
    existing.data.observed = Boolean(existing.data.observed || false);
    return existing;
  }
  return addNode(graph, {
    id,
    type: kind,
    label: kind === "header" ? String(name) : String(name),
    data: { kind, name: String(name), observed: false, reads: 0, sets: 0 },
  });
}

function addInput(graph, route, { kind, name, source, expression, line, observed = false }) {
  if (!name) return null;
  if (graph.inputs.size >= MAX_INPUTS) {
    graph.truncated = true;
    return null;
  }
  if (kind === "header" || kind === "cookie") {
    const named = ensureNamedNode(graph, kind, name);
    if (named) {
      if (!observed) named.data.reads = (Number(named.data.reads) || 0) + 1;
      named.data.observed = Boolean(named.data.observed || observed);
      if (!named.data.file && (route.flowFile || route.file)) {
        named.data.file = route.flowFile || route.file;
        named.data.line = line || route.flowLine || route.line;
        named.data.expression = expression || source || null;
        named.data.route = route.id;
      }
      if (!observed) {
        named.data.reads_by = [...new Set([...(named.data.reads_by || []), route.id])].slice(0, 50);
        addEdge(graph, route.id, named.id, "reads", kind);
      }
    }
    return named;
  }
  const id = inputNodeId(kind, name, route.id);
  if (graph.inputs.has(id)) return graph.nodes.get(id);
  const routeMethod = route.method || route.data?.method || "ANY";
  const routePath = route.path || route.data?.path || "";
  const node = addNode(graph, {
    id,
    type: "input",
    label: inputLabel(kind, name),
    data: {
      kind,
      name,
      route: route.id,
      route_label: `${routeMethod} ${routePath}`.trim(),
      source: source || kind,
      expression: expression || null,
      file: route.flowFile || route.file || route.data?.file || null,
      line: line || route.flowLine || route.line || route.data?.line || null,
      observed,
    },
  });
  if (node) {
    graph.inputs.add(id);
    addEdge(graph, route.id, id, "reads", kind);
  }
  return node;
}

function addSink(graph, route, sink, file) {
  if (graph.sinks.size >= MAX_SINKS) {
    graph.truncated = true;
    return null;
  }
  const id = sinkNodeId(sink, file);
  let node = graph.nodes.get(id);
  if (!node) {
    node = addNode(graph, {
      id,
      type: "sink",
      label: sinkLabel(sink.kind),
      data: {
        kind: sink.kind,
        call: sink.call,
        file,
        line: sink.line,
        route: route.id,
      },
    });
    if (node) graph.sinks.add(id);
    addEdge(graph, route.id, id, "uses", sink.kind);
  }
  return node;
}

function addFlow(graph, { from, sink, destination, steps, confidence = "medium", observed = false }) {
  if (graph.flows.length >= MAX_FLOWS) {
    graph.truncated = true;
    return null;
  }
  const flowId = `flow:${from}->${sink.id}`;
  if (graph.flowIds.has(flowId)) return graph.flows.find((item) => item.id === flowId) || null;
  graph.flowIds.add(flowId);
  const flow = {
    id: flowId,
    from,
    to: sink.id,
    confidence,
    observed,
    steps: steps.filter(Boolean),
    destination: destination ? destination.label : null,
  };
  graph.flows.push(flow);
  return flow;
}

function discoverRouteFlows(graph, route) {
  const scope = route.handler || route.text || "";
  if (!scope.trim()) return;
  const flowFile = route.flowFile || route.file;
  const flowLine = Number(route.flowLine) || route.line || 1;
  const sources = extractSources(scope);
  const sinks = extractSinks(scope);
  const writes = extractWrites(scope);

  // Path parameters are first-class inputs even if the handler does not read
  // them through req.params.
  for (const name of routePathParams(route.path)) {
    addInput(graph, route, { kind: "path", name, source: "path", line: flowLine });
  }

  const sourceNodes = [];
  const matchedSources = new Set();
  for (const source of sources) {
    const variable = sourceVariable(scope, source);
    const node = addInput(graph, route, {
      kind: source.kind === "param" ? "body" : source.kind,
      name: source.name,
      source: variable ? `${variable} = ${source.expression}` : source.expression,
      expression: source.expression,
      line: flowLine + source.line - 1,
    });
    if (node) sourceNodes.push({ ...source, node, variable });
  }

  for (const header of writes.headers) {
    const node = ensureNamedNode(graph, "header", header);
    if (node) {
      node.data.sets = (Number(node.data.sets) || 0) + 1;
      node.data.sets_by = [...new Set([...(node.data.sets_by || []), route.id])].slice(0, 50);
      addEdge(graph, route.id, node.id, "sets", "header");
    }
  }
  for (const cookie of writes.cookies) {
    const node = ensureNamedNode(graph, "cookie", cookie);
    if (node) {
      node.data.sets = (Number(node.data.sets) || 0) + 1;
      node.data.sets_by = [...new Set([...(node.data.sets_by || []), route.id])].slice(0, 50);
      addEdge(graph, route.id, node.id, "sets", "cookie");
    }
  }

  for (const sink of sinks) {
    const sinkNode = addSink(graph, route, sink, flowFile);
    if (!sinkNode) continue;
    const destination = destinationFor(sink, scope);
    const destNode = addNode(graph, {
      id: eventNodeId("destination", `${destination.kind}:${destination.label}`),
      type: "destination",
      label: destination.label,
      data: { kind: destination.kind, label: destination.label },
    });
    if (destNode) addEdge(graph, sinkNode.id, destNode.id, "writes_to", destination.kind);

    const matching = sourceNodes.filter((source) => {
      const haystack = `${sink.call} ${sink.args}`;
      const aliases = aliasVariables(scope, source);
      for (const name of aliases) {
        if (new RegExp(`\\b${escapeRegExp(name)}\\b`).test(haystack)) return true;
      }
      if (haystack.includes(source.expression)) return true;
      if (["header", "cookie", "extra"].includes(source.kind)) {
        const name = escapeRegExp(source.name);
        if (new RegExp(`(?:headers?|cookie|cookies|extra|intent)[^\\n]{0,40}['"]${name}['"]`, "i").test(haystack)) return true;
      }
      // Mobile handlers are short; keep a low-confidence edge when an Intent
      // input shares a method with a dangerous sink even without a perfect alias.
      if (
        /^android-/i.test(route.framework || "")
        && aliases.size
        && ["webview", "sql", "command", "http", "file"].includes(sink.kind)
      ) {
        source._weakAndroid = true;
        return true;
      }
      return false;
    });

    if (!matching.length) continue;
    for (const source of matching) {
      const aliases = aliasVariables(scope, source);
      const strong = [...aliases].some((name) => new RegExp(`\\b${escapeRegExp(name)}\\b`).test(`${sink.call} ${sink.args}`))
        || `${sink.call} ${sink.args}`.includes(source.expression);
      const steps = [{
        node: source.node.id,
        kind: "source",
        label: source.node.label,
        file: source.node.data.file,
        line: source.node.data.line,
        detail: source.node.data.expression || source.node.data.source || null,
      }];
      const between = scope.slice(source.index, sink.index);
      const transformLines = between
        .split("\n")
        .map((line, index) => ({ line: line.trim(), lineNo: flowLine + source.line - 1 + index }))
        .filter((item) => {
          if (!item.line) return false;
          return [...aliases].some((name) => new RegExp(`\\b${escapeRegExp(name)}\\b`).test(item.line));
        })
        .slice(0, 5);
      let previousNode = source.node.id;
      for (const item of transformLines) {
        const transformId = `transform:${idPart(`${route.id}:${source.name}:${item.lineNo}`)}`;
        addNode(graph, {
          id: transformId,
          type: "transform",
          label: item.line,
          data: { kind: "transform", expression: item.line, file: flowFile, line: item.lineNo, route: route.id },
        });
        addEdge(graph, previousNode, transformId, "transforms", "value");
        previousNode = transformId;
        steps.push({
          node: transformId,
          kind: "transform",
          label: item.line,
          file: flowFile,
          line: item.lineNo,
        });
      }
      addEdge(graph, previousNode, sinkNode.id, "flows_to", sink.kind);
      steps.push({
        node: sinkNode.id,
        kind: "sink",
        label: sinkNode.data.call,
        file: sinkNode.data.file,
        line: sinkNode.data.line,
        detail: sink.kind,
      });
      if (destNode) {
        steps.push({
          node: destNode.id,
          kind: "destination",
          label: destNode.label,
          file: null,
          line: null,
        });
      }
      matchedSources.add(source.node.id);
      addFlow(graph, {
        from: source.node.id,
        sink: sinkNode,
        destination,
        steps,
        confidence: strong ? (source.variable ? "medium" : "low") : "low",
      });
    }
  }

  // If a typed sink was not found, record the first function calls that
  // receive the value. This keeps the flow useful for handlers that hand data
  // to a service or helper; the call is labelled as an unresolved handoff
  // rather than pretending it is a final sink.
  const callPattern = /\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/g;
  for (const source of sourceNodes) {
    if (matchedSources.has(source.node.id)) continue;
    let added = 0;
    for (const match of scope.matchAll(callPattern)) {
      if (added >= 3) break;
      if (match.index >= source.index && match.index <= source.index + String(source.expression || "").length) continue;
      const name = match[1];
      const simpleName = String(name).split(".").pop();
      if (/^(?:if|for|while|switch|catch|return|function|console|log|require|fetch|db|res|response|ctx|context|c|r|fmt|errors|log|trim|isEmpty|length|valueOf|toString|equals|Thread|String|Integer|Long|Boolean|Objects|Arrays|Collections|System|Math|Log|TextUtils|Bundle|Intent|Uri|View|findViewById|setOnClickListener|setContentView|getIntent|getData|getExtras)$/i.test(simpleName)) continue;
      if (/\$\$ExternalSynthetic/i.test(name)) continue;
      const open = scope.indexOf("(", match.index);
      const close = open >= 0 ? matchDelimiter(scope, open) : -1;
      const args = close > open ? scope.slice(open + 1, close) : "";
      const haystack = `${name} ${args}`;
      const matches = (source.variable && new RegExp(`\\b${escapeRegExp(source.variable)}\\b`).test(haystack))
        || haystack.includes(source.expression)
        || (["header", "cookie"].includes(source.kind) && new RegExp(`['"]${escapeRegExp(source.name)}['"]`, "i").test(haystack));
      if (!matches) continue;
      const sink = {
        kind: "call",
        call: clean(`${name}(${args})`, 400),
        args: clean(args, 500),
        index: match.index,
        line: lineAt(scope, match.index),
      };
      const sinkNode = addSink(graph, route, sink, flowFile);
      if (!sinkNode) continue;
      const destination = destinationFor(sink, scope);
      const destNode = addNode(graph, {
        id: eventNodeId("destination", `${destination.kind}:${destination.label}`),
        type: "destination",
        label: destination.label,
        data: { kind: destination.kind, label: destination.label },
      });
      if (destNode) addEdge(graph, sinkNode.id, destNode.id, "writes_to", destination.kind);
      addFlow(graph, {
        from: source.node.id,
        sink: sinkNode,
        destination,
        steps: [
          { node: source.node.id, kind: "source", label: source.node.label, file: source.node.data.file, line: source.node.data.line, detail: source.node.data.expression || null },
          { node: sinkNode.id, kind: "sink", label: sinkNode.data.call, file: sinkNode.data.file, line: sinkNode.data.line, detail: "call" },
          ...(destNode ? [{ node: destNode.id, kind: "destination", label: destNode.label, file: null, line: null }] : []),
        ],
        confidence: "low",
      });
      added += 1;
    }
  }
}

function parseOpenApiSpec(file, relative, text) {
  let spec;
  try {
    spec = JSON.parse(text);
  } catch {
    try {
      spec = parseYaml(text);
    } catch {
      return [];
    }
  }
  if (!spec || typeof spec !== "object" || !spec.paths || typeof spec.paths !== "object") return [];
  const routes = [];
  for (const [routePath, methods] of Object.entries(spec.paths)) {
    if (!methods || typeof methods !== "object") continue;
    for (const [method, operation] of Object.entries(methods)) {
      if (!/^(get|post|put|patch|delete|options|head)$/i.test(method)) continue;
      const parameters = [
        ...(Array.isArray(operation?.parameters) ? operation.parameters : []),
        ...(Array.isArray(methods.parameters) ? methods.parameters : []),
      ];
      const handler = JSON.stringify({ parameters, requestBody: operation?.requestBody || null, responses: operation?.responses || null });
      routes.push(routeRecord({
        file,
        relative,
        line: lineAt(text, text.indexOf(`"${routePath}"`)),
        method,
        path: routePath,
        framework: "openapi",
        start: 0,
        text,
        handlerText: handler,
      }));
    }
  }
  return routes;
}

function addOpenApiInputs(graph, route, specText) {
  let operation;
  try { operation = JSON.parse(specText); } catch { return; }
  const parameters = Array.isArray(operation?.parameters) ? operation.parameters : [];
  for (const parameter of parameters) {
    if (!parameter?.name) continue;
    const kind = parameter.in === "query" ? "query"
      : parameter.in === "path" ? "path"
        : parameter.in === "header" ? "header"
          : parameter.in === "cookie" ? "cookie"
            : "body";
    addInput(graph, route, { kind, name: parameter.name, source: `openapi ${parameter.in || "body"}`, line: route.line });
  }
  const schema = operation?.requestBody?.content?.["application/json"]?.schema;
  const properties = schema?.properties && typeof schema.properties === "object" ? Object.keys(schema.properties) : [];
  for (const name of properties.slice(0, 100)) {
    addInput(graph, route, { kind: "body", name, source: "openapi requestBody", line: route.line });
  }
  const responseHeaders = operation?.responses && typeof operation.responses === "object"
    ? Object.values(operation.responses).flatMap((response) => Object.keys(response?.headers || {}))
    : [];
  for (const name of [...new Set(responseHeaders)].slice(0, 100)) {
    const node = ensureNamedNode(graph, "header", name);
    if (node) {
      node.data.sets = (Number(node.data.sets) || 0) + 1;
      node.data.sets_by = [...new Set([...(node.data.sets_by || []), route.id])].slice(0, 50);
      addEdge(graph, route.id, node.id, "sets", "header");
    }
  }
}

function collectDynamicObservations(review, context) {
  const observations = [];
  const push = (value) => {
    if (!value || typeof value !== "object") return;
    observations.push(value);
  };
  for (const container of [review?.web_scan, review?.android_scan, context?.web_scan, context?.dynamic]) {
    if (!container) continue;
    for (const module of Array.isArray(container?.modules) ? container.modules : []) {
      for (const observation of Array.isArray(module?.observations) ? module.observations : []) push(observation);
      for (const exchange of Array.isArray(module?.exchanges) ? module.exchanges : []) push(exchange);
      for (const command of Array.isArray(module?.commands) ? module.commands : []) {
        if (command?.data && typeof command.data === "object") push(command.data);
      }
    }
    for (const observation of Array.isArray(container?.observations) ? container.observations : []) push(observation);
    for (const exchange of Array.isArray(container?.exchanges) ? container.exchanges : []) push(exchange);
    for (const observation of Array.isArray(container?.requests) ? container.requests : []) push(observation);
  }
  // A new scan replaces the live run. The route loader supplies observations
  // from the most recent archived run that actually captured traffic so the
  // map does not go blank while a fresh scan is queued or running.
  for (const observation of Array.isArray(context?.dynamic_history) ? context.dynamic_history.slice(0, 2000) : []) push(observation);
  return observations;
}


function routePattern(pathValue) {
  const segments = String(pathValue || "/").split("/");
  const pattern = segments.map((segment) => {
    if (/^:[A-Za-z_]\w*$/.test(segment)) return "[^/]+";
    if (/^\{[A-Za-z_]\w*\}$/.test(segment)) return "[^/]+";
    if (segment === "*") return ".*";
    return escapeRegExp(segment);
  }).join("/");
  return new RegExp(`^${pattern}$`);
}

function findStaticRoute(graph, method, observedPath) {
  const normalizedMethod = ROUTE_METHOD(method);
  for (const node of graph.nodes.values()) {
    if (node.type !== "route") continue;
    if (String(node.data?.framework || "").toLowerCase() === "observed") continue;
    const routeMethod = String(node.data?.method || "GET").toUpperCase();
    if (routeMethod !== "ANY" && routeMethod !== normalizedMethod) continue;
    const pattern = String(node.data?.path || "");
    if (routePattern(pattern).test(observedPath)) return node;
  }
  return null;
}

function dynamicUrl(value) {
  const raw = String(value || "");
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    return url;
  } catch {
    return null;
  }
}

const BACKGROUND_REQUEST_HOSTS = new Set([
  "connectivitycheck.gstatic.com",
  "connectivitycheck.android.com",
  "clients3.google.com",
  "android.clients.google.com",
  "play.googleapis.com",
  "mtalk.google.com",
]);

// Connectivity probes and Play services requests are generated by the device,
// not by the app under test. They are not request-map routes.
function isBackgroundRequest(url) {
  const host = String(url?.host || "").toLowerCase();
  if (BACKGROUND_REQUEST_HOSTS.has(host)) return true;
  if (/(?:^|\/)(?:generate|gen)_204$/.test(String(url?.pathname || ""))) return true;
  if (host === "android.googleapis.com" && url?.pathname === "/auth/devicekey") return true;
  return false;
}

// The APK scanner emits URLs as { scheme, host, path } objects, while the iOS
// scanner and runtime capture use strings or { url }. Normalize both shapes.
function dexUrlValue(raw) {
  if (typeof raw === "string") return raw;
  if (!raw || typeof raw !== "object") return null;
  if (raw.url) return raw.url;
  const host = raw.host || raw.authority || "";
  if (!host) return null;
  const scheme = raw.scheme || "https";
  const rawPath = String(raw.path || raw.pathname || "").trim();
  const pathPart = !rawPath ? "/" : rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  return `${scheme}://${host}${pathPart}`;
}


const EXCHANGE_SECRET_HEADER = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$/i;
const EXCHANGE_BODY_LIMIT = 8000;

function exchangeHeaders(headers) {
  if (!headers || typeof headers !== "object") return {};
  return Object.fromEntries(Object.entries(headers).slice(0, 80).map(([name, value]) => [
    String(name).slice(0, 120),
    EXCHANGE_SECRET_HEADER.test(name) ? "<redacted>" : clean(value, 2000),
  ]));
}

function exchangeBody(value) {
  return String(value ?? "")
    .replace(/((?:access|refresh|id|session)?_?token|authorization|password|secret|api[_-]?key|set-cookie)\s*[:=]\s*["']?[^"',\s}&]+/gi, "$1=<redacted>")
    .slice(0, EXCHANGE_BODY_LIMIT);
}

function safeExchangeUrl(url) {
  for (const key of url.searchParams.keys()) {
    if (/token|secret|password|passwd|api[_-]?key|session|cookie|auth/i.test(key)) {
      url.searchParams.set(key, "REDACTED");
    }
  }
  return url.href;
}

function exchangeFromObservation(observation) {
  const rawUrl = observation?.url || observation?.request_url || observation?.requestUrl || observation?.uri;
  const url = dynamicUrl(rawUrl);
  if (!url) return null;
  const hasTraffic = Boolean(
    observation?.exchange_id
    || observation?.request_headers || observation?.request_body
    || observation?.response_headers || observation?.response_body,
  );
  if (!hasTraffic) return null;
  const method = ROUTE_METHOD(observation.method || observation.request_method || "GET");
  return {
    id: String(observation.exchange_id || observation.id || `exchange:${method}:${safeExchangeUrl(url)}`),
    source: observation.source || "observed",
    captured_at: observation.captured_at || observation.started_at || null,
    method,
    url: safeExchangeUrl(url),
    status: observation.status ?? null,
    error: observation.error || null,
    request_headers: exchangeHeaders(observation.request_headers),
    request_body: exchangeBody(observation.request_body),
    response_headers: exchangeHeaders(observation.response_headers),
    response_body: exchangeBody(observation.response_body),
    request_bytes: Number(observation.request_bytes) || String(observation.request_body || "").length,
    response_bytes: Number(observation.response_bytes) || String(observation.response_body || "").length,
  };
}

function ensureOriginEndpoint(graph, url, exchangeId = null) {
  if (!url) return null;
  const origin = `${url.origin}/`;
  let originNode = [...graph.nodes.values()].find((node) => {
    if (node.type !== "endpoint") return false;
    const endpointUrl = dynamicUrl(node.data?.url);
    return endpointUrl
      && endpointUrl.origin === url.origin
      && (endpointUrl.pathname === "/" || endpointUrl.pathname === "");
  });
  if (!originNode) {
    originNode = addNode(graph, {
      id: eventNodeId("endpoint", origin),
      type: "endpoint",
      label: url.host,
      data: { kind: "endpoint", url: origin, source: "runtime", host: url.host },
    });
  }
  if (originNode) {
    originNode.data = {
      ...(originNode.data || {}),
      observed: true,
      ...(exchangeId
        ? { exchange_ids: [...new Set([...(originNode.data?.exchange_ids || []), exchangeId])].slice(0, 20) }
        : {}),
    };
  }
  return originNode;
}

function attachExchange(graph, exchange, explicitRoute = null) {
  if (!exchange) return;
  if (!graph.exchanges) graph.exchanges = new Map();
  graph.exchanges.set(exchange.id, exchange);
  const url = dynamicUrl(exchange.url);
  if (!url) return;
  const route = explicitRoute
    || findStaticRoute(graph, exchange.method, url.pathname || "/")
    || [...graph.nodes.values()].find((node) => node.type === "route" && (node.data?.path === url.pathname || node.data?.path === `${url.pathname}/`));
  if (route) route.data = { ...(route.data || {}), observed: true, exchange_ids: [...new Set([...(route.data?.exchange_ids || []), exchange.id])].slice(0, 20) };
  for (const node of graph.nodes.values()) {
    if (node.type !== "endpoint") continue;
    const endpointUrl = dynamicUrl(node.data?.url);
    if (!endpointUrl) continue;
    if (endpointUrl.host !== url.host || endpointUrl.pathname !== url.pathname) continue;
    node.data = { ...(node.data || {}), observed: true, exchange_ids: [...new Set([...(node.data?.exchange_ids || []), exchange.id])].slice(0, 20) };
  }
  // Keep a host/origin anchor even when the path does not match a static URL.
  // Without this, an observed request is an orphan route and the graph has no
  // edge from the host to the request.
  const originNode = ensureOriginEndpoint(graph, url, exchange.id);
  if (originNode && route) addEdge(graph, originNode.id, route.id, "uses", "hosts request");
}

function applyObservedRequest(graph, rawUrl, observation, fields = [], extraParam = null) {
  const url = dynamicUrl(rawUrl);
  if (!url || isBackgroundRequest(url)) return null;
  let routePath = url.pathname || "/";
  let nestedTarget = null;
  // A redirect/deep-link value sometimes becomes the next path segment. Do not
  // create a fake route such as /api/accounts/https://example.invalid/redirect.
  const nestedMatch = routePath.match(/^(.*?)(https?:\/\/.+)$/i);
  if (nestedMatch) {
    routePath = (nestedMatch[1] || "/").replace(/\/+$/, "") || "/";
    nestedTarget = nestedMatch[2];
  }
  const method = ROUTE_METHOD(observation.method || observation.request_method || "GET");
  const staticRoute = findStaticRoute(graph, method, routePath);
  const route = {
    id: staticRoute?.id || `route:${method}:${url.origin}${routePath}`,
    method: staticRoute?.data?.method || method,
    path: staticRoute?.data?.path || routePath,
    host: staticRoute?.data?.host || url.host,
    origin: staticRoute?.data?.origin || url.origin,
    framework: staticRoute?.data?.framework || observation.framework || "observed",
    file: staticRoute?.data?.file || observation.file || null,
    line: staticRoute?.data?.line || Number(observation.line) || null,
    observed: true,
  };
  const routeNode = ensureRoute(graph, route);
  if (!routeNode) return null;
  const originNode = ensureOriginEndpoint(graph, url);
  if (originNode) addEdge(graph, originNode.id, routeNode.id, "uses", "hosts request");
  const exchange = exchangeFromObservation(observation);
  attachExchange(graph, exchange, routeNode);
  if (exchange) {
    routeNode.data = { ...(routeNode.data || {}), observed: true, exchange_ids: [...new Set([...(routeNode.data?.exchange_ids || []), exchange.id])].slice(0, 20) };
  }
  if (nestedTarget) {
    addInput(graph, route, { kind: "path", name: "redirect", source: "observed path", line: 0, observed: true });
    const target = dynamicUrl(nestedTarget);
    if (target) {
      const endpointId = eventNodeId("endpoint", target.href.split("?")[0]);
      const targetNode = addNode(graph, {
        id: endpointId,
        type: "endpoint",
        label: `${target.host}${target.pathname}`,
        data: { kind: "endpoint", url: target.href, source: "runtime", redirect_target: true },
      });
      if (targetNode) addEdge(graph, routeNode.id, targetNode.id, "sends", "redirect target");
    }
  }
  for (const name of url.searchParams.keys()) {
    addInput(graph, route, { kind: "query", name, source: "observed request", line: 0, observed: true });
  }
  if (extraParam) addInput(graph, route, { kind: "query", name: extraParam, source: "observed request", line: 0, observed: true });
  const headerNames = Array.isArray(observation.headers)
    ? observation.headers
    : Object.keys(observation.headers && typeof observation.headers === "object" ? observation.headers : {});
  for (const name of headerNames.slice(0, 80)) {
    const node = ensureNamedNode(graph, "header", name);
    if (node) {
      node.data = { ...(node.data || {}), observed: true, source: "runtime" };
      addEdge(graph, routeNode.id, node.id, "sends", "header");
    }
  }
  const cookies = observation.cookies || observation.request_cookies || {};
  const cookieNames = new Set();
  if (Array.isArray(cookies) || typeof cookies === "string") {
    for (const cookie of String(cookies).split(/;|,/)) {
      const name = cookie.split("=")[0]?.trim();
      if (name) cookieNames.add(name);
    }
  } else if (cookies && typeof cookies === "object") {
    for (const name of Object.keys(cookies).slice(0, 80)) cookieNames.add(name);
  }
  for (const name of cookieNames) {
    const node = ensureNamedNode(graph, "cookie", name);
    if (node) {
      node.data.observed = true;
      addEdge(graph, routeNode.id, node.id, "sends", "cookie");
    }
  }
  for (const field of Array.isArray(fields) ? fields : []) {
    if (field?.name) addInput(graph, route, { kind: "body", name: field.name, source: "observed form", line: 0, observed: true });
  }
  // Runtime probes describe mutated/observed inputs as "header:user-agent",
  // "query:q", or mutation objects. Normalize those into the same graph so
  // observed header and body parameters are not lost.
  const observedInputs = [
    ...(Array.isArray(observation.inputs) ? observation.inputs : []),
    ...(Array.isArray(observation.mutations)
      ? observation.mutations
        .map((mutation) => (mutation?.name ? `${mutation.location || "body"}:${mutation.name}` : null))
        .filter(Boolean)
      : []),
  ];
  for (const entry of observedInputs.slice(0, 100)) {
    const text = String(entry || "").trim();
    if (!text) continue;
    const [rawKind, ...rest] = text.split(":");
    const name = rest.join(":") || text;
    if (!name) continue;
    const kind = /^header$/i.test(rawKind) ? "header"
      : /^cookie$/i.test(rawKind) ? "cookie"
        : /^query|param$/i.test(rawKind) ? "query"
          : /^path$/i.test(rawKind) ? "path" : "body";
    const node = addInput(graph, route, { kind, name, source: "observed request", line: 0, observed: true });
    if (node && (kind === "header" || kind === "cookie")) {
      node.data.observed = true;
      addEdge(graph, routeNode.id, node.id, "sends", kind);
    }
  }
  return routeNode;
}

function mergeDynamicObservations(graph, review, context) {
  const observations = collectDynamicObservations(review, context);
  for (const observation of observations) {
    const rawUrls = [...new Set([
      observation.url,
      observation.request_url,
      observation.requestUrl,
      observation.uri,
      ...(Array.isArray(observation.urls) ? observation.urls : []),
      ...(Array.isArray(observation.links) ? observation.links : []),
      ...(Array.isArray(observation.query_points) ? observation.query_points.map((point) => point?.url) : []),
    ].filter(Boolean))];
    for (const rawUrl of rawUrls.slice(0, 200)) applyObservedRequest(graph, rawUrl, observation);
    const observedForms = [
      ...(Array.isArray(observation.forms) ? observation.forms : []),
      ...(Array.isArray(observation.login_forms) ? observation.login_forms : []),
    ];
    for (const form of observedForms) {
      const action = form?.action || rawUrls[0];
      if (action) applyObservedRequest(graph, action, observation, form?.fields || []);
    }
    if (rawUrls[0]) {
      for (const point of Array.isArray(observation.query_points) ? observation.query_points.slice(0, 100) : []) {
        applyObservedRequest(graph, point?.url || rawUrls[0], observation, [], point?.name || null);
      }
      for (const param of Array.isArray(observation.params) ? observation.params.slice(0, 100) : []) {
        if (param) applyObservedRequest(graph, rawUrls[0], observation, [], param);
      }
    }

    // Response headers are exchange detail, not request inputs. Marking every
    // response header as an observed graph node produced ten disconnected
    // "header" nodes for a single response and made the map look broken.
    const cookieHeader = observation.set_cookie || observation["set-cookie"];
    if (cookieHeader) {
      const values = Array.isArray(cookieHeader) ? cookieHeader : [cookieHeader];
      for (const value of values) {
        const name = String(value).split("=")[0]?.trim();
        if (!name) continue;
        const node = ensureNamedNode(graph, "cookie", name);
        if (node) node.data.observed = true;
      }
    }
    if (observation.type === "config.headers" && observation.headers && typeof observation.headers === "object") {
      for (const name of Object.keys(observation.headers).slice(0, 80)) ensureNamedNode(graph, "header", name).data.observed = true;
    }
  }

  // Mobile surfaces are request entry points too. An APK has no HTTP route
  // table, so exported components, deep links, providers, and embedded URLs
  // are how external data reaches the app.
  const apk = context?.apk || review?.partial?.apk || {};
  const packageName = String(apk.package || "").trim();
  const componentRoutes = new Map();
  const componentPath = (name) => {
    const text = String(name || "");
    const shortName = packageName && text.startsWith(`${packageName}.`) ? text.slice(packageName.length) : text;
    return `android://${packageName || "app"}/${shortName || text}`;
  };
  const addComponentRoute = (kind, item, routePath = componentPath(item?.name)) => {
    if (!item?.name || !routePath) return null;
    const route = {
      id: `route:ANY:${routePath}`,
      method: "ANY",
      path: routePath,
      framework: `android-${kind}`,
      file: null,
      line: null,
      observed: false,
    };
    const node = ensureRoute(graph, route);
    if (!node) return null;
    node.data.kind = kind;
    node.data.component = item.name;
    node.data.exported = Boolean(item.exported);
    node.data.permission = item.permission || null;
    componentRoutes.set(item.name, node);
    return node;
  };

  // Exported components are callable from other apps even when they have no
  // intent filter. Keep non-exported components out of the request surface.
  for (const kind of ["activities", "services", "receivers"]) {
    for (const item of Array.isArray(apk.components?.[kind]) ? apk.components[kind] : []) {
      if (!item?.exported) continue;
      addComponentRoute(ANDROID_COMPONENT_KIND[kind] || kind, item);
    }
  }

  for (const item of Array.isArray(apk.components?.providers) ? apk.components.providers : []) {
    for (const authority of Array.isArray(item.authorities) ? item.authorities : []) {
      const uri = `content://${authority}`;
      const providerId = eventNodeId("provider", uri);
      addNode(graph, {
        id: providerId,
        type: "provider",
        label: uri,
        data: { kind: "provider", uri, component: item.name || null, exported: Boolean(item.exported) },
      });
      const providerRoute = addComponentRoute("provider", item, uri);
      if (providerRoute) {
        providerRoute.data.authority = authority;
        addInput(graph, providerRoute, { kind: "path", name: "path", source: "provider authority", line: 0 });
        addEdge(graph, providerId, providerRoute.id, "uses", "provider");
      }
    }
  }

  for (const kind of ["activities", "services", "receivers"]) {
    for (const item of Array.isArray(apk.components?.[kind]) ? apk.components[kind] : []) {
      for (const filter of Array.isArray(item.intent_filters) ? item.intent_filters : []) {
        for (const data of Array.isArray(filter.data) ? filter.data : []) {
          if (!data?.scheme) continue;
          const uri = `${data.scheme}://${data.host || ""}${data.path || data.pathPrefix || "/"}`;
          const deeplinkId = eventNodeId("deeplink", uri);
          addNode(graph, {
            id: deeplinkId,
            type: "deeplink",
            label: uri,
            data: { kind: "deeplink", uri, component: item.name || null, exported: Boolean(item.exported) },
          });
          const deeplinkRoute = addComponentRoute("deeplink", item, uri);
          if (deeplinkRoute) {
            deeplinkRoute.data.uri = uri;
            addInput(graph, deeplinkRoute, { kind: "path", name: "path", source: "intent filter data", line: 0 });
            if (data.path || data.pathPrefix || data.pathPattern) {
              for (const segment of String(data.path || data.pathPrefix || data.pathPattern).split("/")) {
                const name = segment.replace(/^[:\u007b]|[}\u007d]$/g, "");
                if (name && segment !== name) {
                  addInput(graph, deeplinkRoute, { kind: "path", name, source: "deep-link path", line: 0 });
                }
              }
            }
            addEdge(graph, deeplinkId, deeplinkRoute.id, "uses", "intent filter");
            const handler = componentRoutes.get(item.name);
            if (handler && handler.id !== deeplinkRoute.id) addEdge(graph, deeplinkRoute.id, handler.id, "uses", "component");
          }
        }
      }
    }
  }

  for (const raw of Array.isArray(apk.dex?.urls) ? apk.dex.urls : []) {
    const url = dynamicUrl(dexUrlValue(raw));
    if (!url) continue;
    const id = eventNodeId("endpoint", url.href);
    addNode(graph, { id, type: "endpoint", label: `${url.host}${url.pathname}`, data: { kind: "endpoint", url: url.href, source: "static" } });
  }
  const ios = context?.ios || review?.partial?.ios || {};
  for (const raw of Array.isArray(ios.urls) ? ios.urls : []) {
    const url = dynamicUrl(dexUrlValue(raw));
    if (!url) continue;
    const id = eventNodeId("endpoint", url.href);
    addNode(graph, { id, type: "endpoint", label: `${url.host}${url.pathname}`, data: { kind: "endpoint", url: url.href } });
  }
  for (const scheme of Array.isArray(ios.app?.url_schemes) ? ios.app.url_schemes : []) {
    const uri = `${String(scheme).replace(/:.*$/, "")}://`;
    const id = eventNodeId("deeplink", uri);
    addNode(graph, { id, type: "deeplink", label: uri, data: { kind: "deeplink", uri } });
  }
}

function findAndroidSourceFile(repo, componentName) {
  const name = String(componentName || "").trim();
  if (!name || !repo) return null;
  const packagePath = `${name.replace(/\./g, "/")}.java`;
  const simple = name.split(".").pop();
  const candidates = [
    path.join(repo, packagePath),
    path.join(repo, "sources", packagePath),
    path.join(repo, "app-sources", packagePath),
    path.join(repo, "java", packagePath),
  ];
  for (const candidate of candidates) {
    try {
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch { /* continue */ }
  }
  if (!simple) return null;
  try {
    for (const file of walkFiles(repo, {
      maxFiles: 4000,
      extensions: [".java", ".kt"],
      fileExcludes: [/\$\$ExternalSynthetic/i, /\$[0-9]+\.java$/i],
    })) {
      if (path.basename(file) === `${simple}.java` || path.basename(file) === `${simple}.kt`) return file;
    }
  } catch { /* ignore */ }
  return null;
}

function enrichAndroidHandlers(graph, repo) {
  if (!repo || !fs.existsSync(repo)) return;
  const routes = [...graph.nodes.values()].filter((node) => (
    node.type === "route"
    && /^android-/i.test(String(node.data?.framework || ""))
    // Deep-link route nodes share a component with the activity/service route.
    // Trace handlers once on the component route to avoid duplicate flows.
    && node.data?.kind !== "deeplink"
  ));
  if (!routes.length) return;
  const endpoints = [...graph.nodes.values()].filter((node) => node.type === "endpoint");
  const seenComponents = new Set();
  for (const node of routes) {
    const component = node.data?.component;
    if (!component || seenComponents.has(component)) continue;
    seenComponents.add(component);
    const absolute = findAndroidSourceFile(repo, component);
    if (!absolute) continue;
    const text = readText(absolute);
    if (!text) continue;
    const relative = relativePath(repo, absolute);
    node.data.file = relative;
    node.data.line = node.data.line || 1;
    // Mirror source location onto sibling deeplink routes for the same component.
    for (const sibling of graph.nodes.values()) {
      if (sibling.type === "route" && sibling.data?.component === component) {
        sibling.data.file = sibling.data.file || relative;
        sibling.data.line = sibling.data.line || 1;
      }
    }
    const route = {
      id: node.id,
      method: node.data.method || "ANY",
      path: node.data.path,
      framework: node.data.framework,
      file: relative,
      line: 1,
      handler: text,
      flowFile: relative,
      flowLine: 1,
      text,
      observed: Boolean(node.data.observed),
    };
    discoverRouteFlows(graph, route);
    for (const endpoint of endpoints) {
      const url = String(endpoint.data?.url || "");
      if (!url) continue;
      const hostPath = (() => {
        try {
          const parsed = new URL(url);
          return `${parsed.host}${parsed.pathname || ""}`.replace(/\/$/, "");
        } catch {
          return url.replace(/^https?:\/\//i, "").replace(/\/$/, "");
        }
      })();
      if (hostPath && text.includes(hostPath)) {
        addEdge(graph, node.id, endpoint.id, "sends", "embedded URL");
      }
    }
  }
}

function summarize(graph, startedAt) {
  const byType = {};
  for (const node of graph.nodes.values()) byType[node.type] = (byType[node.type] || 0) + 1;
  const routes = [...graph.nodes.values()].filter((node) => node.type === "route");
  const headers = [...graph.nodes.values()].filter((node) => node.type === "header");
  const cookies = [...graph.nodes.values()].filter((node) => node.type === "cookie");
  const inputs = [...graph.nodes.values()].filter((node) => node.type === "input");
  const sinks = [...graph.nodes.values()].filter((node) => node.type === "sink");
  const observed = [...graph.nodes.values()].filter((node) => node.data?.observed).length;
  const mobile = routes.some((node) => /^android-/i.test(String(node.data?.framework || "")) || String(node.data?.path || "").startsWith("android://") || String(node.data?.path || "").startsWith("content://"));
  return {
    routes: routes.length,
    headers: headers.length,
    cookies: cookies.length,
    parameters: inputs.length + headers.length + cookies.length,
    flows: graph.flows.length,
    exchanges: graph.exchanges ? graph.exchanges.size : 0,
    sinks: sinks.length,
    nodes: graph.nodes.size,
    edges: graph.edges.size,
    observed,
    mobile: Boolean(mobile),
    deeplinks: byType.deeplink || 0,
    providers: byType.provider || 0,
    endpoints: byType.endpoint || 0,
    by_type: byType,
    truncated: graph.truncated,
    duration_ms: Date.now() - startedAt,
    limits: { routes: MAX_ROUTES, parameters: MAX_INPUTS, flows: MAX_FLOWS, nodes: MAX_NODES, edges: MAX_EDGES },
  };
}

export function buildRequestMap({ repo, review = null, context = {}, maxRoutes = MAX_ROUTES } = {}) {
  const startedAt = Date.now();
  const graph = {
    nodes: new Map(),
    edges: new Map(),
    edgeIds: new Set(),
    inputs: new Set(),
    sinks: new Set(),
    flows: [],
    flowIds: new Set(),
    exchanges: new Map(),
    truncated: false,
  };
  if (!repo || !fs.existsSync(repo)) {
    return {
      schema_version: "1.0",
      generated_at: new Date().toISOString(),
      summary: summarize(graph, startedAt),
      nodes: [],
      edges: [],
      flows: [],
      exchanges: [],
      note: "Source workspace is unavailable.",
    };
  }

  const files = walkFiles(repo, {
    maxFiles: MAX_FILES,
    extensions: SOURCE_EXTENSIONS,
    fileExcludes: [/\.min\./i, /\.map$/i, /\.lock$/i, /package-lock\.json$/i, /yarn\.lock$/i, /pnpm-lock\.yaml$/i],
  });
  const functionIndex = indexFunctions(files, repo);
  let routeCount = 0;

  for (const file of files) {
    if (routeCount >= Math.max(1, Math.min(maxRoutes, MAX_ROUTES))) break;
    const relative = relativePath(repo, file);
    if (SKIP_PATH.test(relative) || SKIP_FILE.test(relative)) continue;
    const text = readText(file);
    if (!text) continue;
    const routes = extractRoutes(file, relative, text);
    for (const route of routes) {
      const indexed = resolveIndexedHandler(route.handler, functionIndex);
      if (indexed) {
        route.handler = indexed.text;
        route.flowFile = indexed.file;
        route.flowLine = indexed.line;
      } else {
        route.handler = resolveHandlerText(route.text, route.handler);
      }
    }
    discoverGlobalSurfaces(graph, relative, text, routes);
    discoverUrlLiterals(graph, relative, text);
    for (const route of routes) {
      if (routeCount >= Math.max(1, Math.min(maxRoutes, MAX_ROUTES))) break;
      const routeNode = ensureRoute(graph, route);
      if (!routeNode) continue;
      routeCount += 1;
      if (route.framework === "openapi") {
        addOpenApiInputs(graph, route, route.handler);
      }
      discoverRouteFlows(graph, route);
    }
  }

  // OpenAPI specs are JSON; add them even when the extension walker skipped
  // them because the filename is not a source extension.
  const specFiles = walkFiles(repo, {
    maxFiles: 200,
    extensions: [".json", ".yaml", ".yml"],
    fileExcludes: [/\.min\./i, /package-lock\.json$/i],
  }).filter((file) => /(?:^|\/)(?:openapi|swagger)(?:\.[^/]*)?\.(?:json|ya?ml)$/i.test(relativePath(repo, file)));
  for (const file of specFiles) {
    const relative = relativePath(repo, file);
    const text = readText(file);
    if (!text) continue;
    for (const route of parseOpenApiSpec(file, relative, text)) {
      if (routeCount >= MAX_ROUTES) break;
      const routeNode = ensureRoute(graph, route);
      if (!routeNode) continue;
      routeCount += 1;
      addOpenApiInputs(graph, route, route.handler);
    }
  }

  mergeDynamicObservations(graph, review, context);
  enrichAndroidHandlers(graph, repo);

  const nodes = [...graph.nodes.values()].sort((left, right) => left.type.localeCompare(right.type) || left.label.localeCompare(right.label));
  const edges = [...graph.edges.values()];
  return {
    schema_version: "1.0",
    generated_at: new Date().toISOString(),
    summary: summarize(graph, startedAt),
    nodes,
    edges,
    flows: graph.flows,
    exchanges: [...(graph.exchanges || new Map()).values()],
    note: graph.truncated
      ? "The request map reached its analysis limit. Narrow the source tree or review the most relevant routes first."
      : null,
  };
}

export function mergeRequestMapDynamic(map, review, context = {}) {
  if (!map) return map;
  const graph = {
    nodes: new Map((map.nodes || []).map((node) => [node.id, { ...node, data: { ...(node.data || {}) } }])),
    edges: new Map((map.edges || []).map((edge) => [edge.id, { ...edge }])),
    edgeIds: new Set((map.edges || []).map((edge) => edge.id)),
    inputs: new Set(),
    sinks: new Set(),
    flows: Array.isArray(map.flows) ? map.flows.map((flow) => ({ ...flow, steps: Array.isArray(flow.steps) ? flow.steps.map((step) => ({ ...step })) : [] })) : [],
    flowIds: new Set((map.flows || []).map((flow) => flow.id)),
    exchanges: new Map((map.exchanges || []).map((exchange) => [exchange.id, exchange])),
    truncated: Boolean(map.summary?.truncated),
  };
  for (const node of graph.nodes.values()) {
    if (node.type === "input") graph.inputs.add(node.id);
    if (node.type === "sink") graph.sinks.add(node.id);
    // Older stored maps predate the provenance field. Backfill it without
    // rewriting the persisted JSON so the UI can distinguish static surfaces
    // from runtime-observed requests.
    if (node.type === "route" && !node.data?.source) {
      node.data = { ...(node.data || {}), source: node.data?.observed ? "runtime" : "static" };
    }
    if (node.type === "endpoint" && !node.data?.source) {
      node.data = { ...(node.data || {}), source: "static" };
    }
  }
  // Dynamic observations are merged into a copy; static context remains the
  // source of truth and is never mutated by a browser refresh.
  mergeDynamicObservations(graph, review, context);
  const startedAt = Date.now() - (Number(map.summary?.duration_ms) || 0);
  return {
    ...map,
    generated_at: new Date().toISOString(),
    summary: summarize(graph, startedAt),
    nodes: [...graph.nodes.values()].sort((left, right) => left.type.localeCompare(right.type) || left.label.localeCompare(right.label)),
    edges: [...graph.edges.values()],
    flows: graph.flows,
    exchanges: [...(graph.exchanges || new Map()).values()],
    note: graph.truncated
      ? "The request map reached its analysis limit. Narrow the source tree or review the most relevant routes first."
      : map.note || null,
  };
}
