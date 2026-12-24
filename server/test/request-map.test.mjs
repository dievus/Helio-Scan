import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { buildRequestMap, mergeRequestMapDynamic } from "../src/review/request-map.js";

function fixture(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-request-map-"));
  for (const [name, content] of Object.entries(files)) {
    const target = path.join(root, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
  }
  return root;
}

test("maps Express routes, parameters, headers, cookies, and sinks", () => {
  const repo = fixture({
    "server/app.js": `
const express = require('express');
const app = express();
app.get('/api/notes/:id', requireAuth, async (req, res) => {
  const id = req.params.id;
  const q = req.query.q;
  const session = req.cookies.session;
  const auth = req.headers.authorization;
  const userId = validate(id);
  const rows = await db.query("SELECT * FROM notes WHERE id = ? AND title LIKE '%" + q + "%'", [userId]);
  await fetch('https://api.example.com/enrich?q=' + q);
  res.set('X-Trace', 'on');
  res.cookie('last_note', id);
  res.json(rows);
});
app.post('/api/notes', requireAuth, (req, res) => {
  const title = req.body.title;
  db.query("INSERT INTO notes (title) VALUES ('" + title + "')");
  res.json({ ok: true });
});
`,
  });
  const map = buildRequestMap({ repo });
  assert.ok(map.summary.routes >= 2);
  assert.ok(map.nodes.some((node) => node.type === "route" && node.label === "GET /api/notes/:id"));
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "q" && node.data.kind === "query"));
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "id" && node.data.kind === "path"));
  assert.ok(map.nodes.some((node) => node.type === "header" && node.label === "authorization"));
  assert.ok(map.nodes.some((node) => node.type === "cookie" && node.label === "session"));
  assert.ok(map.nodes.some((node) => node.type === "header" && node.label === "X-Trace" && node.data.sets >= 1));
  assert.ok(map.nodes.some((node) => node.type === "cookie" && node.label === "last_note" && node.data.sets >= 1));
  assert.ok(map.flows.some((flow) => String(flow.destination || "").includes("SQL table notes")));
  assert.ok(map.flows.some((flow) => String(flow.destination || "").includes("HTTP api.example.com/enrich")));
  assert.ok(map.flows.some((flow) => flow.steps.some((step) => step.kind === "sink" && step.detail === "sql")));
});

test("maps routes across Python, Java, PHP, Go, Ruby, and .NET", () => {
  const repo = fixture({
    "app.py": `
@app.get('/py/{id}')
def py(id: str, q: str = Query(None)):
    value = request.args.get('q')
    db.execute("SELECT * FROM py WHERE id = '" + value + "'")
`,
    "Controller.java": `
@RestController
public class Controller {
  @GetMapping("/java/{id}")
  public String java(@PathVariable("id") String id, @RequestParam("q") String q) {
    return jdbcTemplate.query("SELECT * FROM java_notes WHERE id = '" + q + "'");
  }
}
`,
    "routes.php": `
Route::get('/php', function () {
  $q = $_GET['q'];
  mysqli_query($db, "SELECT * FROM php_notes WHERE id = " . $q);
});
`,
    "main.go": `
func main() {
  r.GET("/go", func(c *gin.Context) {
    q := c.Query("q")
    db.Query("SELECT * FROM go_notes WHERE id = " + q)
  })
}
`,
    "routes.rb": `
get '/rb' do
  q = params[:q]
  ActiveRecord::Base.connection.execute("SELECT * FROM rb_notes WHERE id = " + q)
end
`,
    "Controller.cs": `
[HttpGet("/cs")]
public IActionResult Cs() {
  var q = Request.Query["q"];
  _db.Database.ExecuteSqlRaw("SELECT * FROM cs_notes WHERE id = " + q);
  return Ok();
}
`,
  });
  const map = buildRequestMap({ repo });
  const labels = map.nodes.filter((node) => node.type === "route").map((node) => node.label);
  for (const route of ["GET /py/{id}", "GET /java/{id}", "GET /php", "GET /go", "GET /rb", "GET /cs"]) {
    assert.ok(labels.includes(route), `missing route ${route}: ${labels.join(", ")}`);
  }
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "q"));
});

test("imports OpenAPI parameters, request bodies, and response headers", () => {
  const repo = fixture({
    "openapi.json": JSON.stringify({
      openapi: "3.0.0",
      paths: {
        "/pets": {
          get: {
            parameters: [
              { in: "query", name: "limit" },
              { in: "header", name: "X-Request-Id" },
              { in: "cookie", name: "session" },
            ],
            responses: { 200: { headers: { "X-Rate-Limit": { schema: { type: "integer" } } } } },
          },
          post: {
            requestBody: { content: { "application/json": { schema: { properties: { name: {}, age: {} } } } } },
            responses: { 201: {} },
          },
        },
      },
    }),
  });
  const map = buildRequestMap({ repo });
  assert.ok(map.nodes.some((node) => node.type === "route" && node.label === "GET /pets"));
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "limit" && node.data.kind === "query"));
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "name" && node.data.kind === "body"));
  assert.ok(map.nodes.some((node) => node.type === "header" && node.label === "X-Rate-Limit"));
});

test("merges observed routes, query parameters, headers, and cookies", () => {
  const repo = fixture({
    "app.js": `app.get('/api/notes/:id', (req, res) => { res.json({}); });`,
  });
  const map = buildRequestMap({ repo });
  const merged = mergeRequestMapDynamic(map, {
    web_scan: {
      modules: [{
        id: "discovery",
        observations: [{
          type: "request",
          url: "http://127.0.0.1:3000/api/notes/1?debug=1",
          method: "GET",
          headers: { Authorization: "Bearer redacted" },
          cookies: { session: "redacted" },
        }, {
          type: "request_map",
          urls: ["http://127.0.0.1:3000/search?name=alice"],
          query_points: [{ url: "http://127.0.0.1:3000/items?page=2", name: "page" }],
          forms: [{ action: "http://127.0.0.1:3000/login", fields: [{ name: "username" }, { name: "password" }] }],
        }],
      }],
    },
  });
  assert.ok(merged.nodes.some((node) => node.type === "route" && node.label === "GET /api/notes/:id" && node.data.observed));
  assert.equal(merged.nodes.some((node) => node.type === "route" && node.label === "GET /api/notes/1"), false);
  assert.ok(merged.nodes.some((node) => node.type === "input" && node.data.name === "debug" && node.data.observed));
  assert.ok(merged.nodes.some((node) => node.type === "header" && node.label === "Authorization" && node.data.observed));
  assert.ok(merged.nodes.some((node) => node.type === "cookie" && node.label === "session" && node.data.observed));
  assert.ok(merged.nodes.some((node) => node.type === "route" && node.data.path === "/search" && node.data.host === "127.0.0.1:3000" && node.data.observed));
  assert.ok(merged.nodes.some((node) => node.type === "input" && node.data.name === "page" && node.data.observed));
  assert.ok(merged.nodes.some((node) => node.type === "input" && node.data.name === "username" && node.data.observed));
  assert.equal(JSON.stringify(merged).includes("Bearer redacted"), false);
});

test("adds Android deep links and providers without pretending they are HTTP routes", () => {
  const repo = fixture({ "README.md": "fixture" });
  const map = buildRequestMap({
    repo,
    context: {
      apk: {
        components: {
          activities: [{
            name: "com.example.Main",
            exported: true,
            intent_filters: [{ data: [{ scheme: "example", host: "app", path: "/open" }] }],
          }],
          providers: [{ name: "com.example.Notes", authorities: ["com.example.notes"], exported: true }],
        },
        dex: { urls: ["https://api.example.com/v1"] },
      },
    },
  });
  assert.ok(map.nodes.some((node) => node.type === "deeplink" && node.label === "example://app/open"));
  assert.ok(map.nodes.some((node) => node.type === "provider" && node.label === "content://com.example.notes"));
  assert.ok(map.nodes.some((node) => node.type === "endpoint" && node.data.url === "https://api.example.com/v1"));
});

test("imports YAML OpenAPI documents", () => {
  const repo = fixture({
    "openapi.yaml": `
openapi: 3.0.0
paths:
  /health:
    get:
      parameters:
        - in: query
          name: verbose
      responses:
        "200":
          headers:
            X-Health-Version:
              schema:
                type: string
`,
  });
  const map = buildRequestMap({ repo });
  assert.ok(map.nodes.some((node) => node.type === "route" && node.label === "GET /health"));
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "verbose"));
  assert.ok(map.nodes.some((node) => node.type === "header" && node.label === "X-Health-Version"));
});

test("catalogs Swift header and cookie surfaces", () => {
  const repo = fixture({
    "App.swift": `
let request = URLRequest(url: URL(string: "https://api.example.com/v1")!)
request.setValue("Bearer redacted", forHTTPHeaderField: "Authorization")
let cookie = HTTPCookie(properties: [.name: "session", .value: "redacted"])
URLSession.shared.dataTask(with: request)
`,
  });
  const map = buildRequestMap({ repo });
  assert.ok(map.nodes.some((node) => node.type === "header" && node.label === "Authorization"));
  assert.ok(map.nodes.some((node) => node.type === "cookie" && node.label === "session"));
});

test("resolves named route handlers across files", () => {
  const repo = fixture({
    "main.go": `
func main() {
  r.GET("/go/:id", handleGo)
}
func handleGo(c *gin.Context) {
  q := c.Query("q")
  db.Query("SELECT * FROM go_notes WHERE id = " + q)
}
`,
  });
  const map = buildRequestMap({ repo });
  assert.ok(map.nodes.some((node) => node.type === "route" && node.label === "GET /go/:id"));
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "q"));
  assert.ok(map.flows.some((flow) => String(flow.destination || "").includes("SQL table go_notes")));
});

test("resolves a named handler from another file", () => {
  const repo = fixture({
    "routes.js": `const express = require('express'); const app = express(); app.get('/cross', handleCross);`,
    "handlers.js": `function handleCross(req, res) { const q = req.query.q; db.query("SELECT * FROM cross_notes WHERE id = " + q); }`,
  });
  const map = buildRequestMap({ repo });
  assert.ok(map.nodes.some((node) => node.type === "route" && node.label === "GET /cross"));
  assert.ok(map.nodes.some((node) => node.type === "input" && node.data.name === "q"));
  assert.ok(map.flows.some((flow) => String(flow.destination || "").includes("SQL table cross_notes")));
  const source = map.flows.flatMap((flow) => flow.steps).find((step) => step.kind === "source");
  assert.equal(source?.file, "handlers.js");
});
