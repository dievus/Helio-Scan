import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const { routeControlFindings } = await import("../src/review/route-controls.js");

function fixture(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-route-controls-"));
  for (const [name, contents] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, contents);
  }
  return root;
}

test("credits an app-level limiter and a mounted auth guard", () => {
  const root = fixture({
    "index.js": `
      const express = require("express");
      const rateLimit = require("express-rate-limit");
      const { requireAuth } = require("./auth.js");
      const { createAdminRoutes } = require("./admin.js");
      const app = express();
      app.use("/api", rateLimit({ windowMs: 60000, limit: 100 }));
      app.use("/api/admin", requireAuth, createAdminRoutes());
    `,
    "auth.js": "function requireAuth(req, res, next) { next(); }\nmodule.exports = { requireAuth };\n",
    "admin.js": `
      const express = require("express");
      const fs = require("fs");
      const { validate } = require("./validate.js");
      function createAdminRoutes() {
        const router = express.Router();
        router.post("/settings", validate, (req, res) => {
          fs.writeFileSync("settings.json", req.body.value);
          res.end();
        });
        return router;
      }
      module.exports = { createAdminRoutes };
    `,
    "validate.js": "function validate(req, res, next) { next(); }\nmodule.exports = { validate };\n",
  });

  const result = routeControlFindings({ repo: root });
  assert.equal(result.summary.routes, 1);
  assert.equal(result.findings.length, 0);
  assert.equal(result.observations[0].path, "/api/admin/settings");
  assert.equal(result.observations[0].controls.rate, true);
  assert.equal(result.observations[0].controls.auth, true);
  assert.equal(result.observations[0].controls.validation, true);
});

test("flags an object route with no ownership filter", () => {
  const root = fixture({
    "accounts.js": `
      const express = require("express");
      const db = require("./db.js");
      const router = express.Router();
      router.get("/accounts/:id", (req, res) => {
        db.query("select * from accounts where id = ?", [req.params.id]);
        res.end();
      });
      module.exports = { router };
    `,
  });

  const result = routeControlFindings({ repo: root });
  const keys = result.findings.map((finding) => finding.rule_id);
  assert.ok(keys.includes("det.route.idor"));
  assert.equal(result.observations[0].params[0], "id");
});

test("credits an ownership filter in the handler", () => {
  const root = fixture({
    "accounts.js": `
      const express = require("express");
      const db = require("./db.js");
      const router = express.Router();
      router.get("/accounts/:id", (req, res) => {
        db.query("select * from accounts where id = ? and user_id = ?", [req.params.id, req.user.id]);
        res.end();
      });
      module.exports = { router };
    `,
  });

  const result = routeControlFindings({ repo: root });
  const keys = result.findings.map((finding) => finding.rule_id);
  assert.ok(!keys.includes("det.route.idor"));
  assert.equal(result.observations[0].controls.ownership, true);
});

test("flags mass assignment of an authorization field", () => {
  const root = fixture({
    "profile.js": `
      const express = require("express");
      const db = require("./db.js");
      const router = express.Router();
      router.post("/profile", (req, res) => {
        db.query("update users set role = ? where id = ?", [req.body.role, req.user.id]);
        res.end();
      });
      module.exports = { router };
    `,
  });

  const result = routeControlFindings({ repo: root });
  assert.ok(result.findings.some((finding) => finding.rule_id === "det.route.mass_assignment"));
});

test("does not flag mass assignment when the handler allowlists fields", () => {
  const root = fixture({
    "profile.js": `
      const express = require("express");
      const db = require("./db.js");
      const router = express.Router();
      router.post("/profile", (req, res) => {
        const { email } = pick(req.body, ["email"]);
        db.query("update users set email = ? where id = ?", [email, req.user.id]);
        res.end();
      });
      module.exports = { router };
    `,
  });

  const result = routeControlFindings({ repo: root });
  assert.ok(!result.findings.some((finding) => finding.rule_id === "det.route.mass_assignment"));
});

test("flags a sensitive route with no rate limit or auth in its chain", () => {
  const root = fixture({
    "unsafe.js": `
      const express = require("express");
      const fs = require("fs");
      const router = express.Router();
      router.post("/import", (req, res) => {
        fs.readFileSync(req.body.path);
        res.end();
      });
      module.exports = { router };
    `,
  });

  const result = routeControlFindings({ repo: root });
  assert.equal(result.summary.routes, 1);
  const keys = result.findings.map((finding) => finding.rule_id);
  assert.ok(keys.includes("det.route.rate_limit"));
  assert.ok(keys.includes("det.route.auth"));
  assert.equal(result.observations[0].path, "/import");
});
