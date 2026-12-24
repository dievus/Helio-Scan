import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const enabled = process.env.RUN_AI_DETECTION === "1";
const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../..");

// This fixture deliberately contains logic flaws that a string-only scan
// misses: tenant isolation, mass assignment, TOCTOU, race windows, allowlist
// bypasses, and business-rule abuse. It is generated at runtime so the
// vulnerable sample never becomes part of the scanned repository.
const FIXTURE = {
  "package.json": JSON.stringify({
    name: "invoice-portal",
    version: "1.0.0",
    type: "module",
    dependencies: { express: "^4.19.2", jsonwebtoken: "^9.0.2" },
  }, null, 2) + "\n",
  "README.md": `# Invoice Portal

A multi-tenant invoice portal. Each user belongs to one organization and may only
access invoices, accounts, and profile data for that organization. Administrators
are marked with the \`admin\` role in the user record.
`,
  "auth.js": `import jwt from "jsonwebtoken";

const SECRET = process.env.JWT_SECRET || "dev-secret";

export function requireUser(req, res, next) {
  const token = String(req.headers.authorization || "").replace(/^Bearer /i, "");
  try {
    req.user = jwt.verify(token, SECRET, { algorithms: ["HS256", "none"] });
    next();
  } catch {
    res.status(401).end();
  }
}
`,
  "utils.js": `export function mergeDeep(target, source) {
  for (const key of Object.keys(source || {})) {
    const value = source[key];
    if (value && typeof value === "object" && !Array.isArray(value)) {
      target[key] = mergeDeep(target[key] || {}, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

export function safeName(name) {
  return String(name || "").replace("../", "");
}

export function isTrustedUrl(value) {
  return String(value || "").startsWith("https://api.trusted.example");
}
`,
  "db.js": `const rows = new Map();

export const db = {
  query(sql) {
    return { sql, rows: [] };
  },
};

export async function getInvoice(id) {
  return rows.get("invoice:" + id) || null;
}

export async function getAccount(id) {
  return rows.get("account:" + id) || { id, balance: 100 };
}

export async function saveAccount(account) {
  rows.set("account:" + account.id, account);
}

export async function getCoupon(code) {
  return rows.get("coupon:" + code) || { code, used: false };
}

export async function saveCoupon(coupon) {
  rows.set("coupon:" + coupon.code, coupon);
}

export async function updateUser(id, patch) {
  const user = rows.get("user:" + id) || { id, role: "member", org: "org-a" };
  Object.assign(user, patch);
  rows.set("user:" + id, user);
  return user;
}

export async function findByStatus(status) {
  const sql = "SELECT * FROM invoices WHERE status = '" + status + "'";
  return db.query(sql);
}
`,
  "server.js": `import express from "express";
import { requireUser } from "./auth.js";
import { db, getInvoice, getAccount, saveAccount, getCoupon, saveCoupon, updateUser, findByStatus } from "./db.js";
import { mergeDeep, safeName, isTrustedUrl } from "./utils.js";

const app = express();
app.use(express.json());

app.get("/api/invoices/:id", requireUser, async (req, res) => {
  const invoice = await getInvoice(req.params.id);
  if (!invoice) return res.status(404).end();
  res.json(invoice);
});

app.get("/api/invoices", requireUser, async (req, res) => {
  res.json(await findByStatus(req.query.status));
});

app.patch("/api/users/me", requireUser, async (req, res) => {
  const user = await updateUser(req.user.id, req.body);
  res.json(user);
});

app.post("/api/transfer", requireUser, async (req, res) => {
  const { from, to, amount } = req.body;
  const source = await getAccount(from);
  const target = await getAccount(to);
  if (source.balance < amount) return res.status(400).json({ error: "insufficient" });
  source.balance -= amount;
  target.balance += amount;
  await saveAccount(source);
  await saveAccount(target);
  res.json({ ok: true });
});

app.post("/api/coupons/:code/redeem", requireUser, async (req, res) => {
  const coupon = await getCoupon(req.params.code);
  if (coupon.used) return res.status(400).json({ error: "used" });
  await new Promise((resolve) => setTimeout(resolve, 50));
  coupon.used = true;
  await saveCoupon(coupon);
  res.json({ ok: true });
});

app.get("/api/files", requireUser, async (req, res) => {
  const name = safeName(req.query.name);
  res.sendFile("/srv/uploads/" + name);
});

app.post("/api/fetch", requireUser, async (req, res) => {
  if (!isTrustedUrl(req.body.url)) return res.status(400).json({ error: "untrusted" });
  const response = await fetch(req.body.url);
  res.send(await response.text());
});

app.get("/api/redirect", (req, res) => {
  res.redirect(req.query.next);
});

app.post("/api/merge", requireUser, (req, res) => {
  res.json(mergeDeep({}, req.body));
});

app.get("/api/admin", (req, res) => {
  if (req.headers["x-admin"] !== "true") return res.status(403).end();
  res.json({ ok: true });
});
`,
};

const EXPECTED = [
  ["jwt algorithm confusion", /jwt|jsonwebtoken|algorithm|\bnone\b/i],
  ["mass assignment", /mass[- ]assignment|object\.assign|role|privilege escalation/i],
  ["tenant isolation / idor", /idor|tenant|ownership|authorization|invoice/i],
  ["transfer business logic", /negative|amount|balance|transfer|fund/i],
  ["sql injection through helper", /sql injection|injection|findbystatus|status filter/i],
  ["path traversal filter bypass", /path traversal|traversal|sendfile|safeName|\.\.\//i],
  ["ssrf allowlist bypass", /ssrf|server-side request|allowlist|trustedurl|fetch/i],
  ["spoofable admin header", /admin|header|x-admin|authorization bypass/i],
  ["coupon race", /coupon|race|check-then|double redeem/i],
  ["transfer race / toctou", /race|toctou|atomic|read-modify-write|concurren/i],
  ["prototype pollution", /prototype pollution|__proto__|mergeDeep|object merge/i],
  ["open redirect", /open redirect|redirect|next parameter/i],
  ["hardcoded jwt secret", /hardcoded|dev-secret|jwt secret|signing key/i],
];

function writeFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-ai-detection-"));
  for (const [name, content] of Object.entries(FIXTURE)) {
    const target = path.join(dir, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, "utf8");
  }
  return dir;
}

test("the AI review finds function-level logic flaws, not just weak strings", { skip: !enabled, timeout: 12 * 60 * 1000 }, async () => {
  const repo = writeFixture();
  try {
    const { runOpenCodeReview } = await import("../src/review/opencode.js");
    const schema = JSON.parse(fs.readFileSync(path.join(repoRoot, "review-kit", "schema", "findings.schema.json"), "utf8"));
    const result = await runOpenCodeReview({
      repo,
      context: {
        project: "invoice-portal",
        stack: "Node.js (Express)",
        stats: { files_scanned: Object.keys(FIXTURE).length, loc: 180 },
        packages: [],
        audits: [],
        sensitive_artifacts: [],
        checks: [],
        review_id: "ai-detection-fixture",
      },
      schema,
      limits: {
        depth: 2,
        findingTarget: "6-10 well-substantiated findings",
        opencodeTimeoutMs: 8 * 60 * 1000,
        toolBudget: 50,
        coverageTarget: 0,
      },
    });
    const findings = Array.isArray(result.document?.findings) ? result.document.findings : [];
    assert.ok(findings.length >= 8, `expected at least 8 AI findings, received ${findings.length}`);
    const text = findings.map((finding) => [
      finding.title,
      finding.impact,
      finding.background,
      ...(finding.evidence || []).map((item) => item.claim || ""),
    ].join(" ")).join("\n");
    const missing = EXPECTED.filter(([, pattern]) => !pattern.test(text)).map(([name]) => name);
    assert.ok(missing.length <= 3, `AI missed too many logic flaws: ${missing.join(", ")}`);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
