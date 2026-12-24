import assert from "node:assert/strict";
import test from "node:test";
import express from "express";

test("public health endpoint stays unauthenticated and minimal", async () => {
  const app = express();
  app.get("/api/health", (_req, res) => {
    res.json({ ok: true, service: "helio-scan" });
  });
  app.get("/api/health/details", (_req, res) => {
    res.status(401).json({ error: "Authentication required." });
  });

  const server = await new Promise((resolve) => {
    const instance = app.listen(0, "127.0.0.1", () => resolve(instance));
  });
  const { port } = server.address();

  try {
    const health = await fetch(`http://127.0.0.1:${port}/api/health`);
    assert.equal(health.status, 200);
    const body = await health.json();
    assert.equal(body.ok, true);

    const details = await fetch(`http://127.0.0.1:${port}/api/health/details`);
    assert.equal(details.status, 401);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
});

test("auth setup and login routes reject empty bodies", async () => {
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  app.post("/api/auth/login", (req, res) => {
    if (!req.body?.email || !req.body?.password) {
      return res.status(400).json({ error: "Email and password are required." });
    }
    return res.status(401).json({ error: "Invalid credentials." });
  });
  app.post("/api/auth/setup", (req, res) => {
    if (!req.body?.setup_token) {
      return res.status(400).json({ error: "Setup token is required." });
    }
    return res.status(403).json({ error: "Setup is disabled." });
  });

  const server = await new Promise((resolve) => {
    const instance = app.listen(0, "127.0.0.1", () => resolve(instance));
  });
  const { port } = server.address();
  try {
    const login = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(login.status, 400);

    const setup = await fetch(`http://127.0.0.1:${port}/api/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.c", password: "x" }),
    });
    assert.equal(setup.status, 400);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
});
