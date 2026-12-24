import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-admin-audit-"));
process.env.WORKSPACES_DIR = path.join(process.env.DATA_DIR, "workspaces");
process.env.DATABASE_URL = "";
process.env.VAULT_MASTER_KEY = crypto.randomBytes(32).toString("base64");

const {
  createSession,
  createUser,
  listOpenSessions,
  listWorkspaceAudit,
  recordAudit,
  revokeSessionByHash,
} = await import("../src/accounts.js");

test("application log hides secrets and sessions can be ended", () => {
  const user = createUser({
    name: "Ada",
    email: "ada@example.com",
    password: "Correct-horse-1!",
    role: "admin",
  });
  const token = createSession(user.id);
  const sessions = listOpenSessions(token);
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].current, true);
  assert.equal(String(sessions[0].id).includes(token), false);

  recordAudit({
    actorId: user.id,
    action: "user.password_reset",
    targetType: "user",
    targetId: user.id,
    metadata: { email: user.email, password: "Correct-horse-1!" },
  });
  const events = listWorkspaceAudit();
  assert.equal(JSON.stringify(events).includes("Correct-horse-1!"), false);
  assert.equal(events[0].action, "user.password_reset");
  assert.equal(events[0].metadata.email, "ada@example.com");
  assert.equal(events[0].actor_name, "Ada");

  assert.equal(revokeSessionByHash(sessions[0].id), true);
  assert.equal(listOpenSessions(token).length, 0);
});

test("roles can be created and updated", async () => {
  const { createRole, deleteRole, listRoles, updateRole, userCan } = await import("../src/accounts.js");
  const created = createRole({ name: "Reviewer", permissions: ["log", "library"] });
  assert.equal(created.builtin, false);
  assert.deepEqual(created.permissions, ["log", "library"]);
  const updated = updateRole(created.id, { name: "Review lead", permissions: ["log", "settings"] });
  assert.equal(updated.name, "Review lead");
  assert.deepEqual(updated.permissions, ["log", "settings"]);
  const reviewer = createUser({
    name: "Bea",
    email: "bea@example.com",
    password: "Correct-horse-1!",
    role: created.id,
  });
  assert.equal(userCan(reviewer, "settings"), true);
  assert.equal(userCan(reviewer, "users"), false);
  assert.equal(listRoles().some((role) => role.id === created.id && role.user_count === 1), true);
  assert.throws(() => deleteRole(created.id), /Reassign users/);
  assert.throws(() => updateRole("admin", { permissions: [] }), /manage users and roles/);
  assert.throws(() => deleteRole("admin"), /Built-in/);
});
