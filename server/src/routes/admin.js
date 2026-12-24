import fs from "node:fs";
import express from "express";
import { currentSessionToken } from "../auth.js";
import {
  addMembership,
  addProjectMember,
  createRole,
  createUser,
  deleteRole,
  deleteUser,
  deleteProject,
  listAllOrganizations,
  listAllProjects,
  listOpenSessions,
  listRoles,
  listUsers,
  listWorkspaceAudit,
  recordAudit,
  removeProjectMember,
  revokeSessionByHash,
  ROLE_PERMISSIONS,
  updateOrganization,
  updateRole,
  updateUser,
  userCan,
} from "../accounts.js";
import { reviewDir, workspaceDir } from "../config.js";
import { archiveReviewFindings } from "../library.js";
import { store } from "../store.js";
import { removeReviewRunner } from "../dynamic/android-runner-pool.js";

function requirePermission(req, res, ...permissions) {
  if (permissions.some((permission) => userCan(req.user, permission))) return true;
  res.status(403).json({ error: "You do not have permission." });
  return false;
}

function keepsAccess(user, nextRoleId = user.role, disabled = user.disabled) {
  if (disabled) return false;
  const role = listRoles().find((item) => item.id === nextRoleId);
  return Boolean(role?.permissions?.includes("users") && role?.permissions?.includes("roles"));
}

export function createAdminRoutes() {
  const router = express.Router();

  router.get("/roles", (req, res) => {
    if (!requirePermission(req, res, "roles", "users")) return;
    res.json({ roles: listRoles(), permissions: ROLE_PERMISSIONS });
  });

  router.post("/roles", (req, res) => {
    if (!requirePermission(req, res, "roles")) return;
    try {
      const role = createRole({ name: req.body?.name, permissions: req.body?.permissions });
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "role.create",
        targetType: "role",
        targetId: role.id,
        metadata: { name: role.name, permissions: role.permissions },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      res.status(201).json({ role });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not create role." });
    }
  });

  router.patch("/roles/:id", (req, res) => {
    if (!requirePermission(req, res, "roles")) return;
    try {
      const role = updateRole(req.params.id, { name: req.body?.name, permissions: req.body?.permissions });
      if (!role) return res.status(404).json({ error: "Role not found." });
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "role.update",
        targetType: "role",
        targetId: role.id,
        metadata: { name: role.name, permissions: role.permissions },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      res.json({ role });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not update role." });
    }
  });

  router.delete("/roles/:id", (req, res) => {
    if (!requirePermission(req, res, "roles")) return;
    try {
      const existing = listRoles().find((role) => role.id === req.params.id);
      if (!existing) return res.status(404).json({ error: "Role not found." });
      deleteRole(req.params.id);
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "role.delete",
        targetType: "role",
        targetId: req.params.id,
        metadata: { name: existing.name },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      res.json({ ok: true });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not delete role." });
    }
  });

  router.get("/users", (req, res) => {
    if (!requirePermission(req, res, "users")) return;
    res.json({ users: listUsers() });
  });

  router.post("/users", (req, res) => {
    if (!requirePermission(req, res, "users")) return;
    try {
      const user = createUser({
        name: req.body?.name,
        email: req.body?.email,
        password: req.body?.password,
        role: req.body?.role || "member",
      });
      if (req.user.org_id) addMembership(req.user.org_id, user.id, "member");
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "user.create",
        targetType: "user",
        targetId: user.id,
        metadata: { email: user.email, role: user.role },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      res.status(201).json({ user });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not create user." });
    }
  });

  router.patch("/users/:id", (req, res) => {
    if (!requirePermission(req, res, "users")) return;
    const users = listUsers();
    const target = users.find((user) => user.id === req.params.id);
    if (!target) return res.status(404).json({ error: "User not found." });
    const nextRole = Object.prototype.hasOwnProperty.call(req.body || {}, "role") ? req.body.role : target.role;
    const nextDisabled = Object.prototype.hasOwnProperty.call(req.body || {}, "disabled") ? req.body.disabled === true : target.disabled;
    const others = users.filter((user) => user.id !== target.id && keepsAccess(user));
    if (keepsAccess(target) && !keepsAccess(target, nextRole, nextDisabled) && !others.length) {
      return res.status(409).json({ error: "Keep at least one active user who can manage users and roles." });
    }
    try {
      const user = updateUser(req.params.id, req.body || {});
      const changed = Object.keys(req.body || {}).filter((key) => key !== "password");
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: req.body?.password ? "user.password_reset" : "user.update",
        targetType: "user",
        targetId: req.params.id,
        metadata: { email: target.email, ...(changed.length ? { patch: changed } : {}) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      res.json({ user });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not update user." });
    }
  });

  router.delete("/users/:id", (req, res) => {
    if (!requirePermission(req, res, "users")) return;
    const users = listUsers();
    const target = users.find((user) => user.id === req.params.id);
    if (!target) return res.status(404).json({ error: "User not found." });
    if (target.id === req.user.id) {
      return res.status(409).json({ error: "You cannot delete your own account." });
    }
    const others = users.filter((user) => user.id !== target.id && keepsAccess(user));
    if (keepsAccess(target) && !others.length) {
      return res.status(409).json({ error: "Keep at least one active user who can manage users and roles." });
    }
    try {
      deleteUser(req.params.id);
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "user.delete",
        targetType: "user",
        targetId: req.params.id,
        metadata: { email: target.email, role: target.role },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ ok: true });
    } catch (error) {
      return res.status(error.status || 400).json({ error: error.message || "Could not delete user." });
    }
  });

  router.get("/audit", (req, res) => {
    if (!requirePermission(req, res, "log")) return;
    res.json({ events: listWorkspaceAudit(Number(req.query.limit) || 500) });
  });

  router.get("/usage", (req, res) => {
    if (!requirePermission(req, res, "log", "settings")) return;
    const events = store.list()
      .filter((review) => review.status !== "draft")
      .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")))
      .slice(0, 500)
      .map((review) => {
        const usage = review.usage || {};
        return {
          id: review.id,
          filename: review.filename || null,
          project: review.project || null,
          status: review.status || null,
          created_at: review.created_at || null,
          completed_at: review.completed_at || null,
          actor_name: review.created_by_name || null,
          provider: review.ai_provider || review.review_provider || null,
          model: review.ai_model || review.review_model || null,
          review_mode: review.review_mode || review.review_mode_requested || null,
          calls: Number(usage.calls) || 0,
          prompt_tokens: Number(usage.prompt_tokens) || 0,
          completion_tokens: Number(usage.completion_tokens) || 0,
          total_tokens: Number(usage.total_tokens) || 0,
          cache_read_tokens: Number(usage.cache_read_tokens) || 0,
          cost_usd: Number(usage.cost_usd) || 0,
          cost_estimated: Boolean(usage.cost_estimated),
          unpriced_calls: Number(usage.unpriced_calls) || 0,
          models: usage.models && typeof usage.models === "object" ? usage.models : {},
        };
      });
    res.json({ events });
  });

  router.get("/sessions", (req, res) => {
    if (!requirePermission(req, res, "sessions")) return;
    res.json({ sessions: listOpenSessions(currentSessionToken(req)) });
  });

  router.delete("/sessions/:id", (req, res) => {
    if (!requirePermission(req, res, "sessions")) return;
    const target = listOpenSessions(currentSessionToken(req)).find((session) => session.id === req.params.id);
    if (!target || !revokeSessionByHash(req.params.id)) {
      return res.status(404).json({ error: "Session not found." });
    }
    recordAudit({
      orgId: req.user.org_id || null,
      actorId: req.user.id,
      action: "session.revoke",
      targetType: "user",
      targetId: target.user_id,
      metadata: { email: target.user_email, current: target.current },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    res.json({ ok: true, current: target.current });
  });

  router.use("/projects", (req, res, next) => {
    if (req.user?.role !== "admin") return res.status(403).json({ error: "Administrator access required." });
    return next();
  });
  router.use("/organizations", (req, res, next) => {
    if (req.user?.role !== "admin") return res.status(403).json({ error: "Administrator access required." });
    return next();
  });

  router.get("/projects", (req, res) => {
    // A project only exists for the people using it while it still has at
    // least one review. Projects left behind after their last review was
    // deleted are ghosts: hide them from the admin list instead of showing
    // rows that can never be opened.
    const reviewCounts = new Map();
    for (const review of store.list()) {
      if (!review.project_id) continue;
      reviewCounts.set(review.project_id, (reviewCounts.get(review.project_id) || 0) + 1);
    }
    const projects = listAllProjects()
      .filter((project) => reviewCounts.has(project.id))
      .map((project) => ({ ...project, review_count: reviewCounts.get(project.id) || 0 }));
    res.json({ projects });
  });

  router.get("/organizations", (req, res) => {
    const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
    const organizations = listAllOrganizations().map((organization) => ({
      ...organization,
      scans_30d: store.countForOrg(organization.id, since),
      scans_total: store.countForOrg(organization.id),
    }));
    res.json({ organizations });
  });

  router.patch("/organizations/:id", (req, res) => {
    try {
      const organization = updateOrganization(req.params.id, req.body || {});
      if (!organization) return res.status(404).json({ error: "Organization not found." });
      recordAudit({
        orgId: organization.id,
        actorId: req.user.id,
        action: "organization.update",
        targetType: "organization",
        targetId: organization.id,
        metadata: { patch: Object.keys(req.body || {}) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
      res.json({
        organization: {
          ...organization,
          scans_30d: store.countForOrg(organization.id, since),
          scans_total: store.countForOrg(organization.id),
        },
      });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not update organization." });
    }
  });

  router.post("/projects/:id/members", (req, res) => {
    try {
      const project = addProjectMember(req.params.id, req.body?.email);
      res.json({ project });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not add member." });
    }
  });

  router.delete("/projects/:id/members/:userId", (req, res) => {
    const project = removeProjectMember(req.params.id, req.params.userId);
    if (!project) return res.status(404).json({ error: "Project not found." });
    res.json({ project });
  });

  router.delete("/projects/:id", async (req, res) => {
    const project = listAllProjects().find((item) => item.id === req.params.id);
    if (!project) return res.status(404).json({ error: "Project not found." });
    const reviews = store.list().filter((review) => review.project_id === project.id);
    if (reviews.some((review) => ["queued", "running"].includes(review.status))) {
      return res.status(409).json({ error: "Cancel active reviews before deleting this project." });
    }
    for (const review of reviews) {
      try { archiveReviewFindings(review.id, { review }); } catch { /* ignore */ }
      try { await removeReviewRunner(review.id); } catch { /* ignore */ }
      store.delete(review.id);
      fs.rmSync(reviewDir(review.id), { recursive: true, force: true });
      fs.rmSync(workspaceDir(review.id), { recursive: true, force: true });
    }
    deleteProject(project.id);
    recordAudit({
      orgId: project.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "project.delete",
      targetType: "project",
      targetId: project.id,
      metadata: { deleted_reviews: reviews.length },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    res.json({ ok: true, deleted_reviews: reviews.length });
  });

  return router;
}
