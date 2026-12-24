import express from "express";
import fs from "node:fs";
import path from "node:path";
import { canAccessProject, canManageProject, findProjectById, recordAudit } from "../accounts.js";
import { config } from "../config.js";
import { databaseEnabled } from "../db/index.js";
import { canRevealVault, countVaultEntries, deleteVaultEntry, deleteVaultScope, getVaultEntry, listVaultEntries, purgeTestFixtureVaultEntries, revealVaultEntry, storeVaultEntries } from "../vault.js";

function canViewReview(user, review) {
  if (!user || !review) return false;
  if (!user) return false;
  if (user.role === "admin") return true;
  return Boolean(review.project_id && canAccessProject(user, review.project_id));
}

function canManageReview(user, review) {
  if (!user || !review) return false;
  if (user.role === "admin") return true;
  if (review.created_by && review.created_by === user.id) return true;
  return Boolean(review.project_id && canManageProject(user, review.project_id));
}

function reviewLabel(review) {
  return review?.app_name || review?.project || review?.filename || review?.id || "Review";
}

export function createVaultRoutes({ store }) {
  const router = express.Router();

  router.post("/", (req, res) => {
    if (!databaseEnabled()) return res.status(503).json({ error: "The encrypted vault requires PostgreSQL." });
    const reviewId = String(req.body?.review_id || "").trim();
    const projectId = String(req.body?.project_id || "").trim();
    let review = null;
    if (reviewId) {
      review = store.get(reviewId);
      if (!review || !canViewReview(req.user, review)) return res.status(404).json({ error: "Review not found." });
      if (!canManageReview(req.user, review)) {
        return res.status(403).json({ error: "Only the project owner or an administrator can add a vault entry." });
      }
    } else if (projectId) {
      if (!canManageProject(req.user, projectId)) {
        return res.status(403).json({ error: "Only the project owner or an administrator can add a vault entry." });
      }
      review = store.list()
        .filter((item) => item.project_id === projectId && canViewReview(req.user, item))
        .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")))[0] || null;
      if (!review) return res.status(400).json({ error: "Create a review in this project before adding a manual vault entry." });
    } else {
      return res.status(400).json({ error: "A review or project scope is required." });
    }
    const value = String(req.body?.value ?? "");
    if (!value.trim()) return res.status(400).json({ error: "Enter a value to store." });
    if (value.length > 2 * 1024 * 1024) return res.status(413).json({ error: "The value is too large for the vault." });
    const kind = String(req.body?.kind || "manual").trim().slice(0, 120) || "manual";
    const label = String(req.body?.label || "Manual entry").trim().slice(0, 300) || "Manual entry";
    const notes = String(req.body?.notes || "").trim().slice(0, 1000) || null;
    const entry = {
      source: "manual",
      kind,
      label,
      value,
      encoding: "utf8",
      metadata: {
        manual: true,
        added_by: req.user.name || req.user.email || "user",
        notes,
      },
    };
    const stored = storeVaultEntries({ review, entries: [entry] });
    if (!stored.stored) return res.status(409).json({ error: "That value is already stored for this review." });
    store.update(review.id, { vault_secret_count: (Number(review.vault_secret_count) || 0) + stored.stored });
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "vault.create",
      targetType: "vault_entry",
      targetId: stored.entries[0]?.id || null,
      metadata: { review_id: review.id, source: "manual", kind, label },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(201).json({ entry: stored.entries[0] || null });
  });

  router.get("/", (req, res) => {
    const reviewId = String(req.query.review_id || "").trim();
    if (!reviewId) {
      return res.status(400).json({ error: "A review_id is required; the Vault is scoped to a single scan." });
    }
    const review = store.get(reviewId);
    if (!review || !canViewReview(req.user, review)) return res.status(404).json({ error: "Review not found." });
    const project = review.project_id ? findProjectById(review.project_id) : null;
    const entries = listVaultEntries([review.id]).map((entry) => ({
      ...entry,
      review_label: reviewLabel(review),
      project_name: project?.name || review?.project || null,
      placeholder: entry.metadata?.placeholder || null,
      can_reveal: canRevealVault(req.user, entry, project),
    }));
    return res.json({
      enabled: databaseEnabled(),
      scope: { project_id: review.project_id || null, review_id: review.id },
      entries,
      can_reveal_any: entries.some((entry) => entry.can_reveal),
    });
  });

  router.get("/:id/download", (req, res) => {
    const entry = getVaultEntry(String(req.params.id || ""));
    if (!entry) return res.status(404).json({ error: "Vault entry not found." });
    const review = store.get(entry.review_id);
    if (!canViewReview(req.user, review)) return res.status(404).json({ error: "Vault entry not found." });
    const project = entry.project_id ? findProjectById(entry.project_id) : null;
    if (!canRevealVault(req.user, entry, project)) {
      return res.status(403).json({ error: "Only an organization owner/admin or the project owner can download this file." });
    }
    const filename = path.basename(String(entry.label || `vault-${entry.id}`)).replace(/[^A-Za-z0-9._-]/g, "_") || `vault-${entry.id}`;
    recordAudit({
      orgId: entry.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "vault.download",
      targetType: "vault_entry",
      targetId: entry.id,
      metadata: { review_id: entry.review_id, source: entry.source, kind: entry.kind, label: entry.label },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    if (entry.encoding === "artifact") {
      const relative = String(entry.metadata?.artifact_path || "");
      const dataRoot = path.resolve(config.dataDir);
      const file = path.resolve(dataRoot, relative);
      if (!file.startsWith(`${dataRoot}${path.sep}`) || !fs.existsSync(file)) {
        return res.status(404).json({ error: "Stored artifact is no longer available." });
      }
      const stat = fs.statSync(file);
      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
      res.setHeader("Content-Length", String(stat.size));
      res.setHeader("Cache-Control", "no-store, max-age=0");
      res.setHeader("Pragma", "no-cache");
      return res.sendFile(file);
    }
    const revealed = revealVaultEntry(entry.id);
    if (!revealed) return res.status(404).json({ error: "Vault entry not found." });
    const buffer = revealed.encoding === "base64"
      ? Buffer.from(revealed.value, "base64")
      : Buffer.from(revealed.value, "utf8");
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Content-Length", String(buffer.length));
    res.setHeader("Cache-Control", "no-store, max-age=0");
    res.setHeader("Pragma", "no-cache");
    return res.send(buffer);
  });

  router.post("/cleanup", (req, res) => {
    if (!databaseEnabled()) return res.status(503).json({ error: "The encrypted vault requires PostgreSQL." });
    const reviewId = String(req.body?.review_id || "").trim();
    const projectId = String(req.body?.project_id || "").trim();
    if (!reviewId && !projectId) return res.status(400).json({ error: "A review or project is required." });
    if (reviewId) {
      const review = store.get(reviewId);
      if (!review || !canViewReview(req.user, review)) return res.status(404).json({ error: "Review not found." });
      if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can clean the Vault." });
    } else if (!canManageProject(req.user, projectId)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can clean the Vault." });
    }
    try {
      const removed = purgeTestFixtureVaultEntries({ reviewId: reviewId || null, projectId: reviewId ? null : projectId });
      const affected = reviewId
        ? [reviewId]
        : store.list().filter((review) => review.project_id === projectId).map((review) => review.id);
      for (const affectedReviewId of affected) {
        if (!store.get(affectedReviewId)) continue;
        store.update(affectedReviewId, { vault_secret_count: countVaultEntries(affectedReviewId) });
      }
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: "vault.cleanup_test_fixtures",
        targetType: reviewId ? "review" : "project",
        targetId: reviewId || projectId,
        metadata: { removed },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ removed });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/clear", (req, res) => {
    const projectId = String(req.body?.project_id || "").trim();
    const reviewId = String(req.body?.review_id || "").trim();
    if (!projectId && !reviewId) {
      return res.status(400).json({ error: "A project or review scope is required." });
    }
    let reviews = [];
    if (reviewId) {
      const review = store.get(reviewId);
      if (!canViewReview(req.user, review)) return res.status(404).json({ error: "Review not found." });
      const project = review.project_id ? findProjectById(review.project_id) : null;
      const allowed = req.user.role === "admin"
        || ["owner", "admin"].includes(req.user.org_role)
        || (project && project.owner_id === req.user.id)
        || Boolean(review.created_by && review.created_by === req.user.id);
      if (!allowed) return res.status(403).json({ error: "Only the project owner or an administrator can clear this Vault scope." });
      reviews = [review];
    } else {
      if (!canManageProject(req.user, projectId)) {
        return res.status(403).json({ error: "Only the project owner or an administrator can clear this Vault scope." });
      }
      reviews = store.list().filter((review) => review.project_id === projectId);
    }
    const deleted = deleteVaultScope({ reviewId: reviewId || null, projectId: reviewId ? null : projectId });
    for (const review of reviews) {
      store.update(review.id, { vault_secret_count: 0 });
    }
    recordAudit({
      orgId: req.user.org_id || null,
      actorId: req.user.id,
      action: "vault.clear",
      targetType: reviewId ? "review" : "project",
      targetId: reviewId || projectId,
      metadata: { deleted },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ deleted });
  });

  router.delete("/:id", (req, res) => {
    const entry = getVaultEntry(String(req.params.id || ""));
    if (!entry) return res.status(404).json({ error: "Vault entry not found." });
    const review = store.get(entry.review_id);
    if (!canViewReview(req.user, review)) return res.status(404).json({ error: "Vault entry not found." });
    const project = entry.project_id ? findProjectById(entry.project_id) : null;
    if (!canRevealVault(req.user, entry, project)) {
      return res.status(403).json({ error: "Only an organization owner/admin or the project owner can delete this value." });
    }
    if (!deleteVaultEntry(entry.id)) return res.status(404).json({ error: "Vault entry not found." });
    if (review) {
      const remaining = Math.max(0, (Number(review.vault_secret_count) || 0) - 1);
      store.update(review.id, { vault_secret_count: remaining });
    }
    recordAudit({
      orgId: entry.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "vault.delete",
      targetType: "vault_entry",
      targetId: entry.id,
      metadata: { review_id: entry.review_id, source: entry.source, kind: entry.kind, label: entry.label },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ deleted: true, id: entry.id });
  });

  router.post("/:id/reveal", (req, res) => {
    const entry = getVaultEntry(String(req.params.id || ""));
    if (!entry) return res.status(404).json({ error: "Vault entry not found." });
    const review = store.get(entry.review_id);
    if (!canViewReview(req.user, review)) return res.status(404).json({ error: "Vault entry not found." });
    const project = entry.project_id ? findProjectById(entry.project_id) : null;
    if (!canRevealVault(req.user, entry, project)) {
      return res.status(403).json({ error: "Only an organization owner/admin or the project owner can reveal this value." });
    }
    const revealed = revealVaultEntry(entry.id);
    if (!revealed) return res.status(404).json({ error: "Vault entry not found." });
    recordAudit({
      orgId: entry.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "vault.reveal",
      targetType: "vault_entry",
      targetId: entry.id,
      metadata: {
        review_id: entry.review_id,
        source: entry.source,
        kind: entry.kind,
        label: entry.label,
      },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    res.setHeader("Cache-Control", "no-store, max-age=0");
    res.setHeader("Pragma", "no-cache");
    return res.json({ entry: revealed });
  });

  return router;
}
