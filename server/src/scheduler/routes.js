import crypto from "node:crypto";
import express from "express";
import { isScanSpeed, SCAN_SPEEDS } from "../scan-speed.js";
import { canManageProject, findProjectById, listProjectsForUser } from "../accounts.js";
import { recordAudit } from "../accounts.js";
import { store } from "../store.js";
import { listSchedules, getSchedule, saveSchedule, deleteSchedule } from "./store.js";
import { listScheduleSources, projectSourceInfo, runSchedule, scheduleSourceDir } from "./engine.js";
import { nextRunAt, normalizeDays, normalizeTimezone } from "./schedule-time.js";
import { validateRepoUrl } from "../repo-import.js";

function schedulePayload(schedule) {
  return {
    ...schedule,
    source_dir: scheduleSourceDir(),
  };
}

function accessibleProjects(user) {
  return new Map(listProjectsForUser(user).map((project) => [project.id, project]));
}

export function createScheduleRoutes() {
  const router = express.Router();

  router.get("/sources", (req, res) => {
    return res.json(listScheduleSources());
  });

  router.get("/projects", (req, res) => {
    // Only projects with at least one review can be used. Empty leftovers
    // from deleted reviews must not clutter the picker or resurrect a
    // project the user already removed.
    const reviewCounts = new Map();
    for (const review of store.list()) {
      if (!review.project_id) continue;
      reviewCounts.set(review.project_id, (reviewCounts.get(review.project_id) || 0) + 1);
    }
    const projects = listProjectsForUser(req.user)
      .filter((project) => reviewCounts.has(project.id))
      .map((project) => ({
        id: project.id,
        name: project.name,
        scan_speed: project.scan_speed || null,
        ai_provider: project.ai_provider || null,
        ai_model: project.ai_model || null,
        ai_only: Boolean(project.ai_only),
        can_manage: canManageProject(req.user, project),
        review_count: reviewCounts.get(project.id) || 0,
        source: projectSourceInfo(project.id),
      }));
    return res.json({ projects });
  });

  router.get("/", (req, res) => {
    const projects = accessibleProjects(req.user);
    const schedules = listSchedules()
      .filter((schedule) => projects.has(schedule.project_id))
      .map(schedulePayload);
    return res.json({ schedules, scan_speeds: SCAN_SPEEDS, source_dir: scheduleSourceDir() });
  });

  router.post("/", (req, res) => {
    const projectId = String(req.body?.project_id || "").trim();
    const project = projectId ? findProjectById(projectId) : null;
    if (!project) return res.status(400).json({ error: "Choose an existing project." });
    if (!canManageProject(req.user, project)) return res.status(403).json({ error: "Only a project owner or administrator can create schedules." });
    const sourceType = String(req.body?.source_type || "project").toLowerCase();
    if (!["project", "git", "receipt"].includes(sourceType)) return res.status(400).json({ error: "source_type must be project, git, or receipt." });
    if (sourceType === "project") {
      const source = projectSourceInfo(project.id);
      if (!source.available) return res.status(409).json({ error: "This project has no retained source yet. Upload source to the project first." });
    }
    let validatedRepoUrl = null;
    if (sourceType === "git") {
      try {
        validatedRepoUrl = validateRepoUrl(String(req.body?.repo_url || ""));
      } catch (error) {
        return res.status(400).json({ error: String(error?.message || "Enter a public repository URL.") });
      }
    }
    if (sourceType === "receipt" && !String(req.body?.source_path || "").trim()) {
      return res.status(400).json({ error: "Enter a receipt path inside the schedule-sources directory." });
    }
    const scanSpeed = String(req.body?.scan_speed || "deep");
    if (!isScanSpeed(scanSpeed)) return res.status(400).json({ error: `scan_speed must be one of: ${SCAN_SPEEDS.join(", ")}.` });
    const cadence = ["interval", "daily", "weekly"].includes(String(req.body?.cadence || "")) ? String(req.body.cadence) : "interval";
    const timeOfDay = /^([01]\d|2[0-3]):[0-5]\d$/.test(String(req.body?.time_of_day || "")) ? String(req.body.time_of_day) : "02:00";
    const daysOfWeek = normalizeDays(req.body?.days_of_week);
    if (cadence === "weekly" && !daysOfWeek.length) return res.status(400).json({ error: "Choose at least one day for a weekly schedule." });
    const timezone = normalizeTimezone(req.body?.timezone, "UTC");
    const aiProvider = String(req.body?.ai_provider || "").trim() || null;
    const aiModel = String(req.body?.ai_model || "").trim() || null;
    const schedule = {
      id: crypto.randomUUID(),
      name: String(req.body?.name || project.name || "Scheduled review").trim().slice(0, 200),
      project_id: project.id,
      project_name: project.name,
      org_id: project.org_id || req.user.org_id || null,
      created_by: req.user.id,
      created_by_name: req.user.name || req.user.email || "User",
      source_type: sourceType,
      source_review_id: sourceType === "project" ? (String(req.body?.source_review_id || "").trim() || null) : null,
      repo_url: sourceType === "git" ? validatedRepoUrl : null,
      branch: sourceType === "git" ? (String(req.body.branch || "main").trim() || "main") : null,
      source_path: sourceType === "receipt" ? String(req.body.source_path).trim() : null,
      interval_minutes: Math.min(10080, Math.max(5, Number(req.body.interval_minutes) || 60)),
      cadence,
      time_of_day: timeOfDay,
      days_of_week: daysOfWeek,
      timezone,
      scan_speed: scanSpeed,
      ai_provider: aiProvider,
      ai_model: aiModel,
      ai_only: Boolean(req.body?.ai_only),
      context_note: String(req.body?.context_note || "").trim().slice(0, 4000) || null,
      enabled: req.body?.enabled !== false,
      next_run_at: nextRunAt({ cadence, interval_minutes: Number(req.body.interval_minutes) || 60, time_of_day: timeOfDay, days_of_week: daysOfWeek, timezone }),
      last_signature: null,
      last_status: "never",
      last_error: null,
      last_review_id: null,
      created_at: new Date().toISOString(),
    };
    saveSchedule(schedule);
    recordAudit({ orgId: schedule.org_id, actorId: req.user.id, action: "schedule.create", targetType: "schedule", targetId: schedule.id, ip: req.ip });
    return res.status(201).json({ schedule: schedulePayload(schedule) });
  });

  router.patch("/:id", (req, res) => {
    const schedule = getSchedule(req.params.id);
    if (!schedule) return res.status(404).json({ error: "Schedule not found." });
    const project = findProjectById(schedule.project_id);
    if (!project || !canManageProject(req.user, project)) return res.status(403).json({ error: "Only a project owner or administrator can edit this schedule." });
    const next = { ...schedule };
    if (req.body?.name != null) next.name = String(req.body.name).trim().slice(0, 200);
    if (req.body?.enabled != null) next.enabled = Boolean(req.body.enabled);
    if (req.body?.cadence != null && ["interval", "daily", "weekly"].includes(req.body.cadence)) next.cadence = req.body.cadence;
    if (req.body?.time_of_day != null && /^([01]\d|2[0-3]):[0-5]\d$/.test(String(req.body.time_of_day))) next.time_of_day = String(req.body.time_of_day);
    if (req.body?.days_of_week != null) next.days_of_week = normalizeDays(req.body.days_of_week);
    if (req.body?.timezone != null) next.timezone = normalizeTimezone(req.body.timezone, next.timezone || "UTC");
    if (req.body?.interval_minutes != null) next.interval_minutes = Math.min(10080, Math.max(5, Number(req.body.interval_minutes) || 60));
    if (req.body?.ai_provider != null) next.ai_provider = String(req.body.ai_provider).trim() || null;
    if (req.body?.ai_model != null) next.ai_model = String(req.body.ai_model).trim() || null;
    if (req.body?.cadence != null || req.body?.time_of_day != null || req.body?.days_of_week != null || req.body?.timezone != null || req.body?.interval_minutes != null) {
      next.next_run_at = nextRunAt(next);
    }
    if (req.body?.scan_speed != null) {
      if (!isScanSpeed(req.body.scan_speed)) return res.status(400).json({ error: "Invalid scan speed." });
      next.scan_speed = req.body.scan_speed;
    }
    if (req.body?.ai_only != null) next.ai_only = Boolean(req.body.ai_only);
    if (req.body?.context_note != null) next.context_note = String(req.body.context_note).trim().slice(0, 4000) || null;
    let sourceChanged = false;
    if (req.body?.source_type != null) {
      const sourceType = String(req.body.source_type).toLowerCase();
      if (!["project", "git", "receipt"].includes(sourceType)) return res.status(400).json({ error: "source_type must be project, git, or receipt." });
      if (sourceType === "project" && !projectSourceInfo(next.project_id).available) {
        return res.status(409).json({ error: "This project has no retained source yet. Upload source to the project first." });
      }
      if (sourceType !== next.source_type) {
        next.source_type = sourceType;
        if (sourceType === "project") {
          next.repo_url = null;
          next.branch = null;
          next.source_path = null;
        }
        sourceChanged = true;
      }
    }
    if (req.body?.source_review_id != null) {
      const nextSourceId = String(req.body.source_review_id).trim() || null;
      if (nextSourceId !== next.source_review_id) { next.source_review_id = nextSourceId; sourceChanged = true; }
    }
    if (req.body?.repo_url != null && String(req.body.repo_url).trim() !== next.repo_url) { next.repo_url = String(req.body.repo_url).trim() || null; sourceChanged = true; }
    if (req.body?.branch != null && String(req.body.branch).trim() !== next.branch) { next.branch = String(req.body.branch).trim() || "main"; sourceChanged = true; }
    if (req.body?.source_path != null && String(req.body.source_path).trim() !== next.source_path) { next.source_path = String(req.body.source_path).trim() || null; sourceChanged = true; }
    if (next.source_type === "git") {
      if (!next.repo_url) return res.status(400).json({ error: "Enter a public repository URL." });
      try {
        next.repo_url = validateRepoUrl(next.repo_url);
      } catch (error) {
        return res.status(400).json({ error: String(error?.message || "Enter a public repository URL.") });
      }
    }
    if (sourceChanged) next.last_signature = null;
    saveSchedule(next);
    return res.json({ schedule: schedulePayload(next) });
  });

  router.delete("/:id", (req, res) => {
    const schedule = getSchedule(req.params.id);
    if (!schedule) return res.status(404).json({ error: "Schedule not found." });
    const project = findProjectById(schedule.project_id);
    if (!project || !canManageProject(req.user, project)) return res.status(403).json({ error: "Only a project owner or administrator can delete this schedule." });
    deleteSchedule(schedule.id);
    recordAudit({ orgId: schedule.org_id, actorId: req.user.id, action: "schedule.delete", targetType: "schedule", targetId: schedule.id, ip: req.ip });
    return res.json({ ok: true });
  });

  router.post("/:id/run", async (req, res) => {
    const schedule = getSchedule(req.params.id);
    if (!schedule) return res.status(404).json({ error: "Schedule not found." });
    const project = findProjectById(schedule.project_id);
    if (!project || !canManageProject(req.user, project)) return res.status(403).json({ error: "Only a project owner or administrator can run this schedule." });
    try {
      const result = await runSchedule(schedule, { force: true });
      return res.json(result);
    } catch (error) {
      const failed = { ...schedule, last_status: "error", last_error: String(error?.message || error).slice(0, 1000), last_checked_at: new Date().toISOString() };
      saveSchedule(failed);
      return res.status(400).json({ error: failed.last_error });
    }
  });

  router.post("/:id/check", async (req, res) => {
    const schedule = getSchedule(req.params.id);
    if (!schedule) return res.status(404).json({ error: "Schedule not found." });
    const project = findProjectById(schedule.project_id);
    if (!project || !canManageProject(req.user, project)) return res.status(403).json({ error: "Only a project owner or administrator can check this schedule." });
    try {
      return res.json(await runSchedule(schedule));
    } catch (error) {
      return res.status(400).json({ error: String(error?.message || error) });
    }
  });

  return router;
}
