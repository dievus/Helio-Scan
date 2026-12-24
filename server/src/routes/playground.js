import express from "express";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import multer from "multer";
import { config } from "../config.js";
import { getGlobalSettings } from "../settings.js";
import { recordAudit } from "../accounts.js";
import {
  canAccessSession,
  cleanupPlaygrounds,
  createPlaygroundSession,
  deletePlaygroundSession,
  getPlaygroundSession,
  installPlaygroundApk,
  listPlaygroundSessions,
  playgroundAdb,
  playgroundInput,
  playgroundRoot,
  playgroundScreenshot,
  playgroundStatus,
  playgroundUnroot,
  playgroundExec,
  playgroundFilePath,
  playgroundPull,
  playgroundTools,
  playgroundProxy,
  playgroundCa,
  playgroundScan,
  playgroundScanStatus,
  playgroundScanCancel,
  playgroundCaUpload,
  playgroundFrida,
  playgroundFridaScripts,
  playgroundFridaUpload,
  playgroundFridaChain,
  playgroundFridaStop,
  playgroundUninstall,
  playgroundComponents,
  playgroundAdoptPackage,
  playgroundComponent,
  playgroundFuzzComponents,
  playgroundUnpin,
  playgroundUnpinStop,
  playgroundUnpinLog,
  appendPlaygroundActivity,
  clearPlaygroundActivity,
  startPlaygroundSession,
  stopPlaygroundSession,
  restartPlaygroundSession,
} from "../playground/manager.js";

const upload = multer({
  dest: os.tmpdir(),
  limits: { fileSize: 500 * 1024 * 1024, files: 1 },
});

export function createPlaygroundRoutes() {
  const router = express.Router();

  router.use((req, res, next) => {
    return next();
  });

  function accessible(req, res) {
    const session = getPlaygroundSession(req.params.id);
    if (!session || !canAccessSession(session, req.user)) {
      res.status(404).json({ error: "Playground device not found." });
      return null;
    }
    return session;
  }

  function audit(req, session, action, metadata = {}) {
    recordAudit({
      orgId: session.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action,
      targetType: "playground",
      targetId: session.id,
      metadata,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
  }

  router.get("/", async (req, res) => {
    try {
      await cleanupPlaygrounds();
      const sessions = await listPlaygroundSessions(req.user);
      return res.json({
        enabled: true,
        sessions,
        max_devices: Number(getGlobalSettings().playground_max_devices) || config.playgroundMaxDevices,
      });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/", async (req, res) => {
    try {
      const session = await createPlaygroundSession({
        user: req.user,
        name: req.body?.name || "",
        apiLevel: Number(req.body?.api_level) || 34,
        mode: String(req.body?.mode || "emulator"),
        externalAdbServer: String(req.body?.external_adb_server || ""),
        externalSerial: String(req.body?.external_serial || ""),
        start: req.body?.start === true,
      });
      audit(req, session, "playground.create", {
        name: session.name,
        mode: session.mode,
        external_adb_server: session.external_adb_server || null,
        external_serial: session.external_serial || null,
      });
      return res.status(201).json({ session });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      return res.json({ session: await playgroundStatus(session) });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/start", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const next = await startPlaygroundSession(session);
      audit(req, session, "playground.start");
      return res.json({ session: next });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/stop", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const next = await stopPlaygroundSession(session);
      audit(req, session, "playground.stop");
      return res.json({ session: next });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.delete("/:id", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      audit(req, session, "playground.delete");
      await deletePlaygroundSession(session);
      return res.json({ deleted: true, id: session.id });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/restart", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const next = await restartPlaygroundSession(session);
      audit(req, session, "playground.restart");
      return res.json({ session: next });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/apk", upload.single("apk"), async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    if (!req.file) return res.status(400).json({ error: "Upload an APK file in the apk field." });
    try {
      const result = await installPlaygroundApk(session, {
        filePath: req.file.path,
        filename: req.file.originalname || "app.apk",
      });
      audit(req, session, "playground.apk", {
        filename: req.file.originalname || "app.apk",
        package_name: result?.packageName || null,
      });
      return res.json({ result, session: await playgroundStatus(session) });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    } finally {
      try { fs.rmSync(req.file.path, { force: true }); } catch { /* ignore */ }
    }
  });

  router.get("/:id/screenshot", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const shot = await playgroundScreenshot(session);
      res.setHeader("Content-Type", shot.contentType || "image/png");
      res.setHeader("Cache-Control", "no-store, max-age=0");
      res.setHeader("Pragma", "no-cache");
      res.setHeader("Content-Length", String(shot.buffer.length));
      return res.send(shot.buffer);
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/input", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const action = String(req.body?.action || "");
    if (!["tap", "swipe", "key", "text"].includes(action)) {
      return res.status(400).json({ error: "Unsupported device action." });
    }
    try {
      await playgroundInput(session, req.body || {});
      audit(req, session, "playground.input", {
        action,
        x: req.body?.x ?? null,
        y: req.body?.y ?? null,
        x1: req.body?.x1 ?? null,
        y1: req.body?.y1 ?? null,
        x2: req.body?.x2 ?? null,
        y2: req.body?.y2 ?? null,
        keycode: req.body?.keycode ?? null,
        text_length: action === "text" ? String(req.body?.text || "").length : null,
      });
      return res.json({ ok: true });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/adb", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const command = String(req.body?.command || "").trim();
    if (!command || command.length > 1000) {
      return res.status(400).json({ error: "Enter an ADB command under 1000 characters." });
    }
    try {
      const result = await playgroundAdb(session, command);
      audit(req, session, "playground.adb", {
        argv0: command.split(/\s+/)[0] || null,
        command_length: command.length,
        exit_code: result?.exit_code ?? null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/activity", (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const entries = Array.isArray(req.body?.entries) ? req.body.entries : [req.body];
    if (!entries.filter(Boolean).length) {
      return res.status(400).json({ error: "No activity entries." });
    }
    try {
      const activity = appendPlaygroundActivity(session, entries);
      return res.status(201).json({ activity });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/activity", (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    return res.json({ activity: Array.isArray(session.activity) ? session.activity : [] });
  });

  router.delete("/:id/activity", (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      return res.json({ activity: clearPlaygroundActivity(session) });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/exec", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const command = String(req.body?.command || "").trim();
    if (!command || command.length > 20000) {
      return res.status(400).json({ error: "Enter a command under 20000 characters." });
    }
    try {
      const result = await playgroundExec(session, command);
      audit(req, session, "playground.exec", {
        command: command.slice(0, 300),
        exit_code: result?.exit_code ?? null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/pull", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const devicePath = String(req.body?.path || "").trim();
    if (!devicePath.startsWith("/") || devicePath.length > 1000) {
      return res.status(400).json({ error: "Enter an absolute device path." });
    }
    try {
      const result = await playgroundPull(session, devicePath);
      audit(req, session, "playground.pull", { path: devicePath.slice(0, 300), filename: result?.filename || null });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/file", (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const relative = String(req.query.path || "");
    const prefix = `pulls/${session.id}/`;
    if (!relative.startsWith(prefix)) {
      return res.status(400).json({ error: "Invalid file path." });
    }
    const file = playgroundFilePath(session, relative);
    if (!file || !fs.existsSync(file)) {
      return res.status(404).json({ error: "File not found." });
    }
    return res.download(file, path.basename(file));
  });

  router.get("/:id/tools", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundTools(session);
      return res.json({ tools: result?.tools || result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/proxy", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const action = String(req.body?.action || "start");
    try {
      const result = await playgroundProxy(session, action, String(req.body?.proxy || ""));
      audit(req, session, "playground.proxy", { action, proxy: result?.proxy || null });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/ca", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundCa(session);
      audit(req, session, "playground.ca", { installed: Boolean(result?.installed) });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/ca/upload", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundCaUpload(session, {
        filename: String(req.body?.filename || ""),
        data: String(req.body?.data || ""),
      });
      audit(req, session, "playground.ca_upload", { installed: Boolean(result?.installed), filename: result?.filename || null });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/scan", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundScan(session, {
        modules: Array.isArray(req.body?.modules) ? req.body.modules : [],
        allowStateChanging: Boolean(req.body?.allow_state_changing),
      });
      audit(req, session, "playground.scan", {
        modules: Array.isArray(req.body?.modules) ? req.body.modules.length : 0,
        allow_state_changing: Boolean(req.body?.allow_state_changing),
        status: result?.result?.status || null,
      });
      return res.json(result);
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/scan", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      return res.json(await playgroundScanStatus(session));
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/scan/cancel", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundScanCancel(session);
      audit(req, session, "playground.scan.cancel");
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/frida", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const action = String(req.body?.action || "start");
    try {
      const result = await playgroundFrida(session, action);
      audit(req, session, "playground.frida", { action, frida_ready: Boolean(result?.frida_ready) });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/frida/scripts", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundFridaScripts(session);
      return res.json({ scripts: result?.scripts || [] });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/frida/upload", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const filename = String(req.body?.filename || "payload.js").slice(0, 120);
    const content = String(req.body?.content || "");
    if (!content.trim()) return res.status(400).json({ error: "The payload is empty." });
    const size = Buffer.byteLength(content, "utf8");
    if (size > 512 * 1024) return res.status(413).json({ error: "The payload must be 512 KB or smaller." });
    try {
      const result = await playgroundFridaUpload(session, { filename, content });
      audit(req, session, "playground.frida_upload", { filename: result?.name || filename, size, replaced: Boolean(result?.replaced) });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/frida/chain", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      return res.status(400).json({ error: "A valid package name is required." });
    }
    const scripts = Array.isArray(req.body?.scripts)
      ? req.body.scripts.map((name) => String(name || "").trim()).filter(Boolean)
      : [];
    if (!scripts.length) return res.status(400).json({ error: "Add at least one Frida script to the chain." });
    if (scripts.length > 12) return res.status(400).json({ error: "A Frida chain can load at most 12 scripts." });
    const duration = Math.min(1800, Math.max(30, Number(req.body?.duration) || 300));
    try {
      const result = await playgroundFridaChain(session, { packageName, scripts, duration });
      audit(req, session, "playground.frida_chain", { package: packageName, scripts, duration, mode: result?.mode || null, log: result?.log || null });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/frida/stop", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      return res.status(400).json({ error: "A valid package name is required." });
    }
    try {
      const result = await playgroundFridaStop(session, packageName);
      audit(req, session, "playground.frida_stop", { package: packageName });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/package", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || "").trim();
    try {
      const result = await playgroundAdoptPackage(session, packageName);
      audit(req, session, "playground.package", { package: packageName });
      return res.json(result);
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/components", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.query?.package || session.package_name || "").trim();
    if (!packageName) return res.status(400).json({ error: "Install an APK on this device first." });
    try {
      return res.json({ result: await playgroundComponents(session, packageName) });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/component", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || session.package_name || "").trim();
    if (!packageName) return res.status(400).json({ error: "Install an APK on this device first." });
    try {
      const result = await playgroundComponent(session, { ...req.body, package: packageName });
      audit(req, session, "playground.component", { package: packageName, kind: req.body?.kind || null, name: req.body?.name || null, ok: Boolean(result?.ok) });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/fuzz-components", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || session.package_name || "").trim();
    if (!packageName) return res.status(400).json({ error: "Install an APK on this device first." });
    try {
      const result = await playgroundFuzzComponents(session, { ...req.body, package: packageName });
      audit(req, session, "playground.fuzz_components", { package: packageName, kind: req.body?.kind || "activity", count: result?.results?.length || 0 });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/uninstall", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || session.package_name || "").trim();
    if (!packageName) return res.status(400).json({ error: "No installed package is recorded for this device." });
    try {
      const result = await playgroundUninstall(session, packageName);
      audit(req, session, "playground.uninstall", { package: packageName, ok: Boolean(result?.ok) });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/unpin", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || session.package_name || "").trim();
    if (!packageName) return res.status(400).json({ error: "Install an APK on this device first." });
    try {
      const result = await playgroundUnpin(session, packageName, Number(req.body?.duration) || 300);
      audit(req, session, "playground.unpin", { package: packageName, mode: result?.mode || null, log: result?.log || null });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/unpin/stop", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    const packageName = String(req.body?.package || session.package_name || "").trim();
    if (!packageName) return res.status(400).json({ error: "Install an APK on this device first." });
    try {
      return res.json({ result: await playgroundUnpinStop(session, packageName) });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/unpin/log", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      return res.json({ result: await playgroundUnpinLog(session, String(req.query?.log || "")) });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/root", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundRoot(session);
      audit(req, session, "playground.root", { rooted: Boolean(result?.rooted) });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/unroot", async (req, res) => {
    const session = accessible(req, res);
    if (!session) return;
    try {
      const result = await playgroundUnroot(session);
      audit(req, session, "playground.unroot", { rooted: Boolean(result?.rooted) });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  return router;
}
