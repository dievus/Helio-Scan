import fs from "node:fs";
import path from "node:path";
import { config, reviewDir } from "../../config.js";
import { currentSessionToken } from "../../auth.js";
import { recordAudit } from "../../accounts.js";
import { store } from "../../store.js";
import { normalizeTarget } from "../../review/verify.js";
import { exportDisposition } from "../../review/export.js";
import { archiveRun } from "../../review/run-history.js";
import { androidRunnerStatus } from "../../dynamic/android-runner.js";
import { browserRunnerStatus } from "../../dynamic/browser-runner.js";
import {
  androidDeviceStatus, androidDeviceStart, androidDeviceStop, androidDeviceReset, androidDeviceScreenshot,
  androidDeviceMitmLog, androidDeviceProxyFlows, androidDeviceProxyReplay, androidDeviceInput, androidDeviceInstall,
  androidDeviceAdb, androidDeviceExec, androidDevicePull, androidDeviceReplay, androidDeviceWebSocket, androidDeviceTools,
  androidDeviceProxy, androidDeviceCa, androidDeviceCaUpload, androidDeviceFrida, androidDeviceFridaScripts,
  androidDeviceFridaUpload, androidDeviceFridaChain, androidDeviceFridaStop, androidDeviceUninstall, androidDeviceClean,
  androidDeviceUnpin, androidDeviceUnpinStop, androidDeviceUnpinLog, androidDeviceComponents, androidDeviceComponent,
  androidDeviceFuzzComponents, androidDeviceRoot, androidDeviceUnroot,
} from "../../dynamic/android-runner.js";
import { recommendedAndroidApiLevel, androidEmulatorCompatibility } from "../../dynamic/android-suite.js";
import { countAndroidModuleStatuses, normalizeNetworkModuleResult } from "../../dynamic/android-network.js";
import { listRunHistory, readRunHistory, deleteRunHistory, clearRunHistory } from "../../review/run-history.js";
import {
  isAndroidReview, deviceReviewOrError, insideData, rewriteFindings, readReviewContext, captureMitmSecrets,
} from "./route-helpers.js";

export function registerDynamicVerifyRoutes(router, api) {
  const { dynamicQueue, accessibleReview, reviewPayload, canManageReview } = api;
  
  router.post("/:id/verify", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can start dynamic verification." });
    }
    if (review.status !== "completed") {
      return res.status(409).json({ error: `Dynamic verification requires a completed review (current status: ${review.status || "unknown"}).` });
    }
    if (!review.pocs_path) {
      return res.status(409).json({ error: "No HTTP PoCs are available. Enable enrichment and rerun the review." });
    }
    if (["queued", "running"].includes(review.dynamic?.status) || dynamicQueue.has(review.id)) {
      return res.status(409).json({ error: "Dynamic verification is already running for this review." });
    }
    if (req.body?.authorization !== true) {
      return res.status(400).json({ error: "Confirm that you are authorized to test the target." });
    }
  
    const androidPackage = isAndroidReview(review);
    let target;
    try {
      target = androidPackage && !String(req.body?.target || "").trim()
        ? { href: "android://local-emulator", origin: null, basePath: "" }
        : normalizeTarget(req.body?.target);
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }
  
    const headers = req.body?.headers && typeof req.body.headers === "object" && !Array.isArray(req.body.headers)
      ? req.body.headers
      : {};
    let variables = req.body?.variables && typeof req.body.variables === "object" && !Array.isArray(req.body.variables)
      ? { ...req.body.variables }
      : {};
    if (req.body?.use_caller_session === true) {
      if (androidPackage) {
        return res.status(400).json({ error: "Use my current HelioScan session is only available for HTTP verification." });
      }
      const sessionToken = currentSessionToken(req);
      if (!sessionToken) {
        return res.status(400).json({ error: "No HelioScan helioscan_session cookie was found on this request. Sign in again and retry." });
      }
      const targetHost = (() => {
        try { return new URL(target.href).host.toLowerCase(); } catch { return ""; }
      })();
      const allowedHosts = new Set([String(req.get("host") || "").toLowerCase()]);
      try {
        if (config.publicBaseUrl) allowedHosts.add(new URL(config.publicBaseUrl).host.toLowerCase());
      } catch { /* ignore an invalid public base URL */ }
      if (!targetHost || !allowedHosts.has(targetHost)) {
        return res.status(400).json({
          error: `Use my current HelioScan session can only target this HelioScan instance (${[...allowedHosts].filter(Boolean).join(" or ")}), not ${targetHost || "that target"}. Enter a token manually for other targets.`,
        });
      }
      variables = { ...variables, TOKEN: sessionToken };
    }
    const allowStateChanging = Boolean(req.body?.allow_state_changing);
    const androidDeviceMode = req.body?.device_mode === "external" ? "external" : "emulator";
    const verifyContext = readReviewContext(review) || {};
    const requestedApi = [24, 26, 28, 30, 31, 32, 33, 34, 35, 36].includes(Number(req.body?.api_level))
      ? Number(req.body.api_level)
      : (review.android_scan?.api_level || config.androidApiLevel);
    const androidApiLevel = recommendedAndroidApiLevel(verifyContext, requestedApi);
    const emulatorCompatibility = androidEmulatorCompatibility(verifyContext);
    if (androidPackage && androidDeviceMode === "emulator" && !emulatorCompatibility.ok) {
      const minSdk = Number(verifyContext?.apk?.min_sdk) || 0;
      if (minSdk > Number(androidApiLevel)) {
        return res.status(409).json({ error: emulatorCompatibility.reason });
      }
      store.log(review.id, "info", `Android emulator ABI remediation: ${emulatorCompatibility.reason} The runner will strip the incompatible native libraries from the test copy and verify the runnable surface on API ${androidApiLevel}.`);
    }
    const androidUseInstalled = typeof req.body?.use_installed_app === "boolean"
      ? req.body.use_installed_app
      : androidDeviceMode === "external";
    const maxRequests = Math.min(
      Math.max(1, Number(req.body?.max_requests) || config.dynamicMaxRequests),
      config.dynamicMaxRequests,
    );
    if (config.dynamicVerifyInsecureTls) {
      store.log(review.id, "warn", "Dynamic verification TLS certificate validation is disabled (DYNAMIC_VERIFY_INSECURE_TLS=true).");
    }
  
    const archivedDynamic = archiveRun({ store, review, type: "dynamic" });
    if (archivedDynamic) {
      store.log(review.id, "info", "Previous dynamic verification moved to run history.");
    }
    store.update(review.id, {
      dynamic: {
        status: "queued",
        target: target.href,
        queued_at: new Date().toISOString(),
        started_at: null,
        completed_at: null,
        counts: null,
        results: [],
        device_mode: androidPackage ? androidDeviceMode : null,
        api_level: androidPackage ? androidApiLevel : null,
        use_installed_app: androidPackage ? androidUseInstalled : null,
        error: null,
        cancel_requested: false,
      },
      // The device window, status poll, and later adb calls read android_scan.
      // Keep that mode aligned with the verification that was just started.
      ...(androidPackage ? {
        android_scan: {
          ...(review.android_scan && typeof review.android_scan === "object" ? review.android_scan : {}),
          device_mode: androidDeviceMode,
          api_level: androidApiLevel,
          use_installed_app: androidUseInstalled,
        },
      } : {}),
    });
    store.log(review.id, "info", `Dynamic verification queued for ${target.href}.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "dynamic.start",
      targetType: "review",
      targetId: review.id,
      metadata: {
        target: target.href,
        allow_state_changing: allowStateChanging,
        tls_verification: !config.dynamicVerifyInsecureTls,
      },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    dynamicQueue.enqueue(review.id, {
      target: target.href,
      headers,
      variables,
      allow_state_changing: allowStateChanging,
      max_requests: maxRequests,
      authorization: true,
      ...(androidPackage ? { deviceMode: androidDeviceMode, apiLevel: androidApiLevel, useInstalledApp: androidUseInstalled } : {}),
    });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
}

export function registerDynamicDeviceRoutes(router, api) {
  const { accessibleReview, reviewPayload, canManageReview, upload } = api;
  router.get("/:id/device/status", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const dynamicMode = ["queued", "running"].includes(String(review.dynamic?.status || ""))
        ? review.dynamic?.device_mode
        : null;
      const device = await androidDeviceStatus(review.id, { mode: dynamicMode || review.android_scan?.device_mode || null });
      const leasedReviewId = device?.device_review_id || device?.review_id || null;
      if (leasedReviewId && leasedReviewId !== review.id) {
        const leasedReview = store.get(leasedReviewId);
        const leasedLabel = leasedReview?.project || leasedReview?.filename || leasedReviewId;
        return res.json({
          device: {
            ok: device.ok,
            ready: device.ready,
            booting: device.booting,
            leased: true,
            device_review_id: leasedReviewId,
            leased_review: leasedLabel,
            detail: `The shared Android device is in use by ${leasedLabel}.`,
          },
        });
      }
      return res.json({ device });
    } catch (error) {
      const status = Number(error?.status) || 502;
      const message = String(error?.message || error);
      if ([502, 503, 504].includes(status) || /fetch failed|ECONNREFUSED|not reachable/i.test(message)) {
        return res.json({
          device: {
            ok: false,
            ready: false,
            booting: false,
            idle: true,
            detail: "The Android runner is starting or unreachable. Retry in a moment.",
          },
        });
      }
      return res.status(status).json({ error: message });
    }
  });
  
  
  router.get("/:id/proxy/flows", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceProxyFlows(review.id, {
        limit: req.query.limit || 200,
        includeNoise: ["1", "true"].includes(String(req.query.include_noise || "").toLowerCase()),
      });
      return res.json(result);
    } catch (error) {
      return res.status(Number(error?.status) || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/proxy/replay", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceProxyReplay(review.id, {
        method: req.body?.method,
        url: req.body?.url,
        headers: req.body?.headers,
        body: req.body?.body,
      });
      return res.json(result);
    } catch (error) {
      return res.status(Number(error?.status) || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/device/mitm/log", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceMitmLog(
        review.id,
        req.query.lines || 100,
        ["1", "true"].includes(String(req.query.include_noise || "").toLowerCase()),
      );
      return res.json(result);
    } catch (error) {
      const status = Number(error?.status) || 502;
      // The MITM log is diagnostic. If the device is not leased to this review
      // or no capture file exists yet, return an empty log instead of an error
      // that the live terminal would repeat every few seconds.
      if ([404, 409].includes(status)) {
        return res.json({ ok: true, count: 0, lines: [], detail: "No MITM log is available for this device yet." });
      }
      return res.status(status).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/mitm/capture", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const captured = await captureMitmSecrets(review, "MITM capture");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android_device.mitm_capture",
      targetType: "review",
      targetId: review.id,
      metadata: { candidates: captured.candidates, stored: captured.stored },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ stored: captured.stored, candidates: captured.candidates });
  });
  
  router.get("/:id/device/screenshot", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const shot = await androidDeviceScreenshot(review.id);
      res.setHeader("Content-Type", shot.contentType || "image/png");
      res.setHeader("Cache-Control", "no-store, max-age=0");
      res.setHeader("Pragma", "no-cache");
      res.setHeader("Content-Length", String(shot.buffer.length));
      return res.send(shot.buffer);
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/start", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const dynamicMode = ["queued", "running"].includes(String(review.dynamic?.status || ""))
        ? review.dynamic?.device_mode
        : null;
      const requestedMode = req.body?.device_mode || dynamicMode || review.android_scan?.device_mode || config.androidDeviceMode;
      const mode = requestedMode === "external" ? "external" : "emulator";
      return res.json({
        device: await androidDeviceStart(review.id, {
          mode,
          apiLevel: req.body?.api_level || review.android_scan?.api_level || config.androidApiLevel,
        }),
      });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/stop", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      await captureMitmSecrets(review, "Device stop");
      return res.json({ device: await androidDeviceStop(review.id) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/install", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    if (review.upload_mode !== "zip") {
      return res.status(400).json({ error: "The uploaded APK is not available for this review." });
    }
    const apkRelative = `reviews/${review.id}/${review.upload_path || "upload.zip"}`;
    try {
      const result = await androidDeviceInstall(review.id, {
        apk_path: apkRelative,
        filename: review.filename || "package.apk",
        package_name: review.apk?.package || null,
      });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.install",
        targetType: "review",
        targetId: review.id,
        metadata: {
          package_name: result?.packageName || null,
          method: result?.method || null,
          skipped: Boolean(result?.skipped),
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/install-upload", upload.single("apk"), async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const uploaded = req.file;
    if (!uploaded) return res.status(400).json({ error: "Choose an APK file to install." });
    const extension = path.extname(uploaded.originalname || "").toLowerCase();
    if (![".apk", ".apks", ".xapk", ".apkm"].includes(extension)) {
      fs.rmSync(uploaded.path, { force: true });
      return res.status(400).json({ error: "Choose an .apk, .apks, .xapk, or .apkm file." });
    }
    const dir = path.join(reviewDir(review.id), "device-installs");
    fs.mkdirSync(dir, { recursive: true });
    const target = path.join(dir, `${Date.now()}-${crypto.randomBytes(4).toString("hex")}${extension}`);
    try {
      try {
        fs.renameSync(uploaded.path, target);
      } catch {
        fs.copyFileSync(uploaded.path, target);
        fs.rmSync(uploaded.path, { force: true });
      }
    } catch (error) {
      fs.rmSync(uploaded.path, { force: true });
      return res.status(500).json({ error: `Could not store the APK: ${String(error?.message || error)}` });
    }
    const relative = path.relative(config.dataDir, target).split(path.sep).join("/");
    try {
      const result = await androidDeviceInstall(review.id, {
        apk_path: relative,
        filename: uploaded.originalname || path.basename(target),
        package_name: null,
      });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.install_upload",
        targetType: "review",
        targetId: review.id,
        metadata: {
          filename: uploaded.originalname || path.basename(target),
          package_name: result?.packageName || null,
          method: result?.method || null,
          skipped: Boolean(result?.skipped),
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      fs.rmSync(target, { force: true });
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/adb", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const command = String(req.body?.command || "").trim();
    if (!command || command.length > 1000) {
      return res.status(400).json({ error: "Enter an ADB command under 1000 characters." });
    }
    try {
      const result = await androidDeviceAdb(review.id, command, { manual: true });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.adb",
        targetType: "review",
        targetId: review.id,
        metadata: {
          argv0: command.split(/\s+/)[0] || null,
          command_length: command.length,
          exit_code: result?.exit_code ?? null,
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/exec", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const command = String(req.body?.command || "").trim();
    if (!command || command.length > 4000) {
      return res.status(400).json({ error: "Enter a command under 4000 characters." });
    }
    try {
      const result = await androidDeviceExec(review.id, command);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.exec",
        targetType: "review",
        targetId: review.id,
        metadata: {
          command: command.slice(0, 300),
          exit_code: result?.exit_code ?? null,
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/pull", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const devicePath = String(req.body?.path || "").trim();
    if (!devicePath.startsWith("/") || devicePath.length > 1000) {
      return res.status(400).json({ error: "Enter an absolute device path." });
    }
    try {
      const result = await androidDevicePull(review.id, devicePath);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.pull",
        targetType: "review",
        targetId: review.id,
        metadata: { path: devicePath.slice(0, 300), filename: result?.filename || null },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/device/file", (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const relative = String(req.query.path || "");
    const prefix = `pulls/${review.id}/`;
    if (!relative.startsWith(prefix)) {
      return res.status(400).json({ error: "Invalid file path." });
    }
    const root = path.resolve(config.dataDir, prefix);
    const file = path.resolve(config.dataDir, relative);
    if (!file.startsWith(`${root}${path.sep}`) || !fs.existsSync(file)) {
      return res.status(404).json({ error: "File not found." });
    }
    return res.download(file, path.basename(file));
  });
  
  router.get("/:id/device/tools", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceTools(review.id);
      return res.json({ tools: result?.tools || result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/proxy", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const action = String(req.body?.action || "start");
    try {
      const result = await androidDeviceProxy(review.id, action, String(req.body?.proxy || ""));
      if (action === "stop") {
        void captureMitmSecrets(review, "MITM stop");
      }
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.proxy",
        targetType: "review",
        targetId: review.id,
        metadata: { action, proxy: result?.proxy || null, ca_installed: Boolean(result?.ca_installed) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/ca", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceCa(review.id);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.ca",
        targetType: "review",
        targetId: review.id,
        metadata: { installed: Boolean(result?.installed) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/ca/upload", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceCaUpload(review.id, {
        filename: String(req.body?.filename || ""),
        data: String(req.body?.data || ""),
      });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.ca_upload",
        targetType: "review",
        targetId: review.id,
        metadata: { installed: Boolean(result?.installed), filename: result?.filename || null, subject: result?.subject || null },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/frida", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const action = String(req.body?.action || "start");
    try {
      const result = await androidDeviceFrida(review.id, action, { mode: review.android_scan?.device_mode || null });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.frida",
        targetType: "review",
        targetId: review.id,
        metadata: { action, frida_ready: Boolean(result?.frida_ready) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/device/frida/scripts", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceFridaScripts(review.id);
      return res.json({ scripts: result?.scripts || [] });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/frida/upload", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const filename = String(req.body?.filename || "payload.js").slice(0, 120);
    const content = String(req.body?.content || "");
    if (!content.trim()) return res.status(400).json({ error: "The payload is empty." });
    const size = Buffer.byteLength(content, "utf8");
    if (size > 512 * 1024) return res.status(413).json({ error: "The payload must be 512 KB or smaller." });
    try {
      const result = await androidDeviceFridaUpload(review.id, { filename, content });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.frida_upload",
        targetType: "review",
        targetId: review.id,
        metadata: { filename: result?.name || filename, size, replaced: Boolean(result?.replaced) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/frida/chain", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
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
      const result = await androidDeviceFridaChain(review.id, { packageName, scripts, duration });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.frida_chain",
        targetType: "review",
        targetId: review.id,
        metadata: { package: packageName, scripts, duration, mode: result?.mode || null, log: result?.log || null },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/frida/stop", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const packageName = String(req.body?.package || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      return res.status(400).json({ error: "A valid package name is required." });
    }
    try {
      const result = await androidDeviceFridaStop(review.id, packageName);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.frida_stop",
        targetType: "review",
        targetId: review.id,
        metadata: { package: packageName },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/device/components", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const packageName = String(req.query?.package || review.partial?.apk?.package || review.apk?.package || "").trim();
    if (!packageName) return res.status(400).json({ error: "The review has no installed package." });
    try {
      return res.json({ result: await androidDeviceComponents(review.id, packageName) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/component", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const packageName = String(req.body?.package || review.partial?.apk?.package || review.apk?.package || "").trim();
    if (!packageName) return res.status(400).json({ error: "The review has no installed package." });
    try {
      const result = await androidDeviceComponent(review.id, { ...req.body, package: packageName });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.component",
        targetType: "review",
        targetId: review.id,
        metadata: { package: packageName, kind: req.body?.kind || null, name: req.body?.name || null, ok: Boolean(result?.ok) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/fuzz-components", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const packageName = String(req.body?.package || review.partial?.apk?.package || review.apk?.package || "").trim();
    if (!packageName) return res.status(400).json({ error: "The review has no installed package." });
    try {
      const result = await androidDeviceFuzzComponents(review.id, { ...req.body, package: packageName });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.fuzz_components",
        targetType: "review",
        targetId: review.id,
        metadata: { package: packageName, kind: req.body?.kind || "activity", count: result?.results?.length || 0 },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/uninstall", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const packageName = String(req.body?.package || review.partial?.apk?.package || review.apk?.package || "").trim();
    if (!packageName) return res.status(400).json({ error: "The review has no installed package to uninstall." });
    try {
      const result = await androidDeviceUninstall(review.id, packageName);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.uninstall",
        targetType: "review",
        targetId: review.id,
        metadata: { package: packageName, ok: Boolean(result?.ok) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/clean", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const keep = String(req.body?.keep || readReviewContext(review)?.apk?.package || "").trim();
    try {
      const result = await androidDeviceClean(review.id, keep);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.clean",
        targetType: "review",
        targetId: review.id,
        metadata: { kept: keep || null, removed: result?.removed?.length || 0, failed: result?.failed?.length || 0 },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/unpin", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const packageName = String(req.body?.package || review.partial?.apk?.package || review.apk?.package || "").trim();
    if (!packageName) return res.status(400).json({ error: "The review has no installed package to unpin." });
    try {
      const result = await androidDeviceUnpin(review.id, packageName, Number(req.body?.duration) || 300);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.unpin",
        targetType: "review",
        targetId: review.id,
        metadata: { package: packageName, mode: result?.mode || null, log: result?.log || null },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/unpin/stop", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const packageName = String(req.body?.package || review.partial?.apk?.package || review.apk?.package || "").trim();
    if (!packageName) return res.status(400).json({ error: "The review has no installed package to unpin." });
    try {
      return res.json({ result: await androidDeviceUnpinStop(review.id, packageName) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/device/unpin/log", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      return res.json({ result: await androidDeviceUnpinLog(review.id, String(req.query?.log || "")) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/root", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceRoot(review.id);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.root",
        targetType: "review",
        targetId: review.id,
        metadata: { rooted: Boolean(result?.rooted) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/unroot", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    try {
      const result = await androidDeviceUnroot(review.id);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.unroot",
        targetType: "review",
        targetId: review.id,
        metadata: { rooted: Boolean(result?.rooted) },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/device/input", async (req, res) => {
    const review = deviceReviewOrError(req, res);
    if (!review) return;
    const action = String(req.body?.action || "");
    if (!["tap", "swipe", "key", "text"].includes(action)) {
      return res.status(400).json({ error: "Unsupported device action." });
    }
    try {
      await androidDeviceInput(review.id, req.body || {});
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_device.input",
        targetType: "review",
        targetId: review.id,
        metadata: {
          action,
          x: req.body?.x ?? null,
          y: req.body?.y ?? null,
          x1: req.body?.x1 ?? null,
          y1: req.body?.y1 ?? null,
          x2: req.body?.x2 ?? null,
          y2: req.body?.y2 ?? null,
          keycode: req.body?.keycode ?? null,
          text_length: action === "text" ? String(req.body?.text || "").length : null,
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ ok: true });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
}

export function registerDynamicRoutesAfterAndroid(router, api) {
  const { dynamicQueue, accessibleReview, reviewPayload, canManageReview } = api;
  router.post("/:id/verify/cancel", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can cancel dynamic verification." });
    }
    if (!["queued", "running"].includes(review.dynamic?.status)) {
      return res.status(409).json({ error: "Dynamic verification is not running." });
    }
    store.update(review.id, { dynamic: { ...review.dynamic, cancel_requested: true } });
    dynamicQueue.cancel(review.id);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "dynamic.cancel",
      targetType: "review",
      targetId: review.id,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    store.log(review.id, "warn", "Dynamic verification cancellation requested.");
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.get("/:id/dynamic-runner", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const androidPackage = isAndroidReview(review);
    if (androidPackage) {
      const android = await androidRunnerStatus({ reviewId: review.id });
      return res.json({ android, browser: { configured: false, ready: false, detail: "Not available for Android packages." } });
    }
    const browser = await browserRunnerStatus();
    return res.json({ android: { configured: false, ready: false, detail: "Not an Android package." }, browser });
  });
  
  for (const folder of ["android-evidence", "browser-evidence"]) {
    router.get(`/:id/${folder}/:name`, (req, res) => {
      const review = accessibleReview(req, res);
      if (!review) return;
      const name = path.basename(String(req.params.name || ""));
      const file = path.join(reviewDir(review.id), folder, name);
      if (!fs.existsSync(file)) return res.status(404).json({ error: "Evidence not found." });
      res.setHeader("Cache-Control", "no-store");
      res.sendFile(file);
    });
  }
  
  router.get("/:id/dynamic-evidence", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!review.dynamic_path) return res.status(404).json({ error: "Dynamic evidence is not available." });
    const file = path.resolve(config.dataDir, review.dynamic_path);
    if (!insideData(file) || !fs.existsSync(file)) return res.status(404).json({ error: "Dynamic evidence not found." });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Disposition", exportDisposition(review, "dynamic-evidence", "json"));
    res.sendFile(file);
  });
  
  router.get("/:id/run-history", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    return res.json({ runs: listRunHistory(review) });
  });
  
  router.get("/:id/run-history/:runId", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const run = readRunHistory(review, req.params.runId);
    if (!run) return res.status(404).json({ error: "That archived run was not found." });
    if (Array.isArray(run?.run?.modules)) {
      const modules = run.run.modules.map(normalizeNetworkModuleResult);
      return res.json({
        run: {
          ...run,
          run: {
            ...run.run,
            modules,
            counts: countAndroidModuleStatuses(modules),
          },
        },
      });
    }
    return res.json({ run });
  });
  
  router.delete("/:id/run-history/:runId", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can remove archived runs." });
    }
    const removed = deleteRunHistory({ store, review, runId: req.params.runId });
    if (!removed) return res.status(404).json({ error: "That archived run was not found." });
    store.log(review.id, "info", `Archived ${removed.type_label || removed.type} run removed from history.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "run_history.delete",
      targetType: "review",
      targetId: review.id,
      metadata: { run_id: removed.id, run_type: removed.type, status: removed.status },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ runs: listRunHistory(store.get(review.id)) });
  });
  
  router.delete("/:id/run-history", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can clear archived runs." });
    }
    const removed = clearRunHistory({ store, review });
    store.log(review.id, "info", `Cleared ${removed} archived run${removed === 1 ? "" : "s"}.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "run_history.clear",
      targetType: "review",
      targetId: review.id,
      metadata: { removed },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ runs: [] });
  });
  
  router.delete("/:id/verify", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can remove dynamic verification results." });
    }
    if (["queued", "running"].includes(review.dynamic?.status) || dynamicQueue.has(review.id)) {
      return res.status(409).json({ error: "Stop dynamic verification before removing its results." });
    }
    if (!review.dynamic && !review.dynamic_path) {
      return res.status(404).json({ error: "No dynamic verification results were found." });
    }
    if (review.dynamic_path) {
      const file = path.resolve(config.dataDir, review.dynamic_path);
      if (insideData(file)) {
        try { fs.rmSync(file, { force: true }); } catch { /* best effort */ }
      }
    }
    rewriteFindings(review, (document) => {
      let changed = false;
      for (const finding of Array.isArray(document.findings) ? document.findings : []) {
        if (finding.dynamic_validation && !finding.dynamic_validation.kind) {
          delete finding.dynamic_validation;
          changed = true;
        }
      }
      return changed;
    });
    store.update(review.id, { dynamic: null, dynamic_path: null });
    store.log(review.id, "info", "Dynamic verification results removed.");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "dynamic.clear",
      targetType: "review",
      targetId: review.id,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: reviewPayload(store.get(review.id)) });
  });
}
