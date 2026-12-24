import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import rateLimit from "express-rate-limit";
import { config, reviewDir } from "../../config.js";
import { findProjectById, recordAudit } from "../../accounts.js";
import { store } from "../../store.js";
import { renderHtmlReport } from "../../review/report.js";
import { archiveRun } from "../../review/run-history.js";
import { releaseReviewRunner, rebuildRunnerMap } from "../../dynamic/android-runner-pool.js";
import {
  runAndroidSuite, isTransientAndroidSuiteFailure, cancelAndroidSuite, androidDeviceStatus,
  androidDeviceStart, androidDeviceStop, waitForAndroidDevice, androidDeviceReset,
  androidDeviceInstall, androidDeviceExec, androidDeviceUninstall, androidDeviceClean, androidDeviceAdb,
  androidDeviceFrida, androidRunnerStatus, androidSuiteStatus, awaitInFlightAndroidSuite,
} from "../../dynamic/android-runner.js";
import { planSuiteAdoption, resetIdleRunningModules } from "../../dynamic/android-scan-adopt.js";
import {
  buildAndroidSuite, expandAndroidAuthCoverage, applyAndroidScanResults, deriveIdorModule,
  androidEmulatorCompatibility, recommendedAndroidApiLevel,
  androidArmTranslationInfo, ARM_TRANSLATION_API_LEVELS,
} from "../../dynamic/android-suite.js";
import { buildHelperApk, helperSpecFromFinding, normalizeHelperSpec, runHelperProbe } from "../../dynamic/helper-apk.js";
import { runComponentHelperProbes } from "../../dynamic/component-helper-probes.js";
import { mastgCoverage } from "../../dynamic/mastg.js";
import { filterModuleCommands } from "../../dynamic/android-modules/commands.js";
import { captureRuntimeSecrets } from "../../vault-capture.js";
import { storeVaultEntries, listVaultEntries, deleteVaultEntry } from "../../vault.js";
import { exportDisposition } from "../../review/export.js";
import { mergeSecretEntries, scrubDocument } from "../../secrets/firewall.js";
import { extractAndroidScanSecrets } from "../../dynamic/android-secrets.js";
import { ingestReviewFindings } from "../../library.js";
import { androidScanQueue } from "../../dynamic/android-scan-controller.js";
import {
  settleCancelledModules, sanitizeRuntimeValue, androidScanSummary, readFindingsDocument,
  readReviewContext, insideData, captureDatabaseArtifacts, replayIdorCandidates, probeWebSockets,
  listHelperApks, androidScanAccountGroups, androidScanCredentials, androidScanAccountId,
  appendReviewActivity, activeCounts, recoverAndroidForRetry, captureMitmSecrets,
} from "./route-helpers.js";

export const androidRestartLimiter = rateLimit({
  windowMs: 60_000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many Android scan restarts. Try again later." },
});

export function registerAndroidScanEarlyRoutes(router, api) {
  const { accessibleReview, reviewPayload, canManageReview, androidScanAborts } = api;
  function launchAndroidScan({ review, context, requested = [], allowStateChanging = false, deepUiDiscovery = false, resume = false, actor = null, force = false, deviceMode = config.androidDeviceMode, useInstalledApp = null, installExternal = false, apiLevel = config.androidApiLevel, reuseExistingDevice = false, credentialAccountId = null, secondaryAccountId = null, adoptInFlight = false }) {
    if (context && typeof context === "object" && !context.review_id) context.review_id = review.id;
    if (!force && (androidScanQueue.has(review.id) || review.android_scan?.status === "running")) {
      throw Object.assign(new Error("An Android scan is already running for this review."), { status: 409 });
    }
    const existing = review.android_scan || {};
    const requestedDeviceMode = String(deviceMode || "").trim();
    // Play Store images are Playground-only. Android pentest scans must use a
    // rootable AOSP emulator or an explicitly approved external device.
    const effectiveDeviceMode = ["emulator", "playstore", "external"].includes(requestedDeviceMode)
      ? requestedDeviceMode
      : (["external", "playstore"].includes(config.androidDeviceMode) ? config.androidDeviceMode : "emulator");
    const effectiveUseInstalled = useInstalledApp === null
      ? effectiveDeviceMode !== "emulator"
      : Boolean(useInstalledApp);
    const requestedApi = Number(apiLevel) || config.androidApiLevel;
    const selectedApi = effectiveDeviceMode === "playstore"
      ? config.androidPlaystoreApiLevel
      : [24, 26, 28, 30, 31, 32, 33, 34, 35, 36].includes(requestedApi)
        ? requestedApi
        : config.androidApiLevel;
    const effectiveApiLevel = reuseExistingDevice
      ? selectedApi
      : effectiveDeviceMode === "playstore"
        ? config.androidPlaystoreApiLevel
        : recommendedAndroidApiLevel(context, selectedApi);
    if (effectiveDeviceMode === "emulator") {
      const emulatorCompatibility = androidEmulatorCompatibility(context);
      if (!emulatorCompatibility.ok) {
        const minSdk = Number(context?.apk?.min_sdk) || 0;
        if (minSdk > Number(effectiveApiLevel)) {
          throw Object.assign(new Error(emulatorCompatibility.reason), { status: 409 });
        }
        store.log(review.id, "info", `Android emulator ABI remediation: ${emulatorCompatibility.reason} The runner will strip the incompatible native libraries from the test copy and scan the runnable surface on API ${effectiveApiLevel}.`);
      }
    }
    if (effectiveDeviceMode === "playstore" && Number(apiLevel) && Number(apiLevel) !== effectiveApiLevel) {
      store.log(review.id, "info", `Play Store emulator uses API ${effectiveApiLevel}; ignoring the requested API ${apiLevel}.`);
    }
    if (!reuseExistingDevice && effectiveDeviceMode !== "playstore" && effectiveApiLevel !== selectedApi) {
      const fallbackInfo = androidArmTranslationInfo(context);
      store.log(
        review.id,
        "info",
        fallbackInfo.mixed_x86_arm64
          ? `Package ships 32-bit x86 libraries with arm64 but no x86_64; using API ${effectiveApiLevel} x86 image for native x86 execution instead of API ${selectedApi} (ARM64 translation).`
          : `Package is ARM-only; using API ${effectiveApiLevel} AOSP image with ARM translation instead of API ${selectedApi}.`,
      );
    }
    const priorResults = resume
      ? (existing.modules || []).filter((module) => ["confirmed", "not_reproduced", "inconclusive", "skipped", "failed"].includes(module.status))
      : [];
    const priorIds = new Set(priorResults.map((module) => module.id));
    const requestedIds = requested.length
      ? requested
      : resume
        ? (existing.modules || [])
          .filter((module) => ["queued", "running"].includes(module.status))
          .map((module) => module.id)
        : [];
    const findingsDocument = readFindingsDocument(review)?.document || null;
    const findings = Array.isArray(findingsDocument?.findings) ? findingsDocument.findings : [];
    const project = review.project_id ? findProjectById(review.project_id) : null;
    const allowDataMutations = Boolean(project?.allow_data_mutations);
    const { credentials, hasCredentials, account: credentialAccount } = androidScanCredentials(review, credentialAccountId);
    if (hasCredentials) {
      // This helper runs outside the Express request scope, so it must use the
      // actor passed by the route. Referencing req here threw ReferenceError
      // for any review that had stored Android credentials, which blocked the
      // scan from ever being queued.
      recordAudit({
        orgId: review.org_id || actor?.orgId || null,
        actorId: actor?.actorId || null,
        action: "android_scan.credentials_used",
        targetType: "review",
        targetId: review.id,
        metadata: { fields: Object.keys(credentials).sort() },
        ip: actor?.ip || null,
      });
    }
    const plan = buildAndroidSuite({ context, requested: requestedIds, allowStateChanging, deepUiDiscovery, findings, hasCredentials, credentials, review });
    if (Array.isArray(plan.added_finding_modules) && plan.added_finding_modules.length) {
      store.log(review.id, "info", `Added Android modules to validate unresolved findings: ${plan.added_finding_modules.join(", ")}.`);
    }
    const authCoverage = expandAndroidAuthCoverage(plan.modules, { hasCredentials });
    if (resume) {
      // Resume must preserve the existing contexts and IDs. Rebuilding the
      // plan from expanded IDs would not match catalog entries.
      const resumable = (existing.modules || []).filter((module) => ["queued", "running"].includes(module.status));
      if (resumable.length) plan.modules = resumable;
    } else {
      plan.modules = authCoverage.modules;
    }
    const modules = [
      ...priorResults,
      ...plan.modules.filter((module) => !priorIds.has(module.id)).map((module) => ({ ...module, status: "queued" })),
    ];
    if (!plan.modules.length && !priorResults.length) {
      throw Object.assign(new Error("No Android scan modules were selected."), { status: 400 });
    }
    const startedAt = resume && existing.started_at ? existing.started_at : new Date().toISOString();
    let controller = new AbortController();
    androidScanAborts.set(review.id, controller);
    const renewScanController = () => {
      controller = new AbortController();
      androidScanAborts.set(review.id, controller);
    };
    androidScanQueue.add(review.id);
    if (!resume) {
      const archivedAndroid = archiveRun({ store, review, type: "android_scan" });
      if (archivedAndroid) store.log(review.id, "info", "Previous Android scan moved to run history.");
    }
    store.update(review.id, {
      android_scan: {
        status: "running",
        started_at: startedAt,
        completed_at: null,
        modules,
        counts: androidScanSummary(modules),
        coverage: Array.isArray(existing.coverage) ? existing.coverage : [],
        cancel_requested: false,
        pause_requested: false,
        restart_requested: false,
        resume_from: null,
        approval_required: false,
        pending_approval: null,
        approved_modules: resume ? (Array.isArray(existing.approved_modules) ? existing.approved_modules : []) : [],
        denied_modules: resume ? (Array.isArray(existing.denied_modules) ? existing.denied_modules : []) : [],
        allow_state_changing: allowStateChanging,
        deep_ui_discovery: resume
          ? Boolean(typeof deepUiDiscovery === "boolean" ? deepUiDiscovery : existing.deep_ui_discovery)
          : Boolean(plan.deep_ui_discovery),
        device_mode: effectiveDeviceMode,
        use_installed_app: effectiveUseInstalled,
        api_level: effectiveApiLevel,
        reuse_existing_device: Boolean(reuseExistingDevice),
        credential_account_id: credentialAccount?.id || null,
        secondary_account_id: secondaryAccountId || null,
        auth_coverage: resume ? (existing.auth_coverage || null) : (authCoverage.authenticated ? "authenticated" : "unauthenticated"),
        authenticated_activity: resume ? (existing.authenticated_activity || null) : null,
        validation_plans: Array.isArray(plan.validation_plans) ? plan.validation_plans : [],
        manual_validation: Array.isArray(plan.manual_validation) ? plan.manual_validation : [],
        framework: plan.framework || null,
        adapters: Array.isArray(plan.adapters) ? plan.adapters : [],
        next_modules: Array.isArray(plan.added_finding_modules) ? plan.added_finding_modules : [],
        install_method: null,
        gate: null,
        error: null,
        device: null,
        duration_ms: null,
        logcat_excerpt: null,
        logcat_candidates: [],
      },
    });
    store.log(review.id, "info", `Android scan queued: ${plan.modules.map((module) => module.label).join(", ")}.`);
    recordAudit({
      orgId: review.org_id || actor?.orgId || null,
      actorId: actor?.actorId || null,
      action: resume ? "android_scan.resume" : "android_scan.start",
      targetType: "review",
      targetId: review.id,
      metadata: {
        modules: plan.modules.map((module) => module.id),
        allow_state_changing: allowStateChanging,
        auth_coverage: authCoverage.authenticated ? "authenticated" : "unauthenticated",
      },
      ip: actor?.ip || null,
    });
  
    (async () => {
      let results = [...priorResults];
      let index = 0;
      let installedForRun = false;
      let allSensitive = [];
      let lastDevice = null;
      let lastApiLevel = null;
      let lastInstallMethod = null;
      let lastInstallActions = [];
      let lastEnvironment = null;
      let lastGate = null;
      let totalDuration = 0;
      let logcatExcerpt = null;
      let logcatCandidates = [];
      let authenticatedActivity = existing.authenticated_activity || null;
      let clearedBaseline = !authCoverage.authenticated || resume;
      let authFallbackLogged = false;
      const liveEvents = new Set();
      const applyLiveAndroidProgress = (module, progress) => {
        const current = store.get(review.id);
        const scanState = current?.android_scan;
        if (!scanState) return;
        for (const event of Array.isArray(progress?.events) ? progress.events : []) {
          if (!event?.id || liveEvents.has(event.id)) continue;
          liveEvents.add(event.id);
          store.log(review.id, ["warn", "error"].includes(event.level) ? event.level : "info", String(event.message || "").slice(0, 500));
        }
        const modules = (scanState.modules || []).map((item) => {
          const sameContext = (item.auth_context || "unauthenticated") === (module.auth_context || "unauthenticated");
          const sameModule = item.id === module.id
            || (module.base_id && item.base_id === module.base_id && sameContext);
          if (!sameModule) return item;
          const existing = Array.isArray(item.commands) ? item.commands : [];
          const byId = new Map(existing.map((command) => [command.id, command]));
          const moduleIds = new Set((plan.modules || []).map((entry) => String(entry.base_id || entry.id)));
          // Progress records are global to the runner. Keep only commands from
          // this module so one module's storage/database probes cannot appear
          // in another module's live check log.
          for (const command of filterModuleCommands(module.base_id || module.id, progress?.commands, moduleIds)) {
            if (!command?.id) continue;
            byId.set(command.id, { ...(byId.get(command.id) || {}), ...command });
          }
          return {
            ...item,
            commands: [...byId.values()],
            observations: Array.isArray(progress?.observations) ? progress.observations : item.observations,
            live: {
              current: progress?.current || null,
              executed: Number(progress?.executed) || 0,
              status: progress?.status || "running",
            },
          };
        });
        store.update(review.id, { android_scan: { ...scanState, modules } });
      };
      const androidTarget = () => effectiveDeviceMode === "external"
        ? `android://external/${lastDevice || "device"}`
        : effectiveDeviceMode === "playstore"
          ? "android://playstore-emulator"
          : "android://local-emulator";
      // Hard gate: no module may run until the selected device is ready. An
      // emulator must match the exact requested API level; an external device
      // is used as-is at whatever API level it reports. A failed gate ends the
      // run before the first module, rather than producing a stream of
      // misleading first-check failures.
      try {
        store.update(review.id, {
          android_scan: {
            ...(store.get(review.id)?.android_scan || {}),
            gate: "waiting_for_device",
            error: null,
          },
        });
        store.log(review.id, "info", effectiveDeviceMode === "external"
          ? "Waiting for the configured external Android device before starting any module."
          : `Waiting for Android API ${effectiveApiLevel} before starting any module.`);
        if (!reuseExistingDevice && effectiveDeviceMode !== "external") {
          await androidDeviceStop(review.id).catch(() => null);
        }
        const gate = await waitForAndroidDevice(review.id, {
          mode: effectiveDeviceMode,
          apiLevel: effectiveDeviceMode === "external" ? null : effectiveApiLevel,
        });
        if (!gate?.ready || (effectiveDeviceMode !== "external" && Number(gate.api_level) !== Number(effectiveApiLevel))) {
          throw new Error(`The Android device is not ready${effectiveDeviceMode === "external" ? "" : ` for API ${effectiveApiLevel}`}.`);
        }
        lastDevice = gate.device || null;
        lastApiLevel = gate.api_level;
        lastGate = gate;
        store.update(review.id, {
          android_scan: {
            ...(store.get(review.id)?.android_scan || {}),
            gate: "ready",
            device: gate.device || null,
            api_level: gate.api_level,
            error: null,
          },
        });
        store.log(review.id, "success", effectiveDeviceMode === "external"
          ? `External Android device ${gate.device || "connected"} is ready (API ${gate.api_level}); starting modules on the installed app.`
          : `Android API ${gate.api_level} is ready; starting modules.`);
      } catch (gateError) {
        const failedModules = plan.modules.map((item) => ({
          ...item,
          status: "skipped",
          reason: `Device gate failed: ${String(gateError?.message || gateError)}`,
        }));
        const gateState = store.get(review.id)?.android_scan || {};
        store.update(review.id, {
          android_scan: {
            ...gateState,
            status: "failed",
            modules: failedModules,
            counts: androidScanSummary(failedModules),
            completed_at: new Date().toISOString(),
            gate: "failed",
            error: String(gateError?.message || gateError),
          },
        });
        store.log(review.id, "error", `Android scan did not start: ${String(gateError?.message || gateError)}`);
        return;
      }
  
      let fridaReady = null;
      let fridaReason = null;
      const fridaModules = plan.modules.filter((item) => (
        /frida|objection/i.test(String(item.requires || "")) || ["frida", "objection"].includes(item.kind)
      ));
      if (fridaModules.length) {
        store.log(review.id, "info", "Waiting for Frida before starting Frida/Objection modules.");
        try {
          const frida = await androidDeviceFrida(review.id, "start", { mode: effectiveDeviceMode });
          fridaReady = Boolean(frida?.frida_ready);
          fridaReason = frida?.reason || null;
        } catch (fridaError) {
          fridaReady = false;
          fridaReason = String(fridaError?.message || fridaError);
        }
        if (fridaReady) {
          store.log(review.id, "success", `Frida is ready; ${fridaModules.length} Frida/Objection module${fridaModules.length === 1 ? "" : "s"} will run.`);
        } else {
          store.log(review.id, "warn", `Frida is not available after waiting: ${fridaReason || "frida-server did not start"}. Frida/Objection modules will be skipped; other modules will still run.`);
        }
      }
  
      const persistAndroidFindings = (moduleResults, secretIndex = null, suiteResult = null) => {
        const loaded = readFindingsDocument(review);
        if (!loaded) return;
        const document = secretIndex
          ? scrubDocument(loaded.document, secretIndex, { source: "runtime" })
          : loaded.document;
        const findingLogKey = (finding) => {
          const evidence = Array.isArray(finding?.evidence) && finding.evidence[0] ? finding.evidence[0] : {};
          return `${finding?.severity || ""}|${finding?.title || ""}|${evidence.path || ""}|${evidence.line_start || 1}`;
        };
        const beforeKeys = new Set((document.findings || []).map(findingLogKey));
        const currentReview = store.get(review.id) || review;
        const currentScan = currentReview.android_scan || {};
        const reviewForReport = suiteResult
          ? {
            ...currentReview,
            android_scan: {
              ...currentScan,
              install_actions: [...new Set([...(currentScan.install_actions || []), ...(suiteResult.install_actions || [])])],
              environment: suiteResult.environment || currentScan.environment || null,
            },
          }
          : currentReview;
        const applied = applyAndroidScanResults({
          document,
          modules: moduleResults,
          target: androidTarget(),
          review: reviewForReport,
        });
        if (!applied.added && !applied.updated && !applied.purged) return;
        fs.writeFileSync(loaded.file, `${JSON.stringify(document, null, 2)}\n`, "utf8");
        const updatedCounts = activeCounts(document.findings);
        const preview = document.findings.slice(0, 12).map((finding) => ({
          id: finding.id,
          severity: finding.severity,
          title: finding.title,
          status: finding.status,
        }));
        const rendered = renderHtmlReport({ reviewDir: reviewDir(review.id), document, context });
        store.update(review.id, {
          counts: updatedCounts,
          findings_preview: preview,
          report_path: path.relative(config.dataDir, rendered.reportPath),
          report_updated_at: new Date().toISOString(),
        });
        for (const finding of applied.findings || []) {
          if (beforeKeys.has(findingLogKey(finding))) continue;
          store.log(review.id, "finding", `Android finding [${String(finding.severity || "info").toUpperCase()}] ${finding.id || ""} — ${finding.title || "Runtime finding"}`);
        }
      };
      const validateComponentFindings = async () => {
        if (!allowStateChanging) return { checked: 0, confirmed: 0, denied: 0 };
        const loaded = readFindingsDocument(review);
        if (!loaded) return { checked: 0, confirmed: 0, denied: 0 };
        const document = loaded.document;
        const targets = (document.findings || [])
          .filter((finding) => finding?.component?.name && finding.status === "needs_validation")
          .slice(0, 12);
        let checked = 0;
        let confirmed = 0;
        let denied = 0;
        for (const finding of targets) {
          let spec = null;
          try { spec = helperSpecFromFinding(finding, context); } catch { spec = null; }
          if (!spec) continue;
          const runProbe = async (probeSpec) => {
            const built = await buildHelperApk(probeSpec, { reviewId: review.id, signal: controller.signal });
            if (!built?.ok || !built.helper?.helper_id) return null;
            const result = await runHelperProbe(built.helper, {
              reviewId: review.id,
              allowStateChanging: true,
              filename: review.filename || "",
              packageName: context.apk.package,
              deviceMode: effectiveDeviceMode,
              apiLevel: effectiveApiLevel,
              signal: controller.signal,
            });
            return { built, result };
          };
          const tested = await runProbe(spec);
          if (!tested) continue;
          const built = tested.built;
          const result = tested.result;
          let control = null;
          if (["start_activity", "send_broadcast"].includes(spec.operation)
            && (spec.action || spec.data || Object.keys(spec.extras || {}).length)) {
            control = await runProbe({ ...spec, action: "", data: "", extras: {} });
          }
          if (control?.result?.effect) {
            const controlFiles = new Set(control.result.effect.files || []);
            const testFiles = Array.isArray(result.effect?.files) ? result.effect.files : [];
            const attributed = testFiles.filter((file) => !controlFiles.has(file));
            if (result.effect) {
              result.effect = attributed.length
                ? { ...result.effect, confidence: "high", files: attributed, summary: `${attributed.length} state file(s) changed only when the crafted action/URI was supplied.` }
                : { ...result.effect, confidence: "low", summary: "State changed, but the control launch changed the same files." };
            }
          }
          const effect = result.effect || result.evidence?.effect || null;
          finding.dynamic_validation = {
            kind: "helper_apk",
            status: result.status,
            reason: result.reason,
            runner: "android",
            helper: result.evidence?.helper || built.helper,
            commands: result.evidence?.commands || [],
            observations: result.evidence?.observations || [],
            effect,
            control_effect: control?.result?.effect || null,
            control_status: control?.result?.status || null,
            checked_at: new Date().toISOString(),
          };
          const promotableEffect = effect && (
            effect.type === "data_returned"
            || effect.type === "token_interception"
            || (effect.type === "state_change" && effect.confidence === "high")
          );
          if (promotableEffect) {
            finding.severity = "high";
            finding.impact_status = "demonstrated";
            finding.impact = `${finding.impact} Demonstrated by probe: ${effect.summary || effect.type}.`;
          } else if (effect?.type === "state_change") {
            finding.impact_status = "state_change_observed";
            finding.dynamic_validation.impact_status = "state_change_observed";
          }
          if (result.status === "not_reproduced") {
            finding.status = "not_reproduced";
            finding.severity = "low";
            denied += 1;
          } else if (result.status === "confirmed") {
            finding.access_confirmed = true;
            finding.impact_status = "not_demonstrated";
            finding.status = "confirmed";
            confirmed += 1;
          }
          checked += 1;
        }
        if (!checked) return { checked, confirmed, denied };
        fs.writeFileSync(loaded.file, `${JSON.stringify(document, null, 2)}\n`, "utf8");
        const updatedCounts = activeCounts(document.findings);
        const preview = document.findings.slice(0, 12).map((finding) => ({
          id: finding.id,
          severity: finding.severity,
          title: finding.title,
          status: finding.status,
        }));
        renderHtmlReport({ reviewDir: reviewDir(review.id), document, context });
        store.update(review.id, { counts: updatedCounts, findings_preview: preview });
        store.log(review.id, "info", `Component validation: ${checked} probed, ${confirmed} reachable, ${denied} denied.`);
        return { checked, confirmed, denied };
      };
  
      while (index < plan.modules.length) {
        const module = plan.modules[index];
        const moduleBaseId = module.base_id || module.id;
        const loginEstablished = results.some((item) => (
          (item.base_id || item.id) === "login" && item.status === "confirmed"
        ));
        const playIntegrityGate = lastGate?.type === "play_integrity"
          || results.some((item) => (
            (item.base_id || item.id) === "login"
            && (Array.isArray(item.observations) ? item.observations : []).some((observation) => (
              observation?.type === "login.gate" && observation?.gate === "play_integrity"
            ))
          ));
        // Credentials are a session setup step. A server-enforced Play Integrity
        // or App Check rejection is not a credential failure: skip the
        // authenticated modules instead of running them without a session.
        if (module.auth_context === "authenticated" && !loginEstablished && playIntegrityGate) {
          results.push({
            id: module.id,
            base_id: moduleBaseId,
            auth_context: "skipped",
            label: module.label,
            kind: module.kind || "commands",
            safety: module.safety,
            status: "skipped",
            reason: lastGate?.reason || "Google Play Integrity or Firebase App Check rejected the harness build; this authenticated module was not run. Use a genuine Play build on a Play-enabled device or a test build with the app's debug provider.",
            observations: [{ type: "module.blocked", gate: "play_integrity", message: "Server-enforced integrity gate; credentials were not rejected." }],
            commands: [],
          });
          index += 1;
          continue;
        }
        // Credentials are a session setup step. If login fails, keep running
        // the same selected checks and report them as unauthenticated instead
        // of duplicating or skipping the module set.
        const effectiveAuthContext = module.auth_context === "authenticated" && !loginEstablished
          ? "unauthenticated"
          : (module.auth_context || "unauthenticated");
        if (module.auth_context === "authenticated" && !loginEstablished && !authFallbackLogged) {
          authFallbackLogged = true;
          store.log(review.id, "warn", "Credentialed access did not establish a session; the remaining checks will run unauthenticated.");
        }
        if (fridaReady === false && (/frida|objection/i.test(String(module.requires || "")) || ["frida", "objection"].includes(module.kind))) {
          results.push({
            id: module.id,
            base_id: moduleBaseId,
            auth_context: effectiveAuthContext,
            label: module.label,
            kind: module.kind || "frida",
            safety: module.safety,
            status: "skipped",
            reason: `Frida preflight failed: ${fridaReason || "frida-server did not become ready"}. No probe was run.`,
            observations: [],
            commands: [],
          });
          index += 1;
          continue;
        }
        const current = store.get(review.id) || review;
        const state = current.android_scan || {};
        if (state.cancel_requested) {
          store.update(review.id, {
            android_scan: {
              ...state,
              status: "cancelled",
              completed_at: new Date().toISOString(),
              cancel_requested: false,
              pause_requested: false,
              restart_requested: false,
              error: null,
            },
          });
          store.log(review.id, "warn", "Android scan cancelled.");
          if (installedForRun && !effectiveUseInstalled) {
            await androidDeviceUninstall(review.id, context.apk.package).catch(() => null);
          }
          return;
        }
        const deniedModules = Array.isArray(state.denied_modules) ? state.denied_modules : [];
        if (deniedModules.includes(module.id)) {
          results.push({
            id: module.id,
            base_id: moduleBaseId,
            auth_context: module.auth_context || "unauthenticated",
            label: module.label,
            kind: module.kind || "commands",
            safety: module.safety,
            status: "skipped",
            reason: "The operator declined the approval for this data-mutating module. It was not run.",
            observations: [{ type: "module.blocked", gate: "approval", message: "Data-mutation approval declined." }],
            commands: [],
          });
          index += 1;
          continue;
        }
        const approvedModules = Array.isArray(state.approved_modules) ? state.approved_modules : [];
        if (module.approval && !approvedModules.includes(module.id) && !allowDataMutations) {
          store.update(review.id, {
            android_scan: {
              ...state,
              status: "paused",
              approval_required: true,
              pending_approval: {
                module_id: module.id,
                label: module.label,
                kind: module.approval.kind || "data_mutation",
                reason: module.approval.reason || "This module changes data and needs approval.",
                actions: Array.isArray(module.approval.actions) ? module.approval.actions : [],
                requested_at: new Date().toISOString(),
              },
              resume_from: module.id,
              pause_requested: false,
              cancel_requested: false,
              restart_requested: false,
              error: null,
            },
          });
          store.log(review.id, "warn", `Android scan paused for approval before ${module.label}: ${module.approval.reason || "data-mutating module"}`);
          return;
        }
        if (module.approval && allowDataMutations) {
          store.log(review.id, "warn", `Android scan data mutation auto-approved by project setting before ${module.label}.`);
        }
        if (state.pause_requested) {
          store.update(review.id, {
            android_scan: {
              ...state,
              status: "paused",
              resume_from: module.id,
              pause_requested: false,
              cancel_requested: false,
              restart_requested: false,
              error: null,
            },
          });
          store.log(review.id, "warn", `Android scan paused before ${module.label}. Resume to continue.`);
          return;
        }
        if (state.restart_requested) {
          results = [];
          allSensitive = [];
          index = 0;
          const resetModules = plan.modules.map((item) => ({ ...item, status: "queued" }));
          store.update(review.id, {
            android_scan: {
              ...state,
              status: "running",
              modules: resetModules,
              counts: androidScanSummary(resetModules),
              coverage: [],
              restart_requested: false,
              pause_requested: false,
              cancel_requested: false,
              error: null,
            },
          });
          renewScanController();
          store.log(review.id, "warn", "Android scan restarted.");
          continue;
        }
  
        const statuses = [
          ...results,
          ...plan.modules
            .filter((item) => !results.some((result) => result.id === item.id))
            .map((item) => ({ ...item, status: item.id === module.id ? "running" : "queued" })),
        ];
        store.update(review.id, {
          android_scan: {
            ...state,
            status: "running",
            modules: statuses,
            counts: androidScanSummary(statuses),
          },
        });
        store.log(review.id, "info", `Android scan module starting: ${module.label}.`);
  
        let result;
        try {
          if (moduleBaseId === "idor") {
            // IDOR is derived from the api_calls module that already ran in
            // the same authentication context. Do not spawn the app a second
            // time; a launch failure is not an IDOR result.
            const contextResults = results.filter((item) => (
              (item.auth_context || "unauthenticated") === effectiveAuthContext
            ));
            result = {
              status: "completed",
              modules: [deriveIdorModule({ ...module, id: moduleBaseId, auth_context: effectiveAuthContext }, contextResults)],
            };
          } else {
            const runnerModule = {
              ...module,
              // The runner dispatches module-specific behavior by catalog ID.
              // Send the base ID for authenticated duplicates and re-tag the
              // result with the unique context ID after it returns.
              id: moduleBaseId,
              auth_context: effectiveAuthContext,
              ...(effectiveAuthContext === "authenticated" && authenticatedActivity
                ? { launcher_activity: authenticatedActivity }
                : {}),
            };
            const clearAppDataNow = !clearedBaseline
              && (!effectiveUseInstalled || effectiveDeviceMode === "playstore")
              && ["unauthenticated", "bootstrap"].includes(module.auth_context);
            if (clearAppDataNow) clearedBaseline = true;
            const componentsHelperPending = moduleBaseId === "components" && allowStateChanging;
            const suiteOptions = {
              reviewId: review.id,
              filename: review.filename || "",
              packageName: context.apk.package,
              allowStateChanging,
              credentials,
              deviceMode: effectiveDeviceMode,
              apiLevel: effectiveApiLevel,
              useInstalledApp: installedForRun ? true : effectiveUseInstalled,
              installExternal: effectiveDeviceMode === "external" && !installedForRun && installExternal !== false,
              reuseExistingDevice: Boolean(reuseExistingDevice),
              keepInstalled: componentsHelperPending || index < plan.modules.length - 1,
              cleanupInstalled: !componentsHelperPending && index === plan.modules.length - 1 && !effectiveUseInstalled,
              cleanupThirdParty: !componentsHelperPending && index === plan.modules.length - 1,
              clearAppData: clearAppDataNow,
              resetGate: false,
              signal: controller.signal,
              onProgress: (progress) => applyLiveAndroidProgress({ ...module, auth_context: effectiveAuthContext }, progress),
            };
            const retryableModules = new Set(["network", "ssl_pinning", "webview", "api_calls", "auth_token", "crypto", "java_hooks", "native_hooks", "runtime_probe"]);
            const maxAttempts = 3;
            let inconclusiveRetried = false;
            for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
              if (controller.signal.aborted) {
                const abort = new Error("Android scan cancelled or restarted.");
                abort.name = "AbortError";
                throw abort;
              }
              try {
                if (adoptInFlight && attempt === 0) {
                  const progress = await androidSuiteStatus(review.id);
                  const decision = planSuiteAdoption({
                    reviewId: review.id,
                    moduleId: moduleBaseId,
                    suiteStatus: progress,
                  });
                  if (decision.action === "adopt") {
                    store.log(review.id, "info", `Adopting the in-flight Android suite for ${module.label}.`);
                    const adopted = await awaitInFlightAndroidSuite(review.id, { signal: controller.signal });
                    if (adopted) {
                      result = adopted;
                      break;
                    }
                    store.log(review.id, "warn", `In-flight Android suite for ${module.label} ended without a result. Starting the module again.`);
                  }
                }
                result = await runAndroidSuite({ ...plan, modules: [runnerModule] }, suiteOptions);
              } catch (error) {
                // Cancellation is handled by the outer catch; other throws are
                // treated as transient infrastructure failures so they get the
                // same recovery attempts as an unreachable runner.
                if (controller.signal.aborted || error?.name === "AbortError") throw error;
                result = { status: "failed", reason: String(error?.message || error), modules: [] };
              }
              const first = Array.isArray(result.modules) ? result.modules[0] : null;
              if (isTransientAndroidSuiteFailure(result)) {
                if (attempt < maxAttempts - 1) {
                  store.log(review.id, "warn", `Android runner unreachable during ${module.label}; recovering and retrying (attempt ${attempt + 2}/${maxAttempts}).`);
                  const recovery = await recoverAndroidForRetry({
                    reviewId: review.id,
                    deviceMode: effectiveDeviceMode,
                    apiLevel: effectiveApiLevel,
                    signal: controller.signal,
                    attempt,
                  });
                  store.log(review.id, recovery.ok ? "info" : "warn", recovery.ok
                    ? `Runner/device recovered for ${module.label}; retrying.`
                    : `Runner/device recovery failed for ${module.label} (${recovery.reason}); retrying anyway.`);
                  continue;
                }
                const reason = `${result.reason || "Android runner became unreachable."} Retried ${maxAttempts} attempts with runner/device recovery.`;
                result = {
                  ...result,
                  reason,
                  modules: Array.isArray(result.modules) && result.modules.length
                    ? result.modules.map((item, itemIndex) => (itemIndex === 0 ? { ...item, reason } : item))
                    : [],
                };
                store.log(review.id, "error", `${module.label} failed after ${maxAttempts} attempts: ${reason}`);
                break;
              }
              const environmentFailure = first?.status === "inconclusive"
                && module.safety !== "state_changing"
                && /emulator (?:went offline|reset)|app is not installed|did not start for instrumentation|unable to find application|failed to spawn/i.test(String(first.reason || ""));
              const retryable = !inconclusiveRetried
                && first?.status === "inconclusive"
                && (environmentFailure
                  || (retryableModules.has(moduleBaseId)
                    && /not exercised|no .*traffic|did not observe|hook script loaded/i.test(String(first.reason || ""))));
              if (!retryable) break;
              inconclusiveRetried = true;
              store.log(review.id, "warn", `Retrying ${module.label} once with the app exercised; the first pass was inconclusive.`);
              await new Promise((resolve) => setTimeout(resolve, 1500));
            }
            if (result?.install_method && result.install_method !== "preinstalled") installedForRun = true;
          }
        } catch (error) {
          const latest = store.get(review.id)?.android_scan || {};
          if (controller.signal.aborted) {
            if (latest.restart_requested) {
              results = [];
              allSensitive = [];
              index = 0;
              installedForRun = false;
              const resetModules = plan.modules.map((item) => ({ ...item, status: "queued" }));
              store.update(review.id, {
                android_scan: {
                  ...latest,
                  status: "running",
                  modules: resetModules,
                  counts: androidScanSummary(resetModules),
                  coverage: [],
                  restart_requested: false,
                  pause_requested: false,
                  cancel_requested: false,
                  error: null,
                },
              });
              renewScanController();
              store.log(review.id, "warn", "Android scan restarted.");
              continue;
            }
            if (latest.cancel_requested) {
              const cancelledModules = settleCancelledModules(latest.modules);
              store.update(review.id, {
                android_scan: {
                  ...latest,
                  status: "cancelled",
                  modules: cancelledModules,
                  counts: androidScanSummary(cancelledModules),
                  completed_at: new Date().toISOString(),
                  cancel_requested: false,
                  pause_requested: false,
                  restart_requested: false,
                  error: null,
                },
              });
              store.log(review.id, "warn", "Android scan cancelled.");
              if (installedForRun && !effectiveUseInstalled) {
                await androidDeviceUninstall(review.id, context.apk.package).catch(() => null);
              }
              return;
            }
            if (latest.pause_requested) {
              store.update(review.id, {
                android_scan: {
                  ...latest,
                  status: "paused",
                  resume_from: module.id,
                  modules: (latest.modules || []).map((item) => (item.id === module.id ? { ...item, status: "queued" } : item)),
                  pause_requested: false,
                  cancel_requested: false,
                  restart_requested: false,
                  error: null,
                },
              });
              store.log(review.id, "warn", `Android scan paused before ${module.label}. Resume to continue.`);
              return;
            }
          }
          result = {
            status: "failed",
            reason: String(error?.message || error),
            modules: [{
              id: module.id,
              label: module.label,
              kind: module.kind,
              safety: module.safety,
              status: "failed",
              reason: String(error?.message || error),
            }],
          };
        }
        const rawModuleResult = (result.modules || [])[0] || {
          id: module.id,
          label: module.label,
          kind: module.kind,
          safety: module.safety,
          status: result.status === "skipped" ? "skipped" : "failed",
          reason: result.reason || "The runner returned no module result.",
        };
        const moduleResult = {
          ...rawModuleResult,
          id: module.id,
          base_id: moduleBaseId,
          auth_context: effectiveAuthContext,
          label: module.label || rawModuleResult.label,
          kind: rawModuleResult.kind || module.kind,
          safety: rawModuleResult.safety || module.safety,
        };
        const moduleIds = new Set((plan.modules || []).map((entry) => String(entry.base_id || entry.id)));
        if (Array.isArray(moduleResult.commands)) {
          moduleResult.commands = filterModuleCommands(moduleResult.base_id || moduleResult.id, moduleResult.commands, moduleIds);
        }
        sanitizeRuntimeValue(moduleResult);
        moduleResult.mastg = Array.isArray(module.mastg) ? module.mastg : (Array.isArray(moduleResult.mastg) ? moduleResult.mastg : []);
        moduleResult.mastg_manual = Array.isArray(module.mastg_manual) ? module.mastg_manual : (Array.isArray(moduleResult.mastg_manual) ? moduleResult.mastg_manual : []);
        if (module.static_hints) moduleResult.static_hints = module.static_hints;
        // Live progress accumulates every probe as it runs, but the final
        // runner result only carries the evidence commands it selected. Merge
        // the two so the check log remains the complete execution record
        // instead of collapsing from 53 probes to the one command in the result.
        const liveModule = (store.get(review.id)?.android_scan?.modules || []).find((item) => (
          item.id === moduleResult.id
          || (moduleResult.base_id
            && item.base_id === moduleResult.base_id
            && (item.auth_context || "unauthenticated") === (moduleResult.auth_context || "unauthenticated"))
        ));
        if (liveModule && Array.isArray(liveModule.commands) && liveModule.commands.length) {
          const mergedCommands = new Map();
          for (const command of liveModule.commands) {
            if (command?.id) mergedCommands.set(command.id, command);
          }
          for (const command of Array.isArray(moduleResult.commands) ? moduleResult.commands : []) {
            if (!command?.id) continue;
            mergedCommands.set(command.id, { ...(mergedCommands.get(command.id) || {}), ...command });
          }
          moduleResult.commands = [...mergedCommands.values()];
        }
        if (moduleBaseId === "components" && allowStateChanging) {
          try {
            const loaded = readFindingsDocument(review);
            const probed = await runComponentHelperProbes({
              review,
              context,
              document: loaded?.document || { findings: [] },
              moduleResult,
              deviceMode: effectiveDeviceMode,
              apiLevel: effectiveApiLevel,
              allowStateChanging,
              signal: controller.signal,
            });
            if (probed.count) {
              moduleResult.reason = probed.moduleResult.reason;
              moduleResult.commands = probed.moduleResult.commands;
              moduleResult.observations = probed.moduleResult.observations;
              sanitizeRuntimeValue(moduleResult);
              store.log(review.id, "info", `Component helper probes: ${probed.count} run, ${probed.confirmed} confirmed.`);
            }
          } catch (probeError) {
            if (controller.signal.aborted) throw probeError;
            store.log(review.id, "warn", `Component helper probes failed: ${String(probeError?.message || probeError).slice(0, 500)}`);
          }
        }
        if (moduleBaseId === "login" && moduleResult.status === "confirmed" && moduleResult.authenticated_activity) {
          authenticatedActivity = moduleResult.authenticated_activity;
          store.update(review.id, {
            android_scan: {
              ...(store.get(review.id)?.android_scan || {}),
              authenticated_activity: authenticatedActivity,
            },
          });
          store.log(review.id, "success", `Authenticated session established; authenticated pass will reopen ${authenticatedActivity}.`);
        }
        results.push(moduleResult);
        if (moduleBaseId === "api_calls") {
          try {
            await replayIdorCandidates(review, moduleResult, { allowStateChanging, store });
          } catch (replayError) {
            store.log(review.id, "warn", `IDOR replay failed: ${String(replayError?.message || replayError).slice(0, 400)}`);
          }
          try {
            await probeWebSockets(review, moduleResult, { store });
          } catch (socketError) {
            store.log(review.id, "warn", `WebSocket probe failed: ${String(socketError?.message || socketError).slice(0, 400)}`);
          }
        }
        let runtimeIndex = null;
        try {
          const moduleSecrets = extractAndroidScanSecrets([moduleResult], store.get(review.id)?.logs || []);
          if (moduleSecrets.length) {
            const currentReview = store.get(review.id) || review;
            const captured = captureRuntimeSecrets({ review: currentReview, entries: moduleSecrets });
            const added = captured.stored;
            runtimeIndex = mergeSecretEntries(review.id, captured.entries);
            if (added) {
              store.update(review.id, {
                vault_secret_count: (Number(store.get(review.id)?.vault_secret_count) || 0) + added,
              });
              store.log(review.id, "info", `Vault: stored ${added} runtime credential(s) from ${module.label}.`);
            }
          }
        } catch (vaultError) {
          store.log(review.id, "warn", `Vault capture failed for ${module.label}: ${String(vaultError?.message || vaultError).slice(0, 500)}`);
        }
        if (runtimeIndex) {
          Object.assign(moduleResult, scrubDocument(moduleResult, runtimeIndex, { source: "runtime" }));
          result.logcat_excerpt = scrubDocument(result.logcat_excerpt, runtimeIndex, { source: "runtime" });
          result.logcat_candidates = scrubDocument(result.logcat_candidates, runtimeIndex, { source: "runtime" });
          result.reason = scrubDocument(result.reason, runtimeIndex, { source: "runtime" });
        }
        if (moduleBaseId === "storage_deep") {
          try {
            const artifacts = await captureDatabaseArtifacts(review, moduleResult, store);
            if (artifacts.length) {
              store.update(review.id, {
                vault_secret_count: (Number(store.get(review.id)?.vault_secret_count) || 0) + artifacts.length,
              });
            }
          } catch (artifactError) {
            store.log(review.id, "warn", `Database artifact capture failed: ${String(artifactError?.message || artifactError).slice(0, 300)}`);
          }
        }
        persistAndroidFindings(results, runtimeIndex, result);
        totalDuration += Number(result.duration_ms) || 0;
        lastDevice = result.device || lastDevice;
        lastApiLevel = result.api_level || lastApiLevel;
        lastInstallMethod = result.install_method && result.install_method !== "preinstalled"
          ? result.install_method
          : lastInstallMethod;
        if (Array.isArray(result.install_actions) && result.install_actions.length && result.install_method !== "preinstalled") {
          lastInstallActions = [...new Set([...lastInstallActions, ...result.install_actions.map(String)])];
        }
        if (result.environment && typeof result.environment === "object") lastEnvironment = result.environment;
        lastGate = result.gate || lastGate;
        if (result.logcat_excerpt) logcatExcerpt = result.logcat_excerpt;
        if (Array.isArray(result.logcat_candidates) && result.logcat_candidates.length) logcatCandidates = result.logcat_candidates;
        if (Array.isArray(result.sensitive)) allSensitive.push(...result.sensitive);
        const level = moduleResult.status === "failed"
          ? "error"
          : moduleResult.status === "confirmed"
            ? "success"
            : moduleResult.status === "skipped" ? "warn" : "info";
        store.log(review.id, level, `Android scan module ${moduleResult.label || module.id}: ${moduleResult.status} — ${moduleResult.reason || "no reason"}`);
        for (const command of moduleResult.commands || []) {
          if (command?.internal || /network-unpin/i.test(String(command?.id || ""))) continue;
          const prefix = (command.argv || [])[0] === "shell" ? "adb " : "";
          store.log(review.id, "command", `$ ${prefix}${(command.argv || []).join(" ")} -> exit ${command.exit_code ?? "—"}`);
          if (command.stdout) store.log(review.id, "command", String(command.stdout).slice(0, 4000));
          if (command.stderr) store.log(review.id, "warn", String(command.stderr).slice(0, 2000));
        }
        for (const observation of moduleResult.observations || []) {
          store.log(review.id, "info", `Runtime observation: ${JSON.stringify(observation).slice(0, 600)}`);
        }
        const remaining = plan.modules
          .filter((item) => !results.some((resultItem) => resultItem.id === item.id))
          .map((item) => ({ ...item, status: "queued" }));
        const currentAfter = store.get(review.id) || review;
        store.update(review.id, {
          android_scan: {
            ...(currentAfter.android_scan || {}),
            status: "running",
            modules: [...results, ...remaining],
            counts: androidScanSummary(results),
            install_method: lastInstallMethod,
            install_actions: lastInstallActions,
            environment: lastEnvironment,
            rooted: Boolean(lastEnvironment?.rooted),
          },
        });
        index += 1;
      }
  
      const counts = androidScanSummary(results);
      const commandSecrets = extractAndroidScanSecrets(results, store.get(review.id)?.logs || []);
      if (commandSecrets.length) allSensitive.push(...commandSecrets);
      const current = store.get(review.id) || review;
      const finalSecretIndex = commandSecrets.length ? mergeSecretEntries(review.id, commandSecrets) : null;
      persistAndroidFindings(results, finalSecretIndex);
      try {
        await validateComponentFindings();
      } catch (probeError) {
        store.log(review.id, "warn", `Component validation probes failed: ${String(probeError?.message || probeError).slice(0, 500)}`);
      }
      try {
        const loaded = readFindingsDocument(store.get(review.id) || review);
        if (loaded) ingestReviewFindings({ review: store.get(review.id) || review, document: loaded.document });
      } catch {
        // Automatic library learning must not fail the Android scan.
      }
      if (installedForRun && !effectiveUseInstalled) {
        // The last module normally removes the package itself. This is a
        // safety net for a run that ended on a derived module (idor) or a
        // module that did not reach the runner.
        await androidDeviceUninstall(review.id, context.apk.package).catch(() => null);
      }
  
      const failed = results.some((module) => module.status === "failed");
      const confirmed = results.some((module) => module.status === "confirmed");
      const finalStatus = failed && !confirmed
        ? "failed"
        : results.length && results.every((module) => module.status === "skipped") ? "skipped" : "completed";
      store.update(review.id, {
        android_scan: {
          status: finalStatus,
          started_at: current.android_scan?.started_at || startedAt,
          completed_at: new Date().toISOString(),
          modules: results,
          counts,
          coverage: mastgCoverage(results),
          cancel_requested: false,
          pause_requested: false,
          restart_requested: false,
          resume_from: null,
          allow_state_changing: Boolean(current.android_scan?.allow_state_changing ?? allowStateChanging),
          device_mode: effectiveDeviceMode,
          use_installed_app: effectiveUseInstalled,
          reuse_existing_device: Boolean(current.android_scan?.reuse_existing_device),
          auth_coverage: current.android_scan?.auth_coverage || (authCoverage.authenticated ? "authenticated" : "unauthenticated"),
          authenticated_activity: authenticatedActivity || null,
          install_method: lastInstallMethod,
          install_actions: lastInstallActions,
          environment: lastEnvironment,
          gate: lastGate,
          error: finalStatus === "failed" ? "One or more Android scan modules failed." : null,
          reason: lastGate?.reason || null,
          device: lastDevice,
          api_level: lastApiLevel,
          duration_ms: totalDuration,
          logcat_excerpt: logcatExcerpt,
          logcat_candidates: logcatCandidates,
        },
      });
      if (allSensitive.length) {
        try {
          const captured = captureRuntimeSecrets({ review: current, entries: allSensitive });
          const added = captured.stored;
          mergeSecretEntries(review.id, captured.entries);
          if (added) {
            store.update(review.id, {
              vault_secret_count: (Number(store.get(review.id)?.vault_secret_count) || 0) + added,
            });
          }
        } catch (vaultError) {
          store.log(review.id, "warn", `Vault capture failed for Android scan output: ${String(vaultError?.message || vaultError).slice(0, 500)}`);
        }
      }
      void captureMitmSecrets(store.get(review.id) || current, "Android scan completion");
      store.log(
        review.id,
        finalStatus === "failed" ? "error" : "success",
        `Android scan ${finalStatus}: ${counts.confirmed} confirmed, ${counts.not_reproduced} not reproduced, ${counts.inconclusive} inconclusive, ${counts.skipped} skipped, ${counts.failed} failed.`,
      );
    })().catch((error) => {
      const current = store.get(review.id) || review;
      store.update(review.id, {
        android_scan: {
          ...(current.android_scan || {}),
          status: "failed",
          completed_at: new Date().toISOString(),
          error: String(error?.message || error),
        },
      });
      store.log(review.id, "error", `Android scan failed: ${String(error?.message || error).slice(0, 1000)}`);
    }).finally(() => {
      const finalState = store.get(review.id)?.android_scan?.status;
      if (["completed", "failed", "cancelled", "skipped"].includes(finalState)) {
        void releaseReviewRunner(review.id).catch((error) => {
          store.log(review.id, "warn", `Android runner cleanup failed: ${String(error?.message || error).slice(0, 300)}`);
        });
      }
      androidScanQueue.delete(review.id);
      androidScanAborts.delete(review.id);
    });
  
    return store.get(review.id);
  }
  
  router.get("/:id/android-scan/credentials", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can manage Android scan credentials." });
    }
    const accounts = androidScanAccountGroups(review);
    const selected = review.android_scan?.credential_account_id
      || accounts.find((account) => account.values.username && account.values.password)?.id
      || accounts[0]?.id
      || null;
    return res.json({
      accounts: accounts.map(({ values, ...account }) => account),
      selected_account_id: selected,
      secondary_account_id: review.android_scan?.secondary_account_id || null,
      username: accounts.find((account) => account.id === selected)?.username || null,
      has_password: Boolean(accounts.find((account) => account.id === selected)?.has_password),
      has_otp: Boolean(accounts.find((account) => account.id === selected)?.has_otp),
    });
  });
  
  router.delete("/:id/android-scan/credentials/accounts/:accountId", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can manage Android scan credentials." });
    }
    const accountId = String(req.params.accountId || "").trim();
    if (!/^[A-Za-z0-9_-]{1,80}$/.test(accountId)) return res.status(400).json({ error: "Invalid account id." });
    const entries = listVaultEntries([review.id])
      .filter((entry) => entry.source === "android-scan-credentials" && androidScanAccountId(entry) === accountId);
    if (!entries.length) return res.status(404).json({ error: "Stored account not found." });
    for (const entry of entries) deleteVaultEntry(entry.id);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android_scan.credentials_delete",
      targetType: "review",
      targetId: review.id,
      metadata: { account_id: accountId, fields: entries.map((entry) => entry.kind).sort() },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ deleted: true, account_id: accountId });
  });
  
  router.post("/:id/android-scan/credentials/reveal", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can reveal Android scan credentials." });
    }
    const { credentials } = androidScanCredentials(review, String(req.body?.account_id || "").trim() || null);
    if (!credentials.username && !credentials.password && !credentials.otp && !credentials.login_steps) {
      return res.status(404).json({ error: "No stored Android scan credentials were found." });
    }
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android_scan.credentials_reveal",
      targetType: "review",
      targetId: review.id,
      metadata: { fields: Object.keys(credentials).sort() },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ credentials });
  });
  
  router.post("/:id/android-scan/credentials", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can manage Android scan credentials." });
    }
    if (review.status !== "completed") {
      return res.status(409).json({ error: "Credentials can be saved after the static review completes." });
    }
    const fields = [
      { kind: "username", label: "Android test account username", value: req.body?.username },
      { kind: "password", label: "Android test account password", value: req.body?.password },
      { kind: "otp", label: "Android test account OTP or TOTP secret", value: req.body?.otp },
      { kind: "login_steps", label: "Android login steps", value: req.body?.login_steps },
    ];
    const accountId = String(req.body?.account_id || "default").trim();
    if (!/^[A-Za-z0-9_-]{1,80}$/.test(accountId)) return res.status(400).json({ error: "Invalid account id." });
    const accountLabel = String(req.body?.account_label || "").trim().slice(0, 120) || null;
    const entries = fields
      .filter((field) => field.value !== undefined && field.value !== null && String(field.value).length > 0)
      .map((field) => ({
        source: "android-scan-credentials",
        kind: field.kind,
        label: field.label,
        value: String(field.value),
        trusted: true,
        // Scope the dedupe fingerprint to the account. Two accounts may share
        // a password; without this the second save collapsed into the first.
        fingerprint: `android-scan:${accountId}:${field.kind}`,
        metadata: { purpose: "android-scan", account_id: accountId, account_label: accountLabel },
      }));
    if (!entries.length) return res.status(400).json({ error: "Provide at least one credential field." });
    try {
      const stored = storeVaultEntries({ review, entries });
      const fields = stored.entries.map((entry) => entry.kind);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_scan.credentials",
        targetType: "review",
        targetId: review.id,
        metadata: { fields },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      store.log(review.id, "info", `Android scan credentials stored in the Vault (${fields.join(", ")}).`);
      return res.status(201).json({ stored: stored.stored, fields, account_id: accountId });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/activity", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    return res.json({ activity: Array.isArray(review.activity) ? review.activity : [] });
  });
  
  router.post("/:id/activity", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can record activity." });
    }
    const entries = Array.isArray(req.body?.entries) ? req.body.entries : [req.body];
    if (!entries.filter(Boolean).length) {
      return res.status(400).json({ error: "No activity entries." });
    }
    try {
      const activity = appendReviewActivity(review, entries);
      return res.status(201).json({ activity });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });
  
  router.delete("/:id/activity", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can clear activity." });
    }
    store.update(review.id, { activity: [] });
    return res.json({ activity: [] });
  });
  
  router.get("/:id/android-scan/plan", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can plan the Android scan." });
    }
    if (review.status !== "completed") return res.status(409).json({ error: "The Android scan requires a completed review." });
    const contextFile = path.join(reviewDir(review.id), "context.json");
    let context;
    try {
      context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
    } catch {
      context = null;
    }
    if (!context?.apk?.package) return res.status(409).json({ error: "APK facts are unavailable." });
    try {
      const findingsDocument = readFindingsDocument(review)?.document || null;
      const findings = Array.isArray(findingsDocument?.findings) ? findingsDocument.findings : [];
      const { hasCredentials } = androidScanCredentials(review);
      const plan = buildAndroidSuite({ context, requested: [], findings, hasCredentials, review });
      const coverage = expandAndroidAuthCoverage(plan.modules, { hasCredentials });
      const runner = await androidRunnerStatus().catch(() => ({ configured: false }));
      const runnerModes = runner?.modes || {};
      const deviceModes = [
        {
          id: "emulator",
          label: "Local emulator",
          description: "AOSP google_apis image. Rootable, so Frida and Objection work. The uploaded package is installed and removed by the runner.",
          available: runnerModes.emulator !== false,
        },
        {
          id: "playstore",
          label: "Play Store emulator",
          description: "Google Play image. Sign in to Play, install the licensed app, and scan the installed package. Not rootable, so Frida and Objection modules are unavailable.",
          available: runnerModes.playstore !== false,
        },
        {
          id: "external",
          label: "External device (ADB)",
          description: "Install the uploaded build on an already-connected phone or emulator. Root/Frida availability depends on the device.",
          available: Boolean(runnerModes.external),
        },
      ];
      const armInfo = androidArmTranslationInfo(context);
      const recommendedApi = recommendedAndroidApiLevel(context, config.androidApiLevel);
      const emulatorCompatibility = androidEmulatorCompatibility(context);
      return res.json({
        recommended_api_level: recommendedApi,
        playstore_api_level: config.androidPlaystoreApiLevel,
        arm_translation_required: armInfo.arm_only,
        arm_translation_api_levels: ARM_TRANSLATION_API_LEVELS,
        emulator_compatible: emulatorCompatibility.ok,
        external_device_required: emulatorCompatibility.external_required,
        emulator_reason: emulatorCompatibility.reason,
        native_abis: emulatorCompatibility.abis,
        min_sdk: emulatorCompatibility.min_sdk,
        package: context.apk.package,
        modules: plan.modules.map((module) => ({
          id: module.id,
          label: module.label,
          kind: module.kind,
          safety: module.safety,
          applicable: module.kind !== "skip",
          reason: module.reason || null,
          mastg: module.mastg || [],
          mastg_manual: module.mastg_manual || [],
        })),
        triage: plan.triage || null,
        catalog: plan.catalog,
        device_modes: deviceModes,
        default_device_mode: runner?.default_mode || config.androidDeviceMode,
        auth_coverage: {
          available: coverage.authenticated,
          login_selected: coverage.login_selected,
          contexts: coverage.authenticated ? ["authenticated"] : ["unauthenticated"],
          module_count: coverage.modules.length,
        },
        runner,
      });
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }
  });
  
  router.get("/:id/android-helper", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can manage helper APKs." });
    }
    return res.json({ helpers: listHelperApks(review.id) });
  });
  
  router.post("/:id/android-helper", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can build helper APKs." });
    }
    if (review.status !== "completed") {
      return res.status(409).json({ error: "The helper APK builder requires a completed review." });
    }
    if (req.body?.authorization !== true) {
      return res.status(400).json({ error: "Confirm that you are authorized to test this package." });
    }
    let spec;
    try {
      if (req.body?.finding_id) {
        const loaded = readFindingsDocument(review);
        const finding = (loaded?.document?.findings || []).find((item) => item.id === req.body.finding_id);
        if (!finding) return res.status(404).json({ error: "Finding not found." });
        spec = helperSpecFromFinding(finding, { ...(readReviewContext(review) || {}), review_id: review.id });
        if (!spec) return res.status(400).json({ error: "This finding does not map to a helper APK probe. Provide an explicit spec instead." });
      } else {
        spec = normalizeHelperSpec(req.body?.spec || {});
      }
    } catch (error) {
      return res.status(400).json({ error: String(error?.message || error) });
    }
    const built = await buildHelperApk(spec, { reviewId: review.id });
    if (!built.ok) return res.status(502).json({ error: built.error });
    store.log(review.id, "info", `Helper APK built: ${built.helper.helper_id} (${spec.operation}).`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android_helper.build",
      targetType: "review",
      targetId: review.id,
      metadata: { helper_id: built.helper.helper_id, operation: spec.operation, permissions: spec.permissions },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(201).json(built.helper);
  });
  
  router.post("/:id/android-helper/:helperId/run", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can run helper APKs." });
    }
    if (review.status !== "completed") {
      return res.status(409).json({ error: "The helper APK runner requires a completed review." });
    }
    const helper = listHelperApks(review.id).find((item) => item.helper_id === req.params.helperId);
    if (!helper) return res.status(404).json({ error: "Helper APK not found." });
    const result = await runHelperProbe(helper, {
      reviewId: review.id,
      allowStateChanging: req.body?.allow_state_changing !== false,
      filename: review.filename || "",
      packageName: readReviewContext(review)?.apk?.package || null,
      deviceMode: req.body?.device_mode || null,
      apiLevel: req.body?.api_level || null,
    });
    store.log(review.id, result.status === "confirmed" ? "success" : "info", `Helper APK ${helper.helper_id}: ${result.status} — ${result.reason}`);
    return res.json(result);
  });
  
  router.post("/:id/android-helper/delete", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can delete helper APKs." });
    }
    const all = req.body?.all === true;
    const requested = (Array.isArray(req.body?.helper_ids) ? req.body.helper_ids : [])
      .map((item) => String(item || "").trim())
      .filter((item) => /^helper-[A-Za-z0-9-]+$/.test(item));
    if (!all && !requested.length) {
      return res.status(400).json({ error: "Choose at least one helper APK to delete." });
    }
    const wanted = new Set(requested);
    const dir = path.join(reviewDir(review.id), "helper-apks");
    if (!fs.existsSync(dir)) return res.json({ helper_ids: [], deleted: 0, failed: [] });
    let names = [];
    try {
      names = fs.readdirSync(dir);
    } catch (error) {
      return res.status(500).json({ error: `Could not read helper APK directory: ${String(error?.message || error)}` });
    }
    const removedIds = new Set();
    const failed = [];
    for (const name of names) {
      const match = name.match(/^(helper-[A-Za-z0-9-]+)\.(apk|json)$/);
      if (!match) continue;
      const helperId = match[1];
      if (!all && !wanted.has(helperId)) continue;
      try {
        fs.rmSync(path.join(dir, name), { force: true });
        removedIds.add(helperId);
      } catch (error) {
        failed.push({ helper_id: helperId, file: name, error: String(error?.message || error) });
      }
    }
    const helperIds = [...removedIds];
    if (helperIds.length) {
      store.log(review.id, "info", `Helper APK${helperIds.length === 1 ? "" : "s"} deleted: ${helperIds.length}${all ? " (all)" : ""}.`);
    }
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: all ? "android_helper.delete_all" : "android_helper.bulk_delete",
      targetType: "review",
      targetId: review.id,
      metadata: { helper_ids: helperIds, all, failed: failed.length },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    if (failed.length) {
      return res.status(500).json({
        error: `Could not delete ${failed.length} helper file${failed.length === 1 ? "" : "s"}: ${failed[0].error}`,
        helper_ids: helperIds,
        deleted: helperIds.length,
        failed,
      });
    }
    return res.json({ helper_ids: helperIds, deleted: helperIds.length, failed: [] });
  });

  router.delete("/:id/android-helper/:helperId", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can delete helper APKs." });
    }
    const helperId = String(req.params.helperId || "");
    if (!/^helper-[A-Za-z0-9-]+$/.test(helperId)) {
      return res.status(400).json({ error: "Invalid helper ID." });
    }
    const dir = path.join(reviewDir(review.id), "helper-apks");
    const removed = [];
    for (const name of [`${helperId}.json`, `${helperId}.apk`]) {
      const file = path.join(dir, name);
      try {
        if (fs.existsSync(file)) {
          fs.rmSync(file, { force: true });
          removed.push(name);
        }
      } catch (error) {
        return res.status(500).json({ error: `Could not delete helper APK: ${String(error?.message || error)}` });
      }
    }
    if (!removed.length) return res.status(404).json({ error: "Helper APK not found." });
    store.log(review.id, "info", `Helper APK deleted: ${helperId}.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android_helper.delete",
      targetType: "review",
      targetId: review.id,
      metadata: { helper_id: helperId },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ deleted: true, helper_id: helperId, files: removed });
  });
  
  router.get("/:id/android-helper/:helperId/download", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can download helper APKs." });
    }
    const helper = listHelperApks(review.id).find((item) => item.helper_id === req.params.helperId);
    if (!helper?.apk_path) return res.status(404).json({ error: "Helper APK not found." });
    const file = path.resolve(config.dataDir, helper.apk_path);
    if (!insideData(file) || !fs.existsSync(file)) return res.status(404).json({ error: "Helper APK not found." });
    res.setHeader("Content-Type", "application/vnd.android.package-archive");
    res.setHeader("Content-Disposition", exportDisposition(review, `helper-${helper.operation || "probe"}`, "apk"));
    res.setHeader("Cache-Control", "no-store");
    return res.sendFile(file);
  });
  
  api.launchAndroidScan = launchAndroidScan;
}

export function registerAndroidScanControlRoutes(router, api) {
  const { accessibleReview, reviewPayload, canManageReview, androidScanAborts, launchAndroidScan } = api;
  router.post("/:id/android-scan", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can run the Android scan." });
    }
    if (review.status !== "completed") {
      return res.status(409).json({ error: "The Android scan requires a completed review." });
    }
    if (req.body?.authorization !== true) {
      return res.status(400).json({ error: "Confirm that you are authorized to test this package." });
    }
    const contextFile = path.join(reviewDir(review.id), "context.json");
    let context;
    try {
      context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
    } catch {
      context = null;
    }
    if (!context?.apk?.package) {
      return res.status(409).json({ error: "APK facts are unavailable. Rerun the static review before starting the Android scan." });
    }
    const requested = Array.isArray(req.body?.modules)
      ? req.body.modules.map((module) => String(module)).filter(Boolean)
      : [];
    const reuseExistingDevice = Boolean(req.body?.reuse_existing_device);
    let requestedApi = req.body?.api_level || review.android_scan?.api_level || config.androidApiLevel;
    if (reuseExistingDevice) {
      const live = await androidDeviceStatus(review.id).catch(() => null);
      if (live?.ready && live.api_level) requestedApi = live.api_level;
    }
    try {
      const next = launchAndroidScan({
        review,
        context,
        requested,
        allowStateChanging: req.body?.allow_state_changing !== false,
        deepUiDiscovery: req.body?.deep_ui_discovery === true,
        resume: Boolean(req.body?.resume),
        deviceMode: req.body?.device_mode || review.android_scan?.device_mode || config.androidDeviceMode,
        apiLevel: requestedApi,
        reuseExistingDevice,
        credentialAccountId: req.body?.credential_account_id || null,
        secondaryAccountId: req.body?.secondary_account_id || null,
        useInstalledApp: typeof req.body?.use_installed_app === "boolean"
          ? req.body.use_installed_app
          : (review.android_scan?.use_installed_app ?? null),
        installExternal: req.body?.install_external !== false,
        actor: {
          actorId: req.user.id,
          orgId: review.org_id || req.user.org_id || null,
          ip: req.ip || req.socket?.remoteAddress || null,
        },
      });
      return res.status(202).json({ review: reviewPayload(next) });
    } catch (error) {
      return res.status(error.status || 400).json({ error: error.message });
    }
  });
  
  router.post("/:id/android-scan/approve", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can approve Android scan changes." });
    const scan = review.android_scan || {};
    if (scan.status !== "paused" || !scan.pending_approval) {
      return res.status(409).json({ error: "There is no pending Android scan approval." });
    }
    const pending = scan.pending_approval;
    const moduleId = String(req.body?.module_id || pending.module_id || "");
    if (!moduleId || moduleId !== pending.module_id) {
      return res.status(400).json({ error: "module_id must match the pending approval." });
    }
    const approved = req.body?.approved !== false;
    const approvedModules = new Set(Array.isArray(scan.approved_modules) ? scan.approved_modules : []);
    const deniedModules = new Set(Array.isArray(scan.denied_modules) ? scan.denied_modules : []);
    if (approved) {
      approvedModules.add(moduleId);
      deniedModules.delete(moduleId);
    } else {
      deniedModules.add(moduleId);
      approvedModules.delete(moduleId);
    }
    store.update(review.id, {
      android_scan: {
        ...scan,
        status: "paused",
        approval_required: false,
        pending_approval: null,
        approved_modules: [...approvedModules],
        denied_modules: [...deniedModules],
        pause_requested: false,
        cancel_requested: false,
        restart_requested: false,
        error: null,
      },
    });
    store.log(review.id, "warn", approved
      ? `Android scan approval granted for ${pending.label}. Resume to continue.`
      : `Android scan approval declined for ${pending.label}. The module will be skipped on resume.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: approved ? "android_scan.approve" : "android_scan.deny",
      targetType: "review",
      targetId: review.id,
      metadata: { module_id: moduleId },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.post("/:id/android-scan/pause", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can pause the Android scan." });
    if (review.android_scan?.status !== "running") return res.status(409).json({ error: "The Android scan is not running." });
    store.update(review.id, { android_scan: { ...review.android_scan, pause_requested: true, cancel_requested: false, restart_requested: false } });
    androidScanAborts.get(review.id)?.abort();
    cancelAndroidSuite(review.id).catch(() => {});
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android_scan.pause",
      targetType: "review",
      targetId: review.id,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    store.log(review.id, "warn", "Android scan pause requested; it will pause after the current module.");
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.post("/:id/android-scan/resume", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can resume the Android scan." });
    if (review.android_scan?.status !== "paused") return res.status(409).json({ error: "The Android scan is not paused." });
    const contextFile = path.join(reviewDir(review.id), "context.json");
    let context;
    try {
      context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
    } catch {
      context = null;
    }
    if (!context?.apk?.package) return res.status(409).json({ error: "APK facts are unavailable." });
    const requested = (review.android_scan.modules || []).filter((module) => ["queued", "running"].includes(module.status)).map((module) => module.id);
    try {
      const next = launchAndroidScan({
        review,
        context,
        requested,
        allowStateChanging: typeof req.body?.allow_state_changing === "boolean"
          ? req.body.allow_state_changing
          : Boolean(review.android_scan?.allow_state_changing),
        deepUiDiscovery: typeof req.body?.deep_ui_discovery === "boolean"
          ? req.body.deep_ui_discovery
          : Boolean(review.android_scan?.deep_ui_discovery),
        resume: true,
        deviceMode: req.body?.device_mode || review.android_scan?.device_mode || config.androidDeviceMode,
        apiLevel: req.body?.api_level || review.android_scan?.api_level || config.androidApiLevel,
        reuseExistingDevice: Boolean(req.body?.reuse_existing_device),
        credentialAccountId: req.body?.credential_account_id || review.android_scan?.credential_account_id || null,
        secondaryAccountId: req.body?.secondary_account_id || review.android_scan?.secondary_account_id || null,
        useInstalledApp: typeof req.body?.use_installed_app === "boolean"
          ? req.body.use_installed_app
          : (review.android_scan?.use_installed_app ?? null),
        installExternal: req.body?.install_external !== false,
        actor: {
          actorId: req.user.id,
          orgId: review.org_id || req.user.org_id || null,
          ip: req.ip || req.socket?.remoteAddress || null,
        },
      });
      return res.status(202).json({ review: reviewPayload(next) });
    } catch (error) {
      return res.status(error.status || 400).json({ error: error.message });
    }
  });
  
  router.post("/:id/android-scan/cancel", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can stop the Android scan." });
    if (!["running", "paused", "queued"].includes(review.android_scan?.status)) return res.status(409).json({ error: "The Android scan is not running." });
    const active = review.android_scan?.status === "running" && androidScanQueue.has(review.id);
    store.update(review.id, {
      android_scan: active
        ? { ...review.android_scan, cancel_requested: true, pause_requested: false, restart_requested: false }
        : {
          ...review.android_scan,
          status: "cancelled",
          modules: settleCancelledModules(review.android_scan.modules),
          counts: androidScanSummary(settleCancelledModules(review.android_scan.modules)),
          completed_at: new Date().toISOString(),
          cancel_requested: false,
          pause_requested: false,
          restart_requested: false,
          resume_from: null,
          error: null,
        },
    });
    androidScanAborts.get(review.id)?.abort();
    cancelAndroidSuite(review.id).catch(() => {});
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android_scan.cancel",
      targetType: "review",
      targetId: review.id,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    store.log(review.id, "warn", "Android scan cancellation requested.");
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.delete("/:id/android-scan", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can delete Android scan results." });
    }
    const scan = review.android_scan || {};
    if (["queued", "running"].includes(scan.status) || androidScanQueue.has(review.id)) {
      return res.status(409).json({ error: "Stop the Android scan before deleting its results." });
    }
    try {
      fs.rmSync(path.join(reviewDir(review.id), "android-evidence"), { recursive: true, force: true });
    } catch { /* evidence cleanup is best-effort */ }
    // Remove the run's validations from the findings and re-render the report.
    if (review.findings_path) {
      try {
        const findingsFile = path.resolve(config.dataDir, review.findings_path);
        if (fs.existsSync(findingsFile)) {
          const document = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
          let changed = false;
          for (const finding of Array.isArray(document.findings) ? document.findings : []) {
            if (finding.android_scan_validation) {
              delete finding.android_scan_validation;
              changed = true;
            }
            if (finding.dynamic_validation?.kind === "android_scan") {
              delete finding.dynamic_validation;
              changed = true;
            }
          }
          if (changed) {
            fs.writeFileSync(findingsFile, `${JSON.stringify(document, null, 2)}\n`, "utf8");
            const contextFile = path.join(reviewDir(review.id), "context.json");
            let context = {};
            try { if (fs.existsSync(contextFile)) context = JSON.parse(fs.readFileSync(contextFile, "utf8")); } catch { context = {}; }
            renderHtmlReport({ reviewDir: reviewDir(review.id), document, context });
            try {
              ingestReviewFindings({ review: store.get(review.id) || review, document });
            } catch {
              // Automatic library learning must not fail the delete request.
            }
          }
        }
      } catch (error) {
        store.log(review.id, "warn", `Android scan result cleanup: ${String(error?.message || error).slice(0, 300)}`);
      }
    }
    store.update(review.id, { android_scan: null });
    store.log(review.id, "info", "Android scan results deleted.");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "android.scan.clear",
      targetType: "review",
      targetId: review.id,
      metadata: { modules: Array.isArray(scan.modules) ? scan.modules.length : 0 },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.post("/:id/android-scan/restart", androidRestartLimiter, (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can restart the Android scan." });
    if (!["running", "paused", "queued", "completed", "failed", "cancelled", "skipped"].includes(review.android_scan?.status)) {
      return res.status(409).json({ error: "There is no Android scan to restart." });
    }
    if (review.android_scan.status === "running" && androidScanQueue.has(review.id)) {
      store.update(review.id, { android_scan: { ...review.android_scan, restart_requested: true, pause_requested: false, cancel_requested: false } });
      androidScanAborts.get(review.id)?.abort();
      cancelAndroidSuite(review.id).catch(() => {});
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "android_scan.restart",
        targetType: "review",
        targetId: review.id,
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      store.log(review.id, "warn", "Android scan restart requested.");
      return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
    }
    const contextFile = path.join(reviewDir(review.id), "context.json");
    let context;
    try {
      context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
    } catch {
      context = null;
    }
    if (!context?.apk?.package) return res.status(409).json({ error: "APK facts are unavailable." });
    const requested = Array.isArray(req.body?.modules) && req.body.modules.length
      ? req.body.modules.map((module) => String(module)).filter(Boolean)
      : (review.android_scan.modules || []).filter((module) => module.kind !== "skip").map((module) => module.id);
    try {
      const next = launchAndroidScan({
        review,
        context,
        requested,
        allowStateChanging: typeof req.body?.allow_state_changing === "boolean"
          ? req.body.allow_state_changing
          : Boolean(review.android_scan?.allow_state_changing),
        deepUiDiscovery: typeof req.body?.deep_ui_discovery === "boolean"
          ? req.body.deep_ui_discovery
          : Boolean(review.android_scan?.deep_ui_discovery),
        resume: false,
        force: true,
        deviceMode: req.body?.device_mode || review.android_scan?.device_mode || config.androidDeviceMode,
        apiLevel: req.body?.api_level || review.android_scan?.api_level || config.androidApiLevel,
        reuseExistingDevice: Boolean(req.body?.reuse_existing_device),
        credentialAccountId: req.body?.credential_account_id || review.android_scan?.credential_account_id || null,
        secondaryAccountId: req.body?.secondary_account_id || review.android_scan?.secondary_account_id || null,
        installExternal: req.body?.install_external !== false,
        actor: {
          actorId: req.user.id,
          orgId: review.org_id || req.user.org_id || null,
          ip: req.ip || req.socket?.remoteAddress || null,
        },
      });
      return res.status(202).json({ review: reviewPayload(next) });
    } catch (error) {
      return res.status(error.status || 400).json({ error: error.message });
    }
  });
}

export function registerAndroidScanRecoveryTimer(api) {
  const { launchAndroidScan } = api;
  async function recoverInterruptedAndroidScans() {
    await rebuildRunnerMap().catch(() => null);
    for (const review of store.list()) {
      const scan = review.android_scan;
      if (!scan || !["queued", "running"].includes(scan.status) || androidScanQueue.has(review.id)) continue;
      if (scan.cancel_requested) {
        store.update(review.id, {
          android_scan: {
            ...scan,
            status: "cancelled",
            completed_at: new Date().toISOString(),
            cancel_requested: false,
            pause_requested: false,
            reason: "Cancelled; the scan process was no longer active.",
          },
        });
        store.log(review.id, "warn", "Android scan marked cancelled; no active scan process remained.");
        continue;
      }
      if (scan.pause_requested) continue;
      if ((Number(scan.recovery_attempts) || 0) >= 2) continue;
      let context = null;
      try { context = JSON.parse(fs.readFileSync(path.join(reviewDir(review.id), "context.json"), "utf8")); } catch { context = null; }
      if (!context?.apk?.package) continue;
      const runningModule = (scan.modules || []).find((module) => module.status === "running");
      const suiteStatus = await androidSuiteStatus(review.id).catch(() => null);
      const decision = planSuiteAdoption({
        reviewId: review.id,
        moduleId: runningModule?.base_id || runningModule?.id || null,
        suiteStatus,
      });
      const modules = decision.action === "adopt" ? (scan.modules || []) : resetIdleRunningModules(scan.modules);
      store.update(review.id, {
        android_scan: {
          ...scan,
          status: "running",
          modules,
          pause_requested: false,
          recovery_attempts: (Number(scan.recovery_attempts) || 0) + 1,
          error: null,
        },
      });
      store.log(review.id, "warn", decision.action === "adopt"
        ? "Android scan was interrupted by a service restart; adopting the suite already running on the device."
        : "Android scan was interrupted by a service restart; resuming on the existing device.");
      try {
        launchAndroidScan({
          review: store.get(review.id),
          context,
          requested: [],
          allowStateChanging: Boolean(scan.allow_state_changing),
          resume: true,
          deviceMode: scan.device_mode || config.androidDeviceMode,
          apiLevel: scan.api_level || config.androidApiLevel,
          useInstalledApp: scan.use_installed_app ?? null,
          reuseExistingDevice: true,
          adoptInFlight: decision.action === "adopt",
          force: true,
          credentialAccountId: scan.credential_account_id || null,
          secondaryAccountId: scan.secondary_account_id || null,
          actor: { actorId: review.created_by || null, orgId: review.org_id || null, ip: null },
        });
      } catch (error) {
        store.log(review.id, "warn", `Android scan auto-resume failed: ${String(error?.message || error).slice(0, 500)}`);
      }
    }
  }
  void recoverInterruptedAndroidScans().catch((error) => {
    console.warn(`[android-scan] startup adoption failed: ${error?.message || error}`);
  });
  const scanRecoveryTimer = setInterval(() => {
    void recoverInterruptedAndroidScans().catch((error) => {
      console.warn(`[android-scan] recovery pass failed: ${error?.message || error}`);
    });
  }, 60000);
  scanRecoveryTimer.unref?.();
}
