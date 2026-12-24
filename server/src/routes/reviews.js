import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import express from "express";
import multer from "multer";
import rateLimit from "express-rate-limit";
import { config, paths, reviewDir } from "../config.js";
import { safeRelativePath } from "../archive.js";
import {
  addProjectMember,
  canAccessProject,
  canManageProject,
  createProject,
  deleteProject,
  findAccessibleProjectByName,
  findOrganizationById,
  findProjectById,
  getMembership,
  listProjectsForUser,
  recordAudit,
  removeProjectMember,
  userCan,
  updateProjectSettings,
} from "../accounts.js";
import { currentSessionToken } from "../auth.js";
import { assertModelForProvider, resolveLlmConfig } from "../llm.js";
import { archiveReviewFindings, ingestReviewFindings } from "../library.js";
import { store, publicReview, publicSummary, newReviewRecord } from "../store.js";
import { deleteSchedulesForProject } from "../scheduler/store.js";
import { ensureReviewSourceHashes, logSourceFingerprint, prepareReusableFacts, prepareSourceFingerprint } from "../review/source-reuse.js";
import { normalizeTarget } from "../review/verify.js";
import { androidRunnerStatus, androidExternalDevices, restartAndroidRunnerContainer, runAndroidSuite, isTransientAndroidSuiteFailure, cancelAndroidSuite, androidDeviceStatus, androidDeviceStart, androidDeviceStop, waitForAndroidDevice, androidDeviceReset, androidDeviceScreenshot, androidDeviceMitmLog, androidDeviceMitmSecrets, androidDeviceProxyFlows, androidDeviceProxyReplay, androidDeviceInput, androidDeviceInstall, androidDeviceAdb, androidDeviceExec, androidDevicePull, androidDeviceReplay, androidDeviceWebSocket, androidDeviceTools, androidDeviceProxy, androidDeviceCa, androidDeviceCaUpload, androidDeviceFrida, androidDeviceFridaScripts, androidDeviceFridaUpload, androidDeviceFridaChain, androidDeviceFridaStop, androidDeviceUninstall, androidDeviceClean, androidDeviceUnpin, androidDeviceUnpinStop, androidDeviceUnpinLog, androidDeviceComponents, androidDeviceComponent, androidDeviceFuzzComponents, androidDeviceRoot, androidDeviceUnroot } from "../dynamic/android-runner.js";
import { buildAndroidSuite, expandAndroidAuthCoverage, applyAndroidScanResults, deriveIdorModule, storageDatabasePaths, androidArmTranslationInfo, androidEmulatorCompatibility, recommendedAndroidApiLevel, ARM_TRANSLATION_API_LEVELS } from "../dynamic/android-suite.js";
import { countAndroidModuleStatuses, normalizeNetworkModuleResult } from "../dynamic/android-network.js";
import { buildWebSuite, applyWebScanResults, webScanSummary, webScanReport, WEB_SUITE_CATALOG, webCoverageSummary } from "../dynamic/web-suite.js";
import { runWebSuite, cancelWebSuite, webRunnerConfigured, webRunnerStatus, startWebProxy, stopWebProxy, webProxyStatus, webProxyFlows, clearWebProxyFlows, replayWebProxy, webProxyCa } from "../dynamic/web-runner.js";
import { buildHelperApk, helperSpecFromFinding, normalizeHelperSpec, runHelperProbe } from "../dynamic/helper-apk.js";
import { mastgCoverage } from "../dynamic/mastg.js";
import { browserRunnerStatus } from "../dynamic/browser-runner.js";
import { webStaticHints, iosStaticHints } from "../review/dynamic-hints.js";
import { readWorkerStatus } from "../worker-status.js";
import { getGlobalSettings, getResourceSettings, updateGlobalSettings } from "../settings.js";
import { renderHtmlReport, writeEnrichmentArtifacts } from "../review/report.js";
import { runFrameworkExtract, frameworkArtifactPath } from "../review/framework-extract.js";
import { fingerprintFinding, getFindingFeedback, feedbackSummary, listSuppressions, recordFindingFeedback, similarFindings } from "../feedback.js";
import { archiveRun, clearRunHistory, deleteRunHistory, listRunHistory, readRunHistory } from "../review/run-history.js";
import { listReviewRunners, controlReviewRunner, releaseReviewRunner, removeReviewRunner } from "../dynamic/android-runner-pool.js";
import { controlRunnerHost, runnerHostLogs } from "../dynamic/runner-host.js";
import { backfillBackgrounds } from "../review/background.js";
import { ensureBasicPocs } from "../review/enrich.js";
import { ensureSourceArchive, sourceRoots, resolveSourceFile, listSourceTree, readSourceFile } from "../review/source-viewer.js";
import { sanitizeDocument } from "../review/terminology.js";
import { persistCompanionArtifacts } from "../review/companion-upload.js";
import { safeRemoveDir } from "../review/cleanup.js";
import { filterModuleCommands } from "../dynamic/android-modules/commands.js";
import { probeApiAbuse } from "../dynamic/android-api-abuse.js";
import { exportDisposition } from "../review/export.js";
import { buildSarif } from "../review/sarif.js";
import {
  cancelApkDecode,
  contentTypeFor,
  decodeApk,
  listApkEntries,
  listDecoded,
  previewApkEntry,
  readApkEntryBuffer,
  readDecodedFile,
  readManifest,
  resolveApkPath,
} from "../review/apk-browser.js";
import { readPseudoMapping, runApkPseudoMapping } from "../review/apk-unmangle.js";
import { iosInfo, listIosEntries, previewIosEntry, readIosEntryBuffer } from "../review/ios-browser.js";
import { importPublicRepo } from "../repo-import.js";
import { createZip } from "../zip.js";
import { deleteVaultEntry, deleteVaultForReview, listVaultEntries, revealVaultEntry, storeVaultArtifact, storeVaultEntries } from "../vault.js";
import { captureRuntimeSecrets } from "../vault-capture.js";
import { mergeSecretEntries, scrubDocument } from "../secrets/firewall.js";
import { credentialMarkerMap, credentialPromptBlock, reviewCredentialEntries, reviewSecretIndex } from "../secrets/ai-access.js";
import { extractAndroidScanSecrets } from "../dynamic/android-secrets.js";
import { buildScanRuleCatalog, resolveScanRuleAiDefaults, scanRuleFirewall } from "../review/scan-rules.js";
import { buildAttackFactGraph, describeManualStep, executeAttackPath, generateAttackPaths, harvestStepProduces, pathIsFullyExecutable, proposeExpandedPaths } from "../review/attack-paths.js";
import { buildRequestMap, mergeRequestMapDynamic } from "../review/request-map.js";
import { DEFAULT_SCAN_SPEED, SCAN_SPEEDS, isScanSpeed, resolveScanSpeed } from "../scan-speed.js";
import { androidScanQueue } from "../dynamic/android-scan-controller.js";
import { webScanQueue } from "../dynamic/web-scan-controller.js";
import { androidRestartLimiter, registerAndroidScanEarlyRoutes, registerAndroidScanControlRoutes, registerAndroidScanRecoveryTimer } from "./reviews/android-scan.js";
import { registerDynamicVerifyRoutes, registerDynamicDeviceRoutes, registerDynamicRoutesAfterAndroid } from "./reviews/dynamic.js";
import { registerWebScanDeleteRoute, registerWebScanRoutes } from "./reviews/web-scan.js";
import {
  settleCancelledModules,
  sanitizeRuntimeValue,
  evidenceDir,
  safeEvidenceName,
  matchesImageSignature,
  cleanupFiles,
  removeReviewDir,
  insideData,
  canViewReview,
  isAndroidReview,
  isIosReview,
  androidScanAccountGroups,
  androidScanCredentials,
  reviewUploadAvailable,
  activeCounts,
  androidScanSummary,
  readFindingsDocument,
  rewriteFindings,
  readReviewContext,
  canManageReview,
  sanitizeActivityEntry,
  appendReviewActivity,
  accessibleReview,
  deviceReviewOrError,
  projectForUpload,
  requestedScanSpeed,
  requestedReviewModeOverride,
  recoverAndroidForRetry,
  projectMetadata,
} from "./reviews/route-helpers.js";

// Command output can contain NUL bytes or unpaired UTF-16 surrogates from
// binary databases and preference files. PostgreSQL jsonb rejects \u0000, so
// sanitize runtime results before they are persisted or logged.
const AI_PROVIDER_VALUES = new Set(["", "opencode", "xai", "openai", "ollama", "none"]);
const AI_MODEL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,199}$/;

export function readAiSettings(body, current = {}) {
  const provider = body?.ai_provider !== undefined
    ? String(body.ai_provider || "").trim().toLowerCase()
    : String(current.ai_provider || "").trim().toLowerCase();
  let model = body?.ai_model !== undefined
    ? String(body.ai_model || "").trim()
    : String(current.ai_model || "").trim();
  const providerModels = Array.isArray(getGlobalSettings().provider_models?.[provider])
    ? getGlobalSettings().provider_models[provider]
    : [];
  if (provider && model) {
    // Reject an unavailable or cross-provider model instead of blanking it:
    // a blank selection inherits the global model, which may belong to a
    // different provider and then never runs as the user chose.
    assertModelForProvider(provider, model, providerModels);
  }
  if (!AI_PROVIDER_VALUES.has(provider)) {
    throw Object.assign(new Error("AI provider must be opencode, xai, openai, ollama, none, or inherited."), { status: 400 });
  }
  if (!provider && model) {
    // An inherited provider plus an explicitly pinned model must still agree
    // with the platform default provider. Otherwise the save looks valid but
    // the next review fails with a cross-provider mismatch.
    const global = getGlobalSettings();
    const platformProvider = String(global.platform_default_provider || global.llm_provider || "").toLowerCase();
    if (platformProvider === "opencode") {
      if (!model.includes("/")) {
        throw Object.assign(new Error(`The platform default is OpenCode; model "${model}" is not an OpenCode model. Select its provider explicitly or choose an OpenCode model.`), { status: 400 });
      }
    } else if (platformProvider) {
      const allowed = Array.isArray(global.provider_models?.[platformProvider])
        ? global.provider_models[platformProvider].map((entry) => String(entry?.id || entry)).filter(Boolean)
        : [];
      if (allowed.length && !allowed.includes(model)) {
        throw Object.assign(new Error(`The platform default is ${platformProvider}; model "${model}" is not available for ${platformProvider}. Select the provider explicitly or choose a ${platformProvider} model.`), { status: 400 });
      }
    }
  }
  // OpenCode model IDs are provider-qualified. Ollama, xAI, and
  // OpenAI-compatible endpoints use bare model names or name:tag, so only
  // OpenCode requires the slash.
  const requiresProviderPrefix = provider === "opencode";
  if (model && (!AI_MODEL_PATTERN.test(model) || (requiresProviderPrefix && !model.includes("/")))) {
    throw Object.assign(new Error(requiresProviderPrefix
      ? "OpenCode model must look like provider/model, for example opencode-go/deepseek-v4-pro."
      : "AI model contains unsupported characters."), { status: 400 });
  }
  return { provider, model };
}

function pruneEmptyProject(projectId) {
  if (!projectId) return false;
  // Keep the project while any review still points at it. Once the last
  // review is gone the project must disappear from every list, so remove its
  // schedules and the registry entry together.
  if (store.list().some((review) => review.project_id === projectId)) return false;
  deleteSchedulesForProject(projectId);
  return deleteProject(projectId);
}

const router = express.Router();
const requestMapLimiter = rateLimit({
  windowMs: 60_000,
  limit: 60,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many request-map builds. Try again later." },
});
const reviewRouterLimiter = rateLimit({
  windowMs: 60_000,
  limit: (req) => (userCan(req.user, "infrastructure")
    ? Number(process.env.REVIEW_ROUTE_RATE_LIMIT_ADMIN) || 6000
    : Number(process.env.REVIEW_ROUTE_RATE_LIMIT) || 1500),
  keyGenerator: (req) => (req.user?.id ? `user:${req.user.id}` : `ip:${req.ip}`),
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many review requests. Try again later." },
});
router.use(reviewRouterLimiter);
const attackPathJobs = new Set();
const attackPathRuns = new Map();
const androidScanAborts = new Map();
const webScanAborts = new Map();
const apkDecodeQueue = [];
let apkDecodeRunning = false;

function scheduleApkDecode(review) {
  if (!review?.id) return;
  if (!isAndroidReview(review)) return;
  apkDecodeQueue.push(review);
  if (apkDecodeRunning) return;
  apkDecodeRunning = true;
  void (async () => {
    while (apkDecodeQueue.length) {
      const next = apkDecodeQueue.shift();
      // Mapping uploads must invalidate any cached obfuscated tree.
      const force = Boolean(next.mapping_path);
      for (const kind of ["java", "smali"]) {
        const label = kind === "java" ? "Java" : "Smali";
        try {
          store.log(next.id, "info", `Preparing ${label} source in the background${force ? " with uploaded mapping" : ""}.`);
          const result = await decodeApk(next, kind, { force });
          store.log(next.id, "info", `${label} source ready (${result.files || 0} files).`);
        } catch (error) {
          store.log(next.id, "warn", `${label} source decode failed: ${String(error?.message || error).slice(0, 500)}`);
        }
      }
    }
    apkDecodeRunning = false;
  })();
}

const upload = multer({
  dest: paths.uploads,
  limits: {
    fileSize: config.maxUploadBytes,
    files: config.maxFiles + 3,
    fields: 24,
    fieldSize: 8 * 1024 * 1024,
  },
});

const uploadFields = upload.fields([
  { name: "archive", maxCount: 1 },
  { name: "files", maxCount: config.maxFiles },
  { name: "vault_files", maxCount: 20 },
  { name: "companion_archive", maxCount: 1 },
  { name: "companion_files", maxCount: config.maxFiles },
  { name: "mapping", maxCount: 1 },
]);

const evidenceUpload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 12 * 1024 * 1024,
    files: 8,
    fields: 4,
    fieldSize: 4096,
  },
});

const EVIDENCE_TYPES = new Map([
  [".png", "image/png"],
  [".jpg", "image/jpeg"],
  [".jpeg", "image/jpeg"],
  [".webp", "image/webp"],
  [".gif", "image/gif"],
]);

export function createReviewRoutes({ dynamicQueue }) {

  function queueState() {
    const stats = store.queueStats();
    const worker = readWorkerStatus();
    return {
      active: stats.active,
      pending: stats.pending,
      worker_online: worker.online,
      worker_count: worker.count,
      worker_status: worker.status,
      worker_active: worker.active_count,
      worker_concurrency: worker.concurrency,
    };
  }

  // Write an edited findings document, re-render every derived artifact, and
  // refresh the review summary. Shared by triage, manual edits, and evidence
  // uploads so the report can never drift from findings.json.
  function persistFindings(review, loaded) {
    sanitizeDocument(loaded.document);
    const safeDocument = scrubDocument(loaded.document, null, { source: "artifact" });
    loaded.document = safeDocument;
    const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
    fs.writeFileSync(loaded.file, `${JSON.stringify(loaded.document, null, 2)}\n`, "utf8");
    const contextFile = path.join(reviewDir(review.id), "context.json");
    let context = {};
    try {
      if (fs.existsSync(contextFile)) context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
    } catch {
      context = {};
    }
    const rendered = renderHtmlReport({ reviewDir: reviewDir(review.id), document: loaded.document, context });
    const enrichment = writeEnrichmentArtifacts({
      reviewDir: reviewDir(review.id),
      document: loaded.document,
      context,
    });
    if (!enrichment.patchesPath) {
      try { fs.rmSync(path.join(reviewDir(review.id), "remediation.patch"), { force: true }); } catch { /* ignore */ }
    }
    if (!enrichment.pocsPath) {
      try { fs.rmSync(path.join(reviewDir(review.id), "poc-pack.md"), { force: true }); } catch { /* ignore */ }
    }
    const counts = activeCounts(findings);
    const falsePositiveCount = findings.filter((item) => item.false_positive).length;
    const preview = findings.slice(0, 12).map((item) => ({
      id: item.id,
      severity: item.severity,
      title: item.title,
      status: item.status,
      false_positive: Boolean(item.false_positive),
    }));
    store.update(review.id, {
      counts,
      findings_preview: preview,
      false_positive_count: falsePositiveCount,
      report_path: path.relative(config.dataDir, rendered.reportPath),
      patches_path: enrichment.patchesPath ? path.relative(config.dataDir, enrichment.patchesPath) : null,
      pocs_path: enrichment.pocsPath ? path.relative(config.dataDir, enrichment.pocsPath) : null,
      report_updated_at: new Date().toISOString(),
    });
    try {
      // Keep the library in step with manual triage, false-positive marks,
      // and evidence edits instead of waiting for the next review.
      ingestReviewFindings({ review, document: loaded.document });
    } catch {
      // Derived data; do not fail the edit.
    }
    return {
      findings,
      counts,
      falsePositiveCount,
      review: reviewPayload(store.get(review.id)),
    };
  }

  function applyFindingStatus(review, findingIds, falsePositive, reason, user) {
    const loaded = readFindingsDocument(review);
    if (!loaded) return { status: 404, error: "Findings are not ready." };
    const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
    const wanted = new Set(findingIds);
    const changed = [];
    for (const finding of findings) {
      if (!wanted.has(finding.id)) continue;
      changed.push(finding.id);
      if (falsePositive) {
        finding.false_positive = true;
        finding.false_positive_reason = reason || null;
        finding.false_positive_at = new Date().toISOString();
        finding.false_positive_by = user.name || user.email || "user";
      } else {
        delete finding.false_positive;
        delete finding.false_positive_reason;
        delete finding.false_positive_at;
        delete finding.false_positive_by;
      }
    }
    if (!changed.length) return { status: 404, error: "Finding not found." };
    const persisted = persistFindings(review, loaded);
    return {
      changed,
      falsePositiveCount: persisted.falsePositiveCount,
      review: persisted.review,
    };
  }

  function reviewPayload(review) {
    const payload = publicReview(review);
    if (!payload) return payload;
    payload.queue = queueState();
    payload.upload_retained = reviewUploadAvailable(review);
    if (review.project_id) {
      const project = findProjectById(review.project_id);
      payload.project_scan_speed = project?.scan_speed || null;
      payload.project_ai_only = Boolean(project?.ai_only);
      payload.project_allow_data_mutations = Boolean(project?.allow_data_mutations);
      payload.project_allow_ai_credentials_and_secrets = Boolean(project?.allow_ai_credentials_and_secrets);
      payload.project_ai_provider = project?.ai_provider || null;
      payload.project_ai_model = project?.ai_model || null;
      payload.project_engagement_notes = project?.engagement_notes || null;
    }
    return payload;
  }

  router.get("/", (req, res) => {
    const items = store.list()
      .filter((review) => canViewReview(req.user, review))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
      .slice(0, 30)
      .map(publicSummary);
    res.json({ reviews: items });
  });

  router.post("/", (req, res) => {
    uploadFields(req, res, async (uploadError) => {
      if (uploadError) {
        cleanupFiles(req.files);
        const status = uploadError.code === "LIMIT_FILE_SIZE" ? 413 : 400;
        return res.status(status).json({ error: uploadError.message || "Upload failed." });
      }

      const files = req.files || {};
      let archive = files.archive?.[0];
      const directoryFiles = files.files || [];
      let mode = String(req.body.mode || (archive ? "zip" : "files")).toLowerCase();
      let imported = null;
      let downloadPath = null;
      const id = crypto.randomUUID();
      const destination = reviewDir(id);

      try {
        if (mode === "url") {
          const repoUrl = String(req.body.repo_url || "").trim();
          if (!repoUrl) throw new Error("Enter a public repository URL.");
          const tempPath = path.join(paths.uploads, `${crypto.randomUUID()}.zip`);
          downloadPath = tempPath;
          imported = await importPublicRepo({
            repoUrl,
            destination: tempPath,
            maxBytes: config.maxUploadBytes,
          });
          archive = {
            path: tempPath,
            size: imported.size,
            originalname: imported.filename,
          };
          req.body.project = req.body.project || imported.repo;
          req.body.app_name = req.body.app_name || imported.repo;
          mode = "zip";
        }

        if (mode === "zip") {
          if (!archive) throw new Error("Upload a ZIP archive in the archive field.");
          if (!Number(archive.size)) {
            throw new Error("The uploaded archive is empty. Re-download or re-export the APK and upload it again.");
          }
          if (archive.size > config.maxUploadBytes) throw new Error("Archive exceeds the upload limit.");
          fs.mkdirSync(destination, { recursive: true });
          const target = path.join(destination, "upload.zip");
          if (!target.startsWith(`${destination}${path.sep}`)) throw new Error("Invalid upload destination.");
          fs.renameSync(archive.path, target);
          const filename = path.basename(String(archive.originalname || "repository.zip")).replace(/\0/g, "") || "repository.zip";
          const project = projectForUpload(req, filename);
          const record = newReviewRecord({
            id,
            filename,
            sizeBytes: archive.size,
            projectId: project.id,
            orgId: req.user.org_id || project.org_id || null,
            createdBy: req.user.id,
            createdByName: req.user.name,
          });
          const scanSpeed = requestedScanSpeed(req, project.scan_speed || DEFAULT_SCAN_SPEED);
          const speed = resolveScanSpeed(scanSpeed);
          const requestedAiOnly = req.body?.ai_only;
          const aiOnly = requestedAiOnly === "true" ? true : requestedAiOnly === "false" ? false : Boolean(project.ai_only);
          if (aiOnly && speed.ai === "none") {
            throw new Error("AI-only review requires an AI-capable scan speed.");
          }
          record.project = project.name;
          record.scan_speed = speed.id;
          record.ai_only = aiOnly;
          record.enrich = speed.enrich;
          record.review_mode_override = speed.ai === "none" ? "deterministic" : "opencode";
          record.ai_provider = project.ai_provider || null;
          record.ai_model = project.ai_model || null;
          record.context_note = String(req.body.context_note || "").trim().slice(0, 4000) || null;
          Object.assign(record, projectMetadata(req, project));
          record.ai_credentials_and_secrets = Boolean(project.allow_ai_credentials_and_secrets);
          record.status = "draft";
          record.stage = "draft";
          record.upload_mode = "zip";
          record.upload_path = "upload.zip";
          if (imported) {
            record.repo_url = String(req.body.repo_url || "").trim() || null;
            record.repo_provider = imported.provider;
            record.repo_branch = imported.branch;
          }
          const isAndroidUpload = /\.(apk|aab|apks|xapk|apkm)$/i.test(filename);
          const isIosUpload = /\.ipa$/i.test(filename);
          const wantsCompanion = Boolean(files.companion_archive?.[0] || files.companion_files?.length);
          const wantsMapping = Boolean(files.mapping?.[0]);
          if (wantsCompanion && !isAndroidUpload && !isIosUpload) {
            throw new Error("Companion source uploads are only supported with an Android or iOS package.");
          }
          if (wantsMapping && !isAndroidUpload) {
            throw new Error("Mapping file uploads are only supported with an Android package.");
          }
          if ((isAndroidUpload || isIosUpload) && (wantsCompanion || (isAndroidUpload && wantsMapping))) {
            const companion = await persistCompanionArtifacts(destination, files, req.body);
            Object.assign(record, companion);
          } else {
            for (const extra of [...(files.companion_archive || []), ...(files.companion_files || []), ...(files.mapping || [])]) {
              try { fs.rmSync(extra.path, { force: true }); } catch { /* ignore */ }
            }
          }
          try {
            await prepareSourceFingerprint(store, record);
          } catch (hashError) {
            console.warn(`[review ${id.slice(0, 8)}] source fingerprint failed: ${String(hashError?.message || hashError)}`);
          }
          store.create(record);
          logSourceFingerprint(store, id);
          scheduleApkDecode(record);
          recordAudit({
            orgId: record.org_id,
            actorId: req.user.id,
            action: "review.create",
            targetType: "review",
            targetId: id,
            metadata: { project: record.project, filename },
            ip: req.ip || req.socket?.remoteAddress || null,
          });
          store.log(id, "info", "Project created in draft. Add project details and start the scan when ready.");
          return res.status(202).json({ review: reviewPayload(store.get(id)) });
        }

        if (mode !== "files") throw new Error("mode must be zip or files.");
        if (!directoryFiles.length) throw new Error("No files were uploaded.");
        if (directoryFiles.length > config.maxFiles) throw new Error("Too many files.");
        let manifest;
        try {
          manifest = JSON.parse(req.body.manifest || "[]");
        } catch {
          throw new Error("The upload manifest is invalid.");
        }
        if (!Array.isArray(manifest) || manifest.length !== directoryFiles.length) {
          throw new Error("The upload manifest does not match the uploaded files.");
        }

        fs.mkdirSync(path.join(destination, "upload"), { recursive: true });
        const uploaded = [];
        let total = 0;
        directoryFiles.forEach((file, index) => {
          total += file.size;
          const relativeFile = `upload/${String(index).padStart(4, "0")}.bin`;
          fs.renameSync(file.path, path.join(destination, relativeFile));
          uploaded.push(relativeFile);
        });
        if (total > config.maxUploadBytes) throw new Error("Upload exceeds the total size limit.");
        fs.writeFileSync(path.join(destination, "manifest.json"), `${JSON.stringify(manifest)}\n`, "utf8");

        let sensitiveArtifacts = [];
        try {
          const parsed = JSON.parse(req.body.sensitive_artifacts || "[]");
          if (Array.isArray(parsed)) {
            sensitiveArtifacts = parsed.slice(0, 500).map((item) => ({
              path: safeRelativePath(item.path),
              size: Math.max(0, Number(item.size) || 0),
              mode: null,
              kind: "upload",
            }));
          }
        } catch {
          sensitiveArtifacts = [];
        }

        const filename = String(req.body.name || "directory upload").slice(0, 200);
        const project = projectForUpload(req, filename);
        const record = newReviewRecord({
          id,
          filename,
          sizeBytes: total,
          projectId: project.id,
          orgId: req.user.org_id || project.org_id || null,
          createdBy: req.user.id,
          createdByName: req.user.name,
        });
        const scanSpeed = requestedScanSpeed(req, project.scan_speed || DEFAULT_SCAN_SPEED);
        const speed = resolveScanSpeed(scanSpeed);
        const requestedAiOnly = req.body?.ai_only;
        const aiOnly = requestedAiOnly === "true" ? true : requestedAiOnly === "false" ? false : Boolean(project.ai_only);
        if (aiOnly && speed.ai === "none") {
          throw new Error("AI-only review requires an AI-capable scan speed.");
        }
        record.project = project.name;
        record.scan_speed = speed.id;
        record.ai_only = aiOnly;
        record.enrich = speed.enrich;
        record.review_mode_override = speed.ai === "none" ? "deterministic" : "opencode";
        record.context_note = String(req.body.context_note || "").trim().slice(0, 4000) || null;
        Object.assign(record, projectMetadata(req, project));
        record.ai_credentials_and_secrets = Boolean(project.allow_ai_credentials_and_secrets);
        record.status = "draft";
        record.stage = "draft";
        record.upload_mode = "files";
        record.upload_files = uploaded;
        record.manifest_path = "manifest.json";
        record.sensitive_artifacts = sensitiveArtifacts;
        try {
          await prepareSourceFingerprint(store, record);
        } catch (hashError) {
          console.warn(`[review ${id.slice(0, 8)}] source fingerprint failed: ${String(hashError?.message || hashError)}`);
        }
        store.create(record);
        logSourceFingerprint(store, id);

        const vaultFiles = Array.isArray(files.vault_files) ? files.vault_files.slice(0, 20) : [];
        if (vaultFiles.length) {
          let vaultManifest = [];
          try { vaultManifest = JSON.parse(req.body.vault_manifest || "[]"); } catch { vaultManifest = []; }
          const entries = [];
          for (let index = 0; index < vaultFiles.length; index += 1) {
            const file = vaultFiles[index];
            if (!file?.path || file.size > 1024 * 1024) continue;
            try {
              const buffer = fs.readFileSync(file.path);
              const text = !buffer.subarray(0, 4096).includes(0);
              const relative = safeRelativePath(vaultManifest[index] || file.originalname || `sensitive-${index}`);
              entries.push({
                source: "file",
                kind: text ? "sensitive-file" : "binary-file",
                label: relative,
                value: text ? buffer.toString("utf8") : buffer.toString("base64"),
                encoding: text ? "utf8" : "base64",
                metadata: { path: relative, size: buffer.length },
              });
            } catch {
              // Skip unreadable sensitive files; the upload itself still succeeds.
            }
          }
          if (entries.length) {
            try {
              const stored = storeVaultEntries({ review: record, entries });
              store.update(id, { vault_secret_count: stored.stored });
              store.log(id, "info", `Vault: stored ${stored.stored} sensitive folder file(s) encrypted at rest.`);
            } catch (vaultError) {
              store.log(id, "warn", `Vault capture failed for folder upload: ${String(vaultError?.message || vaultError).slice(0, 500)}`);
            }
          }
          cleanupFiles({ vault_files: vaultFiles });
        }

        recordAudit({
          orgId: record.org_id,
          actorId: req.user.id,
          action: "review.create",
          targetType: "review",
          targetId: id,
          metadata: { project: record.project, filename },
          ip: req.ip || req.socket?.remoteAddress || null,
        });
        store.log(id, "info", "Project created in draft. Add project details and start the scan when ready.");
        return res.status(202).json({ review: reviewPayload(store.get(id)) });
      } catch (error) {
        cleanupFiles(req.files);
        if (downloadPath) {
          try { fs.rmSync(downloadPath, { force: true }); } catch { /* ignore */ }
        }
        removeReviewDir(id);
        return res.status(400).json({ error: String(error?.message || error) });
      }
    });
  });

  router.get("/projects", (req, res) => {
    const reviews = store.list()
      .filter((review) => canViewReview(req.user, review))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    const projects = listProjectsForUser(req.user).map((project) => {
      const items = reviews.filter((review) => review.project_id === project.id).map(publicSummary);
      const usage = items.reduce((total, item) => {
        const entry = item.usage || {};
        total.calls += Number(entry.calls) || 0;
        total.prompt_tokens += Number(entry.prompt_tokens) || 0;
        total.completion_tokens += Number(entry.completion_tokens) || 0;
        total.total_tokens += Number(entry.total_tokens)
          || (Number(entry.prompt_tokens) || 0) + (Number(entry.completion_tokens) || 0);
        total.unpriced_calls += Number(entry.unpriced_calls) || 0;
        total.unpriced_tokens += Number(entry.unpriced_tokens) || 0;
        total.cost_usd += Number(entry.cost_usd) || 0;
        total.cost_estimated = total.cost_estimated || Boolean(entry.cost_estimated);
        return total;
      }, { calls: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, unpriced_calls: 0, unpriced_tokens: 0, cost_usd: 0, cost_estimated: false });
      return {
        id: project.id,
        name: project.name,
        owner_id: project.owner_id,
        org_id: project.org_id,
        owner_name: project.owner_name,
        scan_speed: project.scan_speed || DEFAULT_SCAN_SPEED,
        scan_speed_label: resolveScanSpeed(project.scan_speed || DEFAULT_SCAN_SPEED).label,
        ai_only: Boolean(project.ai_only),
        allow_data_mutations: Boolean(project.allow_data_mutations),
        allow_ai_credentials_and_secrets: Boolean(project.allow_ai_credentials_and_secrets),
        members: project.members,
        latest: items[0] || null,
        count: items.length,
        reviews: items.slice(0, 20),
        usage,
      };
    }).filter((project) => project.count > 0);
    res.json({ projects });
  });

  router.get("/dashboard", async (req, res) => {
    const visibleProjects = listProjectsForUser(req.user);
    const visibleProjectIds = new Set(visibleProjects.map((project) => project.id));
    const reviews = store.list()
      .filter((review) => canViewReview(req.user, review))
      .filter((review) => review.project_id && visibleProjectIds.has(review.project_id))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    const projectItems = visibleProjects.map((project) => {
      const items = reviews.filter((review) => review.project_id === project.id).map(publicSummary);
      const active = items.find((item) => (
        ["running", "queued"].includes(item.android_scan?.status)
        || ["running", "queued"].includes(item.web_scan?.status)
        || ["running", "queued", "paused"].includes(item.status)
      ));
      const usage = items.reduce((total, item) => {
        const entry = item.usage || {};
        total.calls += Number(entry.calls) || 0;
        total.total_tokens += Number(entry.total_tokens)
          || (Number(entry.prompt_tokens) || 0) + (Number(entry.completion_tokens) || 0);
        total.unpriced_calls += Number(entry.unpriced_calls) || 0;
        total.unpriced_tokens += Number(entry.unpriced_tokens) || 0;
        total.cost_usd += Number(entry.cost_usd) || 0;
        total.cost_estimated = total.cost_estimated || Boolean(entry.cost_estimated);
        return total;
      }, { calls: 0, total_tokens: 0, unpriced_calls: 0, unpriced_tokens: 0, cost_usd: 0, cost_estimated: false });
      return {
        id: project.id,
        name: project.name,
        owner_name: project.owner_name,
        count: items.length,
        latest: active || items[0] || null,
        usage,
      };
    }).filter((project) => project.latest)
      .sort((a, b) => String(b.latest.created_at).localeCompare(String(a.latest.created_at)));

    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    const usage = { calls: 0, total_tokens: 0, unpriced_calls: 0, unpriced_tokens: 0, cost_usd: 0, cost_estimated: false };
    for (const review of reviews) {
      for (const severity of Object.keys(counts)) {
        counts[severity] += Number(review.counts?.[severity]) || 0;
      }
      const entry = review.usage || {};
      usage.calls += Number(entry.calls) || 0;
      usage.total_tokens += Number(entry.total_tokens)
        || (Number(entry.prompt_tokens) || 0) + (Number(entry.completion_tokens) || 0);
      usage.unpriced_calls += Number(entry.unpriced_calls) || 0;
      usage.unpriced_tokens += Number(entry.unpriced_tokens) || 0;
      usage.cost_usd += Number(entry.cost_usd) || 0;
      usage.cost_estimated = usage.cost_estimated || Boolean(entry.cost_estimated);
    }
    const statusCount = (status) => reviews.filter((review) => review.status === status).length;
    const staticActive = reviews.filter((review) => ["running", "queued", "paused"].includes(review.status));
    const scanActive = reviews.filter((review) => ["running", "queued"].includes(review.android_scan?.status));
    const activeReviews = [...staticActive, ...scanActive]
      .filter((review, index, array) => array.findIndex((item) => item.id === review.id) === index)
      .sort((a, b) => {
        const aScan = a.android_scan?.status === "running" ? 0 : 1;
        const bScan = b.android_scan?.status === "running" ? 0 : 1;
        if (aScan !== bScan) return aScan - bScan;
        const rank = { running: 0, queued: 1, paused: 2 };
        return (rank[a.status] ?? 9) - (rank[b.status] ?? 9)
          || String(b.created_at).localeCompare(String(a.created_at));
      });
    const active = activeReviews.slice(0, 12).map(publicSummary);
    const worker = readWorkerStatus();
    const androidRunner = await androidRunnerStatus({ start: false }).catch(() => ({
      configured: Boolean(config.androidRunnerUrl),
      ready: false,
      booting: false,
      idle: false,
      detail: "Android runner status is unavailable.",
    }));
    const browserRunner = await browserRunnerStatus().catch(() => ({ configured: false, ready: false, detail: "Browser runner status is unavailable." }));
    const queue = store.queueStats();
    const memory = process.memoryUsage();
    const totals = {
      projects: projectItems.length,
      reviews: reviews.length,
      active: activeReviews.length,
      running: statusCount("running"),
      queued: statusCount("queued"),
      paused: statusCount("paused"),
      android_scan_active: scanActive.length,
      completed: statusCount("completed"),
      failed: statusCount("failed"),
      cancelled: statusCount("cancelled"),
      draft: statusCount("draft"),
      findings: counts.critical + counts.high + counts.medium + counts.low,
      ...counts,
    };
    res.json({
      generated_at: new Date().toISOString(),
      totals,
      usage,
      active,
      recent: reviews.slice(0, 12).map(publicSummary),
      projects: projectItems.slice(0, 8),
      resources: {
        worker,
        android_runner: androidRunner,
        web_runner: await webRunnerStatus(),
        browser_runner: browserRunner,
        queue: { active: queue.active, pending: queue.pending },
        storage: config.databaseUrl ? "PostgreSQL" : "JSON",
        allocation: (() => {
          const resources = getResourceSettings();
          return {
            concurrency: resources.review_concurrency,
            light_concurrency: resources.review_light_concurrency,
            scan_memory_mb: resources.scan_memory_mb,
            scan_cpus: resources.scan_cpus,
            scan_pids: resources.scan_pids,
            android_runner_cpus: resources.android_cpus,
            android_runner_mem_limit: `${resources.android_mem_mb}MB`,
            review_timeout_minutes: Math.round(config.reviewTimeoutMs / 60000),
            review_timeout_by_speed: Object.fromEntries(SCAN_SPEEDS.map((id) => [id, Math.round((resolveScanSpeed(id).wallClockMs || config.reviewTimeoutMs) / 60000)])),
            report_ttl_hours: Math.round(config.reportTtlMs / (60 * 60 * 1000)),
          };
        })(),
        api: {
          rss_mb: Math.round(memory.rss / (1024 * 1024)),
          heap_used_mb: Math.round(memory.heapUsed / (1024 * 1024)),
          uptime_seconds: Math.round(process.uptime()),
          loadavg: os.loadavg().map((value) => Math.round(value * 100) / 100),
          total_mem_mb: Math.round(os.totalmem() / (1024 * 1024)),
          free_mem_mb: Math.round(os.freemem() / (1024 * 1024)),
        },
      },
    });
  });

  router.post("/projects/:id/members", (req, res) => {
    const project = findProjectById(req.params.id);
    if (!project) return res.status(404).json({ error: "Project not found." });
    if (!canManageProject(req.user, project.id)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can share this project." });
    }
    try {
      const updated = addProjectMember(project.id, req.body?.email);
      recordAudit({
        orgId: project.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "project.member.add",
        targetType: "project",
        targetId: project.id,
        metadata: { email: req.body?.email || null },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      res.json({ project: updated });
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not add member." });
    }
  });

  router.delete("/projects/:id/members/:userId", (req, res) => {
    const project = findProjectById(req.params.id);
    if (!project) return res.status(404).json({ error: "Project not found." });
    if (!canManageProject(req.user, project.id)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can change sharing." });
    }
    const updated = removeProjectMember(project.id, req.params.userId);
    recordAudit({
      orgId: project.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "project.member.remove",
      targetType: "project",
      targetId: project.id,
      metadata: { userId: req.params.userId },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    res.json({ project: updated });
  });

  router.patch("/projects/:id/settings", (req, res) => {
    const project = findProjectById(req.params.id);
    if (!project) return res.status(404).json({ error: "Project not found." });
    if (!canManageProject(req.user, project.id)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can change project settings." });
    }
    try {
      const speed = req.body?.scan_speed
        ? requestedScanSpeed(req, project.scan_speed || DEFAULT_SCAN_SPEED)
        : (project.scan_speed || DEFAULT_SCAN_SPEED);
      const aiOnly = typeof req.body?.ai_only === "boolean" ? req.body.ai_only : Boolean(project.ai_only);
      const allowDataMutations = typeof req.body?.allow_data_mutations === "boolean"
        ? req.body.allow_data_mutations
        : Boolean(project.allow_data_mutations);
      if (req.body?.allow_ai_credentials_and_secrets !== undefined
        && typeof req.body.allow_ai_credentials_and_secrets !== "boolean") {
        return res.status(400).json({ error: "AI credential and secret access must be true or false." });
      }
      const allowAiCredentialsAndSecrets = typeof req.body?.allow_ai_credentials_and_secrets === "boolean"
        ? req.body.allow_ai_credentials_and_secrets
        : Boolean(project.allow_ai_credentials_and_secrets);
      if (aiOnly && resolveScanSpeed(speed).ai === "none") {
        return res.status(400).json({ error: "AI-only review requires an AI-capable scan speed." });
      }
      const requestedName = req.body?.name !== undefined
        ? String(req.body.name || "").trim().slice(0, 120)
        : undefined;
      if (requestedName !== undefined && !requestedName) {
        return res.status(400).json({ error: "Project name cannot be empty." });
      }
      const engagementNotes = req.body?.engagement_notes !== undefined
        ? String(req.body.engagement_notes || "").trim().slice(0, 4000) || null
        : undefined;
      const aiSettings = readAiSettings(req.body, project);
      const updated = updateProjectSettings(project.id, {
        scanSpeed: speed,
        aiOnly,
        allowDataMutations,
        allowAiCredentialsAndSecrets,
        aiProvider: aiSettings.provider,
        aiModel: aiSettings.model,
        ...(requestedName !== undefined ? { name: requestedName } : {}),
        ...(engagementNotes !== undefined ? { engagementNotes } : {}),
      });
      for (const item of store.list()) {
        if (item.project_id !== project.id) continue;
        if (["completed", "failed", "cancelled"].includes(String(item.status || ""))) continue;
        store.update(item.id, { ai_credentials_and_secrets: Boolean(updated.allow_ai_credentials_and_secrets) });
      }
      recordAudit({
        orgId: project.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "project.settings",
        targetType: "project",
        targetId: project.id,
        metadata: {
          scan_speed: updated.scan_speed,
          ai_only: Boolean(updated.ai_only),
          allow_data_mutations: Boolean(updated.allow_data_mutations),
          allow_ai_credentials_and_secrets: Boolean(updated.allow_ai_credentials_and_secrets),
          name: updated.name,
          ai_provider: updated.ai_provider || null,
          ai_model: updated.ai_model || null,
          ...(engagementNotes !== undefined ? { engagement_notes_length: (updated.engagement_notes || "").length } : {}),
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({
        project: {
          id: updated.id,
          name: updated.name,
          scan_speed: updated.scan_speed,
          scan_speed_label: resolveScanSpeed(updated.scan_speed).label,
          ai_only: Boolean(updated.ai_only),
          allow_data_mutations: Boolean(updated.allow_data_mutations),
          allow_ai_credentials_and_secrets: Boolean(updated.allow_ai_credentials_and_secrets),
          ai_provider: updated.ai_provider || null,
          ai_model: updated.ai_model || null,
          engagement_notes: updated.engagement_notes || null,
        },
      });
    } catch (error) {
      return res.status(error.status || 400).json({ error: error.message });
    }
  });

  router.delete("/projects/:id", async (req, res) => {
    const project = findProjectById(req.params.id);
    if (!project) return res.status(404).json({ error: "Project not found." });
    if (!canManageProject(req.user, project.id)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can delete this project." });
    }
    const reviews = store.list().filter((review) => review.project_id === project.id);
    const activeReviews = reviews.filter((review) => ["queued", "running"].includes(review.status));
    if (activeReviews.length) {
      return res.status(409).json({
        error: `Cannot delete ${project.name}: ${activeReviews.length} review${activeReviews.length === 1 ? " is" : "s are"} queued or running. Stop ${activeReviews.length === 1 ? "it" : "them"} first: ${activeReviews.map((review) => review.id.slice(0, 8)).join(", ")}.`,
        active_reviews: activeReviews.map((review) => ({ id: review.id, status: review.status })),
      });
    }
    for (const review of reviews) {
      try { archiveReviewFindings(review.id, { review }); } catch { /* ignore */ }
      try { await removeReviewRunner(review.id); } catch { /* ignore */ }
      store.delete(review.id);
      // Evidence files can be created by the root-run Android helper. A
      // permission failure must not crash the API or leave the project half
      // deleted; remove what we can and let maintenance clean the remainder.
      removeReviewDir(review.id);
      safeRemoveDir(path.join(config.workspacesDir, review.id));
    }
    deleteSchedulesForProject(project.id);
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

  async function runnerHostAction(req, res, service, action) {
    if (!userCan(req.user, "infrastructure")) {
      return res.status(403).json({ error: "Only a platform administrator can control runners." });
    }
    try {
      const result = await controlRunnerHost(service, action);
      recordAudit({
        orgId: req.user.org_id || null,
        actorId: req.user.id,
        action: `${service}.${action}`,
        targetType: "runner",
        targetId: service,
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  }

  async function runnerLogsAction(req, res, service) {
    if (!userCan(req.user, "infrastructure")) {
      return res.status(403).json({ error: "Only a platform administrator can read runner logs." });
    }
    try {
      return res.json(await runnerHostLogs(service, { tail: req.query.tail || 200 }));
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  }

  router.get("/android-runner/logs", (req, res) => runnerLogsAction(req, res, "android-runner"));
  router.get("/web-runner/logs", (req, res) => runnerLogsAction(req, res, "web-runner"));

  router.post("/android-runner/start", (req, res) => runnerHostAction(req, res, "android-runner", "start"));
  router.post("/android-runner/stop", (req, res) => runnerHostAction(req, res, "android-runner", "stop"));
  router.post("/web-runner/start", (req, res) => runnerHostAction(req, res, "web-runner", "start"));
  router.post("/web-runner/stop", (req, res) => runnerHostAction(req, res, "web-runner", "stop"));
  router.post("/web-runner/restart", (req, res) => runnerHostAction(req, res, "web-runner", "restart"));

  router.post("/android-runner/restart", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) {
      return res.status(403).json({ error: "Only a platform administrator can restart the Android runner." });
    }
    const restarted = await restartAndroidRunnerContainer();
    const runner = await androidRunnerStatus({ start: false });
    return res.json({ restarted, runner });
  });

  router.get("/android-runner/pool", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can view the Android runner pool." });
    try {
      return res.json({
        runners: await listReviewRunners(store),
        pool_size: config.androidRunnerPoolSize,
        max_devices: Number(getGlobalSettings().playground_max_devices) || config.playgroundMaxDevices,
      });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/android-runner/pool/:name/:action", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can control the Android runner pool." });
    try {
      const runner = await controlReviewRunner(req.params.name, req.params.action);
      return res.json({
        runner,
        runners: await listReviewRunners(store),
        pool_size: config.androidRunnerPoolSize,
      });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.get("/android-runner/device", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can view the Android device." });
    try {
      return res.json({ device: await androidDeviceStatus() });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.get("/android-runner/external-devices", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can view external Android devices." });
    try {
      return res.json(await androidExternalDevices());
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.put("/android-runner/external-devices", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can configure external Android devices." });
    try {
      const body = req.body || {};
      updateGlobalSettings({
        external_adb_server: body.adb_server ?? "",
        external_serial: body.serial ?? "",
      }, req.user.id);
      return res.json(await androidExternalDevices());
    } catch (error) {
      return res.status(error.status || 400).json({ error: String(error?.message || error) });
    }
  });

  router.post("/android-runner/device/start", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can start the Android device." });
    try {
      return res.json({ device: await androidDeviceStart(null, { lease: false }) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.post("/android-runner/device/stop", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can stop the Android device." });
    try {
      const status = await androidDeviceStatus();
      const leasedReviewId = status?.device_review_id || status?.review_id || null;
      if (!leasedReviewId) return res.json({ device: status });
      return res.json({ device: await androidDeviceStop(leasedReviewId) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.post("/android-runner/device/reset", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can reset the Android device." });
    try {
      return res.json({ device: await androidDeviceReset(null) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.post("/android-runner/device/input", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can control the Android device." });
    try {
      return res.json({ device: await androidDeviceInput("", req.body || {}) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.get("/android-runner/device/screenshot", async (req, res) => {
    if (!userCan(req.user, "infrastructure")) return res.status(403).json({ error: "Only a platform administrator can view the Android device." });
    try {
      const shot = await androidDeviceScreenshot("");
      res.setHeader("Content-Type", shot.contentType || "image/png");
      res.setHeader("Cache-Control", "no-store, max-age=0");
      res.setHeader("Pragma", "no-cache");
      res.setHeader("Content-Length", String(shot.buffer.length));
      return res.send(shot.buffer);
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/versions", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const related = store.list()
      .filter((item) => {
        if (review.project_id) return item.project_id === review.project_id;
        return item.id === review.id;
      })
      .filter((item) => canViewReview(req.user, item))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    return res.json({ versions: related.map(publicSummary) });
  });

  router.get("/:id", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    res.json({ review: reviewPayload(review) });
  });

  router.get("/:id/scan-rules", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const directory = reviewDir(review.id);
    const snapshot = path.join(directory, "scan-rules.json");
    if (fs.existsSync(snapshot)) {
      try {
        const catalog = JSON.parse(fs.readFileSync(snapshot, "utf8"));
        catalog.review = { ...(catalog.review || {}), status: review.status };
        catalog.firewall = scanRuleFirewall(review, { mode: catalog.review.mode });
        return res.json({ catalog });
      } catch {
        // Fall through and build the current catalog.
      }
    }
    let context = {};
    try {
      context = JSON.parse(fs.readFileSync(path.join(directory, "context.json"), "utf8"));
    } catch {
      context = {};
    }
    let document = null;
    try {
      document = JSON.parse(fs.readFileSync(path.join(directory, "findings.json"), "utf8"));
    } catch {
      document = null;
    }
    const speed = resolveScanSpeed(review.scan_speed || DEFAULT_SCAN_SPEED);
    const project = review.project_id ? findProjectById(review.project_id) : null;
    const effectiveAi = resolveScanRuleAiDefaults({ review, project, settings: getGlobalSettings() });
    const catalog = buildScanRuleCatalog({
      review: {
        ...review,
        ai_provider: review.ai_provider || effectiveAi.provider,
        ai_model: review.ai_model || effectiveAi.model,
      },
      context,
      speed,
      mode: review.review_mode || null,
      document,
      enrich: review.enrich,
    });
    res.json({ catalog });
  });

  router.get("/:id/events", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    const send = () => {
      const current = reviewPayload(store.get(req.params.id));
      if (!current) {
        res.write(`event: gone\ndata: {"error":"Review not found."}\n\n`);
        clearInterval(timer);
        res.end();
        return;
      }
      res.write(`data: ${JSON.stringify(current)}\n\n`);
      if (["completed", "failed", "cancelled"].includes(current.status)) {
        clearInterval(timer);
        res.end();
      }
    };
    const timer = setInterval(send, 1000);
    send();
    req.on("close", () => clearInterval(timer));
  });

  router.get("/:id/report", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!review.report_path) return res.status(404).json({ error: "Report is not ready." });
    const file = path.resolve(config.dataDir, review.report_path);
    if (!insideData(file) || !fs.existsSync(file)) return res.status(404).json({ error: "Report not found." });
    const download = req.query.download === "1";
    const frameAncestors = new Set(["'self'"]);
    try { frameAncestors.add(new URL(config.publicBaseUrl).origin); } catch { /* ignore */ }
    frameAncestors.add("https://127.0.0.1:8443");
    frameAncestors.add("https://localhost:8443");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader(
      "Content-Security-Policy",
      `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors ${[...frameAncestors].join(" ")}`,
    );
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Disposition", exportDisposition(review, "report", "html", { inline: !download }));
    res.sendFile(file);
  });

  router.get("/:id/bundle", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (review.status !== "completed") {
      return res.status(409).json({ error: "The download bundle is available after the review completes." });
    }
    const entries = [];
    const addFile = (relativePath, name) => {
      if (!relativePath) return;
      const file = path.resolve(config.dataDir, relativePath);
      if (!insideData(file) || !fs.existsSync(file)) return;
      entries.push({ name, data: fs.readFileSync(file) });
    };
    addFile(review.report_path, "report.html");
    addFile(review.findings_path, "findings.json");
    addFile(review.patches_path, "remediation.patch");
    addFile(review.pocs_path, "poc-pack.md");
    addFile(review.dynamic_path, "dynamic-evidence.json");
    const referencedScreenshots = new Set(
      (review.dynamic?.results || [])
        .map((result) => result.screenshot_path)
        .filter(Boolean),
    );
    for (const folder of ["android-evidence", "browser-evidence"]) {
      const evidenceDir = path.join(reviewDir(review.id), folder);
      if (!fs.existsSync(evidenceDir)) continue;
      for (const name of fs.readdirSync(evidenceDir)) {
        // Backup archives contain application data. Keep them local to the
        // review and out of downloadable bundles unless explicitly requested.
        if (folder === "android-evidence" && name.toLowerCase().endsWith(".ab")) continue;
        if (name.endsWith("-screenshot.png")) {
          const relative = `reviews/${review.id}/${folder}/${name}`;
          if (!referencedScreenshots.has(relative)) continue;
        }
        const file = path.join(evidenceDir, name);
        if (fs.statSync(file).isFile()) entries.push({ name: `${folder}/${name}`, data: fs.readFileSync(file) });
      }
    }
    const manualEvidenceDir = path.join(reviewDir(review.id), "evidence");
    if (fs.existsSync(manualEvidenceDir)) {
      for (const name of fs.readdirSync(manualEvidenceDir)) {
        const file = path.join(manualEvidenceDir, name);
        if (fs.statSync(file).isFile()) entries.push({ name: `evidence/${name}`, data: fs.readFileSync(file) });
      }
    }
    if (!entries.length) return res.status(404).json({ error: "No report artifacts are available." });

    const included = entries.map((entry) => `- ${entry.name}`).join("\n");
    entries.push({
      name: "README.txt",
      data: [
        "Code review bundle",
        "",
        `Review: ${review.app_name || review.project || review.id}`,
        `Review ID: ${review.id}`,
        `Generated: ${new Date().toISOString()}`,
        "",
        "Contents:",
        included,
        "",
        "The HTML report is the primary deliverable. findings.json is the machine-readable",
        "document. remediation.patch contains validated patches when available. poc-pack.md",
        "contains static proof-of-concept notes for authorized testing only; the review did",
        "not execute them.",
        "",
      ].join("\n"),
    });

    const zip = createZip(entries);
    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Disposition", exportDisposition(review, "bundle", "zip"));
    res.setHeader("Content-Length", zip.length);
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    return res.end(zip);
  });

  router.get("/:id/findings", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!review.findings_path) return res.status(404).json({ error: "Findings are not ready." });
    const file = path.resolve(config.dataDir, review.findings_path);
    if (!insideData(file) || !fs.existsSync(file)) return res.status(404).json({ error: "Findings not found." });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Disposition", exportDisposition(review, "findings", "json"));
    res.sendFile(file);
  });


  router.get("/:id/request-map", requestMapLimiter, async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const directory = reviewDir(review.id);
    let context = {};
    try {
      context = JSON.parse(fs.readFileSync(path.join(directory, "context.json"), "utf8"));
    } catch {
      context = {};
    }
    // Dynamic runs are archived before a new scan replaces them. Keep the
    // most recent archived traffic in the map so restarting a scan does not
    // make previously observed requests disappear.
    let dynamicHistory = [];
    try {
      for (const entry of listRunHistory(review).filter((item) => item.type === "android_scan" || item.type === "dynamic")) {
        const snapshot = readRunHistory(review, entry.id);
        const observations = [];
        for (const module of snapshot?.run?.modules || []) {
          for (const observation of module.observations || []) observations.push(observation);
          for (const command of module.commands || []) {
            if (command?.data && typeof command.data === "object") observations.push(command.data);
          }
        }
        if (observations.length) {
          dynamicHistory = observations.slice(0, 2000);
          break;
        }
      }
    } catch {
      dynamicHistory = [];
    }
    const mergeContext = dynamicHistory.length ? { ...context, dynamic_history: dynamicHistory } : context;
    await ensureSourceArchive(review).catch(() => null);
    const roots = sourceRoots(review);
    const apkJava = roots.find((root) => root.id === "apk-java")?.base || null;
    const decompiledSources = (() => {
      if (!apkJava) return null;
      for (const candidate of [
        path.join(apkJava, "sources"),
        path.join(apkJava, "app-sources"),
        apkJava,
      ]) {
        try {
          if (fs.statSync(candidate).isDirectory()) return candidate;
        } catch { /* continue */ }
      }
      return null;
    })();
    const base = decompiledSources
      || roots.find((root) => root.id === "repo")?.base
      || roots.find((root) => root.id === "archive")?.base
      || roots[0]?.base
      || null;
    const forceRebuild = ["1", "true", "yes"].includes(String(req.query.rebuild || req.query.refresh || "").toLowerCase());
    let map = forceRebuild ? null : (context.request_map || null);
    // APK maps built before decompiled-source enrichment are mostly inventory
    // lists. Rebuild once when Java/Kotlin sources are available and the stored
    // map has no traced sinks/flows yet.
    if (map && context.apk?.package && decompiledSources) {
      const hasAndroidRoutes = (map.nodes || []).some((node) => (
        node.type === "route"
        && (/^android-/i.test(String(node.data?.framework || "")) || String(node.data?.path || "").startsWith("android://"))
      ));
      const sparse = !(Number(map.summary?.flows) > 0) && !(Number(map.summary?.sinks) > 0);
      if (hasAndroidRoutes && sparse) map = null;
    }
    if (!map && base) {
      try {
        map = buildRequestMap({ repo: base, review, context: mergeContext });
        try {
          context.request_map = map;
          fs.writeFileSync(path.join(directory, "context.json"), `${JSON.stringify(context, null, 2)}\n`);
        } catch { /* keep serving the rebuilt map even if persistence fails */ }
      } catch (error) {
        return res.status(500).json({ error: `Request map unavailable: ${String(error?.message || error)}` });
      }
    }
    if (!map) {
      return res.json({
        map: {
          schema_version: "1.0",
          generated_at: new Date().toISOString(),
          summary: { routes: 0, headers: 0, cookies: 0, parameters: 0, flows: 0, nodes: 0, edges: 0 },
          nodes: [],
          edges: [],
          flows: [],
          note: "No source tree or request observations are available for this review.",
        },
        source_roots: roots.map(({ id, label }) => ({ id, label })),
      });
    }
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      map: mergeRequestMapDynamic(map, review, mergeContext),
      source_roots: roots.map(({ id, label }) => ({ id, label })),
    });
  });

  router.get("/:id/source/roots", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    await ensureSourceArchive(review).catch(() => null);
    return res.json({ roots: sourceRoots(review).map(({ id, label }) => ({ id, label })) });
  });

  router.get("/:id/source/resolve", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    await ensureSourceArchive(review).catch(() => null);
    try {
      const resolved = resolveSourceFile(review, req.query.path, req.query.root || "auto");
      return res.json({ root: resolved.root, root_label: resolved.root_label, path: resolved.path });
    } catch (error) {
      return res.status(error.status || 404).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/source/tree", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    await ensureSourceArchive(review).catch(() => null);
    try {
      return res.json(listSourceTree(review, req.query.root || "auto", req.query.path || ""));
    } catch (error) {
      return res.status(error.status || 404).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/source/file", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    await ensureSourceArchive(review).catch(() => null);
    try {
      res.setHeader("Cache-Control", "no-store");
      return res.json(readSourceFile(review, req.query.path, req.query.root || "auto", req.query.max_bytes, {
        line: req.query.line,
        context: req.query.context,
      }));
    } catch (error) {
      return res.status(error.status || 404).json({ error: String(error?.message || error), size: error?.size || null });
    }
  });

  router.get("/:id/findings-data", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const loaded = readFindingsDocument(review);
    if (!loaded) return res.status(404).json({ error: "Findings are not ready." });
    backfillBackgrounds(loaded.document);
    const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
    try {
      ensureBasicPocs(findings, { ...(readReviewContext(review) || {}), review_id: review.id });
    } catch {
      // Keep the stored findings usable if optional PoC synthesis fails.
    }
    return res.json({
      document: loaded.document,
      counts: activeCounts(findings),
      false_positive_count: findings.filter((finding) => finding.false_positive).length,
    });
  });

  router.get("/:id/value-audit", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const context = readReviewContext(review) || {};
    const coverage = context.ai_coverage || null;
    if (!coverage) return res.json({ available: false });
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      available: Boolean(coverage.value_audit || coverage.value_candidates),
      threshold: coverage.valuable_threshold ?? null,
      coverage: {
        files_total: coverage.files_total || 0,
        files_covered: coverage.files_covered || 0,
        percent: coverage.percent || 0,
        coverage_scope: coverage.coverage_scope || null,
        reviewable_total: coverage.reviewable_total || 0,
        prioritized: Boolean(coverage.prioritized),
      },
      value_audit: coverage.value_audit || null,
      value_candidates: Array.isArray(coverage.value_candidates) ? coverage.value_candidates : [],
    });
  });

  function pathMatchesReviewContext(item, context) {
    if (!/exported admin activity/i.test(String(item?.title || ""))) return true;
    const activities = context?.apk?.components?.activities;
    if (!Array.isArray(activities) || !activities.length) return false;
    return activities.some((component) => (
      component?.exported && /admin/i.test(String(component.name || component.label || ""))
    ));
  }

  router.get("/:id/attack-paths", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const prefix = `${review.id}:`;
    const active_runs = [...attackPathRuns.entries()]
      .filter(([key, run]) => key.startsWith(prefix) && ["running", "paused"].includes(run.status))
      .map(([key, run]) => ({
        path_id: key.slice(prefix.length),
        status: run.status,
        current_step: run.current_index ?? null,
        total_steps: Array.isArray(run.steps) ? run.steps.length : 0,
        started_at: run.started_at,
      }));
    const context = readReviewContext(review) || {};
    const loaded = readFindingsDocument(review);
    const graph = buildAttackFactGraph({ review, context, document: loaded?.document || null });
    return res.json({
      paths: (Array.isArray(review.attack_paths) ? review.attack_paths : [])
        .filter((path) => pathMatchesReviewContext(path, context))
        .filter((path) => pathIsFullyExecutable(path, { review, context, graph, document: loaded?.document || null })),
      graph: review.attack_paths_graph || null,
      model: review.attack_paths_model || null,
      warning: review.attack_paths_warning || null,
      generated_at: review.attack_paths_generated_at || null,
      active_runs,
    });
  });

  router.post("/:id/attack-paths/generate", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can generate attack paths." });
    }
    if (attackPathJobs.has(review.id)) {
      return res.status(409).json({ error: "Attack paths are already being generated for this review." });
    }
    attackPathJobs.add(review.id);
    try {
      const context = { ...(readReviewContext(review) || {}), review_id: review.id };
      const loaded = readFindingsDocument(review);
      let dynamic = null;
      try {
        dynamic = JSON.parse(fs.readFileSync(path.join(reviewDir(review.id), "dynamic-evidence.json"), "utf8"));
      } catch {
        dynamic = null;
      }
      const graph = buildAttackFactGraph({ review, context, document: loaded?.document || null, dynamic });
      const project = review.project_id ? findProjectById(review.project_id) : null;
      const providerOverride = String(project?.ai_provider || review.ai_provider || "").trim().toLowerCase();
      const modelOverride = String(project?.ai_model || review.ai_model || "").trim();
      const attackPathLlm = providerOverride === "none"
        ? null
        : resolveLlmConfig({
          ...(providerOverride ? { provider: providerOverride } : {}),
          ...(modelOverride ? { model: modelOverride } : {}),
        });
      const allowAiSecrets = Boolean(project?.allow_ai_credentials_and_secrets);
      const attackPathCredentials = allowAiSecrets ? reviewCredentialEntries({ reviewId: review.id }) : [];
      const attackPathCredentialBlock = credentialPromptBlock(attackPathCredentials);
      const attackPathSecretIndex = allowAiSecrets ? reviewSecretIndex(review.id) : null;
      if (allowAiSecrets) {
        store.log(review.id, "warn", `AI secret access enabled for attack-path planning${attackPathCredentials.length ? `: ${attackPathCredentials.length} review credential(s)` : ""} available to the planner.`);
      }
      const generated = await generateAttackPaths({
        review,
        context,
        document: loaded?.document || null,
        dynamic,
        graph,
        llm: attackPathLlm,
        allowSecrets: allowAiSecrets,
        credentialBlock: attackPathCredentialBlock,
        secretIndex: attackPathSecretIndex,
        onEvent: (event) => {
          if (event?.message) store.log(review.id, event.level || "info", String(event.message).slice(0, 2000));
        },
      });
      if (attackPathSecretIndex) {
        generated.paths = scrubDocument(generated.paths, attackPathSecretIndex, { source: "ai" });
        if (generated.warning) generated.warning = scrubDocument(generated.warning, attackPathSecretIndex, { source: "ai" });
      }
      store.update(review.id, {
        attack_paths: generated.paths,
        attack_paths_graph: generated.graph,
        attack_paths_model: generated.model || null,
        attack_paths_warning: generated.warning || null,
        attack_paths_generated_at: generated.generated_at,
      });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "attack_paths.generate",
        targetType: "review",
        targetId: review.id,
        metadata: {
          paths: generated.paths.length,
          model: generated.model || null,
          warning: generated.warning || null,
          ai_secret_access: allowAiSecrets,
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({
        review: reviewPayload(store.get(review.id)),
        paths: generated.paths,
        graph: generated.graph,
        model: generated.model || null,
        warning: generated.warning || null,
        generated_at: generated.generated_at,
      });
    } catch (error) {
      return res.status(error?.status || 500).json({ error: String(error?.message || error).slice(0, 500) });
    } finally {
      attackPathJobs.delete(review.id);
    }
  });

  function serializeAttackPathRun(run) {
    if (!run) return null;
    const steps = Array.isArray(run.steps) ? run.steps : [];
    const completed = steps.filter((step) => step?.status && !["queued", "running"].includes(step.status)).length;
    return {
      status: run.status,
      summary: run.summary || null,
      phase: run.phase || null,
      started_at: run.started_at,
      completed_at: run.completed_at,
      paused_at: run.paused_at || null,
      allow_state_changing: Boolean(run.allow_state_changing),
      steps,
      logs: run.logs,
      pending_manual: run.pending_manual || null,
      current_step: Number.isInteger(run.current_index) ? run.current_index : null,
      total_steps: steps.length,
      progress: { completed, total: steps.length, current_index: run.current_index ?? null },
    };
  }

  function prescribedAttackDeviceMode(review, requested = null) {
    const explicit = String(requested || "").trim();
    if (["external", "playstore", "emulator"].includes(explicit)) return explicit;
    const dynamic = review?.dynamic;
    if (dynamic && ["queued", "running"].includes(String(dynamic.status || "")) && dynamic.device_mode) {
      return String(dynamic.device_mode);
    }
    return review?.android_scan?.device_mode || config.androidDeviceMode;
  }

  async function prepareAttackPathDevice(review, path, log, run = null, requestedMode = null) {
    const pathNeedsDevice = Boolean(review.partial?.apk)
      || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""))
      || /^Android(?:\s|$)/i.test(String(review.stack || ""));
    if (!pathNeedsDevice) return;
    const needsDevice = (path.steps || []).some((step) => {
      if (["adb", "frida", "provider", "deeplink", "browser", "helper"].includes(step.kind)) return true;
      if (step.kind !== "manual") return false;
      return /\badb\b|content:\/\/|\bam start\b|\bfrida\b/i.test(`${step.target || ""} ${step.action || ""}`);
    });
    if (!needsDevice) return;
    try {
      const deviceMode = prescribedAttackDeviceMode(review, requestedMode);
      const deviceLabel = deviceMode === "external"
        ? "external Android device"
        : deviceMode === "playstore"
          ? "Play Store emulator"
          : "Android emulator";
      log({ level: "stage", message: `Waiting for the ${deviceLabel} before the first step.` });
      const expectedApi = Number(review.android_scan?.api_level || config.androidApiLevel);
      const device = await waitForAndroidDevice(review.id, {
        mode: deviceMode,
        apiLevel: deviceMode === "external" ? null : expectedApi,
      });
      if (!device?.ready || (deviceMode !== "external" && Number(device.api_level) !== expectedApi)) {
        throw new Error(`The Android device is not ready${deviceMode === "external" ? "" : ` for API ${expectedApi}`}.`);
      }
      log({ level: "success", message: `Android API ${device.api_level} ready.` });
      const needsTestContent = (path.steps || []).some((step) => (
        /<tester-provider>|<benign-item>|<benign-image>|tester-owned|tester-owned provider|benign (?:file|image|item)/i.test(`${step.target || ""} ${step.action || ""}`)
      ));
      if (needsTestContent && run) {
        try {
          const file = "/sdcard/Download/helio-scan-benign.txt";
          await androidDeviceExec(review.id, `adb shell "echo helio-scan-benign > ${file}"`, { mode: deviceMode });
          await androidDeviceExec(review.id, `adb shell "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://${file}"`, { mode: deviceMode });
          const query = `adb shell "content query --uri content://media/external/file --projection _id:_data --where \\"_data LIKE '%helio-scan-benign.txt%'\\""`;
          let match = null;
          for (let attempt = 0; attempt < 6; attempt += 1) {
            await new Promise((resolve) => setTimeout(resolve, 2000));
            const result = await androidDeviceExec(review.id, query, { mode: deviceMode });
            match = String(result?.stdout || "").match(/_id=(\d+)/);
            if (match) break;
          }
          if (match) {
            run.test_content_uri = `content://media/external/file/${match[1]}`;
            log({
              level: "info",
              message: `Using MediaProvider as the benign external content source: ${run.test_content_uri}`,
            });
          } else {
            log({ level: "warn", message: "A benign MediaProvider file was created but its content URI was not resolved." });
          }
        } catch (error) {
          log({ level: "warn", message: `Could not prepare a benign content source: ${String(error?.message || error).slice(0, 300)}` });
        }
      }
      const packageName = review.partial?.apk?.package || review.apk?.package || null;
      if (!packageName || review.upload_mode !== "zip") return deviceMode;
      const check = await androidDeviceAdb(review.id, `adb shell pm list packages ${packageName}`, { manual: true, mode: deviceMode }).catch(() => null);
      const installed = /package:/.test(`${check?.stdout || ""}${check?.stderr || ""}`);
      if (installed) {
        log({ level: "info", message: `${packageName} is already installed.` });
        return deviceMode;
      }
      log({ level: "stage", message: `Installing ${packageName} on the ${deviceLabel}.` });
      const result = await androidDeviceInstall(review.id, {
        apk_path: `reviews/${review.id}/${review.upload_path || "upload.zip"}`,
        filename: review.filename || "package.apk",
        package_name: packageName,
      }, { mode: deviceMode });
      log({
        level: result?.ok === false ? "warn" : "success",
        message: result?.ok === false
          ? String(result?.reason || result?.error || "The package could not be installed.").slice(0, 400)
          : `Installed ${packageName}.`,
      });
      return deviceMode;
    } catch (error) {
      log({ level: "error", message: `Device preparation failed: ${String(error?.message || error).slice(0, 400)}` });
      throw error;
    }
  }

  function beginAttackPathRun({ review, path, allowStateChanging, deviceMode = null, actorId, orgId, ip }) {
    const key = `${review.id}:${path.id}`;
    const existing = attackPathRuns.get(key);
    if (existing && ["running", "paused"].includes(existing.status)) {
      return { error: "This attack path is already running." };
    }
    const controller = new AbortController();
    const run = {
      status: "running",
      phase: "preparing",
      started_at: new Date().toISOString(),
      completed_at: null,
      paused_at: null,
      allow_state_changing: allowStateChanging,
      steps: (path.steps || []).map((step) => ({ ...step, status: "queued" })),
      logs: [],
      controller,
      pending_manual: null,
      manual_resolver: null,
      resume_resolver: null,
      current_index: null,
      log: null,
    };
    const log = (event) => {
      if (!event) return;
      run.logs.push({
        ts: new Date().toISOString(),
        level: event.level || "info",
        message: String(event.message || "").slice(0, 4000),
      });
      if (run.logs.length > 500) run.logs.shift();
    };
    run.log = log;
    attackPathRuns.set(key, run);
    log({ level: "stage", message: `Attack path ${path.id} started: ${path.title}` });
    const context = readReviewContext(review) || {};
    const loaded = readFindingsDocument(review);
    let dynamic = null;
    try {
      dynamic = JSON.parse(fs.readFileSync(path.join(reviewDir(review.id), "dynamic-evidence.json"), "utf8"));
    } catch {
      dynamic = null;
    }
    const graph = buildAttackFactGraph({ review, context, document: loaded?.document || null, dynamic });
    const waitIfPaused = () => {
      if (run.status !== "paused") return Promise.resolve();
      return new Promise((resolve) => { run.resume_resolver = resolve; });
    };
    const onProgress = (index, value) => {
      if (!run.steps[index]) return;
      run.current_index = index;
      run.steps[index] = value;
    };
    const onManualStep = (step, index) => new Promise((resolve) => {
      run.pending_manual = {
        index,
        step,
        requested_at: new Date().toISOString(),
        guidance: describeManualStep(step, { review, graph, document: loaded?.document || null, context, path }),
      };
      log({
        level: "warn",
        message: `Step ${index + 1} paused for manual action: ${String(step.action || step.target || "").slice(0, 500)}`,
      });
      run.manual_resolver = (result = {}) => {
        run.pending_manual = null;
        run.manual_resolver = null;
        const evidence = String(result.evidence || "").trim();
        log({
          level: result.status === "skipped" ? "warn" : "info",
          message: evidence
            ? `Manual step ${result.status === "skipped" ? "skipped" : "completed"}: ${evidence.slice(0, 600)}`
            : `Manual step ${result.status === "skipped" ? "skipped" : "completed"}.`,
        });
        resolve({ status: result.status || "succeeded", evidence });
      };
      controller.signal.addEventListener("abort", () => {
        if (!run.manual_resolver) return;
        run.pending_manual = null;
        run.manual_resolver = null;
        resolve({ status: "skipped", evidence: "Run stopped." });
      }, { once: true });
    });
    void (async () => {
      try {
        const pinnedDevice = await prepareAttackPathDevice(review, path, log, run, deviceMode);
        run.phase = "executing";
        const attackPathProject = review.project_id ? findProjectById(review.project_id) : null;
        const attackPathCredentialsAllowed = Boolean(attackPathProject?.allow_ai_credentials_and_secrets || review.ai_secret_access);
        const attackPathCredentialValues = attackPathCredentialsAllowed
          ? credentialMarkerMap(reviewCredentialEntries({ reviewId: review.id }))
          : null;
        const result = await executeAttackPath({
          review,
          path,
          graph,
          document: loaded?.document || null,
          context,
          testContentUri: run.test_content_uri || null,
          deviceMode: pinnedDevice,
          allowStateChanging,
          onEvent: log,
          onManualStep,
          signal: controller.signal,
          waitIfPaused,
          onProgress,
          credentialValues: attackPathCredentialValues && Object.keys(attackPathCredentialValues).length ? attackPathCredentialValues : null,
        });
        const cancelled = controller.signal.aborted;
        run.status = cancelled ? "cancelled" : result.status;
        run.phase = "complete";
        run.steps = result.steps;
        run.summary = result.summary || null;
        run.completed_at = result.completed_at;
        run.pending_manual = null;
        run.manual_resolver = null;
        run.resume_resolver = null;
        if (attackPathRuns.get(key) !== run) return;
        const current = store.get(review.id) || review;
        const updatedPaths = (Array.isArray(current.attack_paths) ? current.attack_paths : []).map((item) => (
          item.id === path.id
            ? {
              ...item,
              status: run.status,
              confirmed_at: run.status === "succeeded" ? result.completed_at : null,
              last_run: {
                status: run.status,
                summary: result.summary || null,
                started_at: result.started_at,
                completed_at: result.completed_at,
                allow_state_changing: allowStateChanging,
                steps: result.steps,
                logs: run.logs.slice(-200),
              },
            }
            : item
        ));
        const finished = updatedPaths.find((item) => item.id === path.id);
        const harvest = harvestStepProduces(result.steps);
        if (finished?.last_run) finished.last_run.harvest = harvest;
        if (["succeeded", "partial"].includes(run.status)) {
          const followUps = proposeExpandedPaths({
            parent: { ...finished, steps: result.steps, expansion_depth: finished?.expansion_depth || 0 },
            harvest,
            document: loaded?.document || null,
            context,
            review: current,
            graph,
            existingPaths: updatedPaths,
          }).filter((item) => pathIsFullyExecutable(item, {
            review: current,
            context,
            graph,
            document: loaded?.document || null,
          }));
          for (const follow of followUps) {
            if (updatedPaths.some((item) => item.id === follow.id || item.title === follow.title)) continue;
            updatedPaths.push(follow);
          }
        }
        store.update(review.id, {
          attack_paths: updatedPaths,
          report_updated_at: new Date().toISOString(),
        });
        try {
          const reportSource = readFindingsDocument(review);
          if (reportSource?.document) {
            const reportContext = readReviewContext(review) || {};
            renderHtmlReport({
              reviewDir: reviewDir(review.id),
              document: reportSource.document,
              context: { ...reportContext, attack_paths: updatedPaths },
            });
          }
        } catch (error) {
          log({ level: "warn", message: `Report refresh failed: ${String(error?.message || error).slice(0, 300)}` });
        }
        log({ level: run.status === "succeeded" ? "success" : "warn", message: `Attack path ${path.id} ${run.status}.` });
        recordAudit({
          orgId: orgId || review.org_id || null,
          actorId,
          action: "attack_paths.run",
          targetType: "attack_path",
          targetId: path.id,
          metadata: {
            review_id: review.id,
            status: run.status,
            allow_state_changing: allowStateChanging,
            steps: result.steps.length,
          },
          ip,
        });
      } catch (error) {
        run.status = controller.signal.aborted ? "cancelled" : "failed";
        run.phase = "complete";
        run.completed_at = new Date().toISOString();
        run.pending_manual = null;
        run.manual_resolver = null;
        run.resume_resolver = null;
        if (attackPathRuns.get(key) !== run) return;
        log({ level: "error", message: String(error?.message || error).slice(0, 500) });
      }
    })();
    return { run };
  }

  router.get("/:id/attack-paths/:pathId/run", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const key = `${review.id}:${req.params.pathId}`;
    const run = attackPathRuns.get(key);
    if (run) return res.json({ run: serializeAttackPathRun(run) });
    const path = (Array.isArray(review.attack_paths) ? review.attack_paths : []).find((item) => item.id === req.params.pathId);
    if (!path) return res.status(404).json({ error: "Attack path not found." });
    return res.json({ run: path.last_run || null });
  });

  router.post("/:id/attack-paths/:pathId/run", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can run attack paths." });
    }
    const path = (Array.isArray(review.attack_paths) ? review.attack_paths : []).find((item) => item.id === req.params.pathId);
    if (!path) return res.status(404).json({ error: "Attack path not found." });
    const started = beginAttackPathRun({
      review,
      path,
      allowStateChanging: req.body?.allow_state_changing !== false,
      deviceMode: req.body?.device_mode || null,
      actorId: req.user.id,
      orgId: req.user.org_id || null,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    if (started.error) return res.status(409).json({ error: started.error });
    return res.status(202).json({ run: serializeAttackPathRun(started.run) });
  });

  router.post("/:id/attack-paths/:pathId/pause", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can pause attack paths." });
    }
    const run = attackPathRuns.get(`${review.id}:${req.params.pathId}`);
    if (!run) return res.status(404).json({ error: "No active run for this attack path." });
    if (run.status !== "running") return res.status(409).json({ error: "This attack path is not running." });
    run.status = "paused";
    run.paused_at = new Date().toISOString();
    run.log?.({ level: "warn", message: "Pause requested. The current step will finish first." });
    return res.json({ run: serializeAttackPathRun(run) });
  });

  router.post("/:id/attack-paths/:pathId/resume", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can resume attack paths." });
    }
    const run = attackPathRuns.get(`${review.id}:${req.params.pathId}`);
    if (!run) return res.status(404).json({ error: "No active run for this attack path." });
    if (run.status !== "paused") return res.status(409).json({ error: "This attack path is not paused." });
    run.status = "running";
    run.paused_at = null;
    run.log?.({ level: "info", message: "Resumed." });
    const resolve = run.resume_resolver;
    run.resume_resolver = null;
    resolve?.();
    return res.json({ run: serializeAttackPathRun(run) });
  });

  router.post("/:id/attack-paths/:pathId/restart", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can restart attack paths." });
    }
    const path = (Array.isArray(review.attack_paths) ? review.attack_paths : []).find((item) => item.id === req.params.pathId);
    if (!path) return res.status(404).json({ error: "Attack path not found." });
    const key = `${review.id}:${path.id}`;
    const existing = attackPathRuns.get(key);
    if (existing) {
      existing.controller?.abort();
      const resolve = existing.resume_resolver;
      existing.resume_resolver = null;
      resolve?.();
      attackPathRuns.delete(key);
    }
    const started = beginAttackPathRun({
      review,
      path,
      allowStateChanging: req.body?.allow_state_changing !== false,
      deviceMode: req.body?.device_mode || null,
      actorId: req.user.id,
      orgId: req.user.org_id || null,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    if (started.error) return res.status(409).json({ error: started.error });
    return res.status(202).json({ run: serializeAttackPathRun(started.run) });
  });

  router.post("/:id/attack-paths/:pathId/stop", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can stop attack paths." });
    }
    const key = `${review.id}:${req.params.pathId}`;
    const run = attackPathRuns.get(key);
    if (!run) return res.status(404).json({ error: "No active run for this attack path." });
    run.controller?.abort();
    const resume = run.resume_resolver;
    run.resume_resolver = null;
    resume?.();
    run.status = "cancelled";
    run.completed_at = new Date().toISOString();
    run.paused_at = null;
    run.log?.({ level: "warn", message: "Stop requested." });
    return res.json({ run: serializeAttackPathRun(run) });
  });

  router.post("/:id/attack-paths/:pathId/manual", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can complete manual steps." });
    }
    const key = `${review.id}:${req.params.pathId}`;
    const run = attackPathRuns.get(key);
    if (!run) return res.status(404).json({ error: "No active run for this attack path." });
    if (!run.pending_manual || typeof run.manual_resolver !== "function") {
      return res.status(409).json({ error: "This run is not waiting for a manual step." });
    }
    const status = String(req.body?.status || "completed");
    if (!["completed", "skipped", "failed"].includes(status)) {
      return res.status(400).json({ error: "Status must be completed, skipped, or failed." });
    }
    const evidence = String(req.body?.evidence || "").slice(0, 4000);
    run.manual_resolver({ status: status === "completed" ? "succeeded" : status, evidence });
    return res.json({ run: serializeAttackPathRun(run) });
  });

  router.get("/:id/sarif", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const loaded = readFindingsDocument(review);
    if (!loaded) return res.status(404).json({ error: "Findings are not ready." });
    const contextFile = path.join(reviewDir(review.id), "context.json");
    let context = {};
    try {
      context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
    } catch {
      context = {};
    }
    const sarif = buildSarif(loaded.document, { review, context });
    res.setHeader("Content-Type", "application/sarif+json; charset=utf-8");
    res.setHeader("Content-Disposition", exportDisposition(review, "report", "sarif"));
    res.send(`${JSON.stringify(sarif, null, 2)}\n`);
  });

  router.patch("/:id/findings", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can change finding status." });
    }
    if (typeof req.body?.false_positive !== "boolean") {
      return res.status(400).json({ error: "false_positive must be true or false." });
    }
    const ids = Array.isArray(req.body?.finding_ids)
      ? [...new Set(req.body.finding_ids.map((id) => String(id)).filter(Boolean))].slice(0, 500)
      : [];
    if (!ids.length) return res.status(400).json({ error: "finding_ids must contain at least one finding ID." });
    const reason = String(req.body?.reason || "").trim().slice(0, 1000);
    const result = applyFindingStatus(review, ids, req.body.false_positive, reason, req.user);
    if (result.error) return res.status(result.status).json({ error: result.error });
    store.log(
      review.id,
      "warn",
      req.body.false_positive
        ? `${result.changed.length} finding${result.changed.length === 1 ? "" : "s"} marked as false positive${reason ? `: ${reason}` : "."}`
        : `${result.changed.length} finding${result.changed.length === 1 ? "" : "s"} restored as active.`,
    );
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: req.body.false_positive ? "finding.false_positive.bulk" : "finding.false_positive.remove.bulk",
      targetType: "finding",
      targetId: null,
      metadata: {
        review_id: review.id,
        finding_ids: result.changed,
        reason: reason || null,
      },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: result.review });
  });

  router.patch("/:id/findings/:findingId", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can change findings." });
    }
    const loaded = readFindingsDocument(review);
    if (!loaded) return res.status(404).json({ error: "Findings are not ready." });

    const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
    const finding = findings.find((item) => item.id === req.params.findingId);
    if (!finding) return res.status(404).json({ error: "Finding not found." });

    const body = req.body || {};
    const editableKeys = ["title", "severity", "description", "background", "impact", "recommendation", "manual_evidence"];
    const hasEdit = editableKeys.some((key) => body[key] !== undefined);
    const hasStatus = typeof body.false_positive === "boolean";
    if (!hasEdit && !hasStatus) {
      return res.status(400).json({ error: "Provide false_positive or at least one editable field." });
    }

    const errors = [];
    const cleanText = (value, label, min, max) => {
      const out = String(value ?? "").trim();
      if (out.length < min) errors.push(`${label} must be at least ${min} characters.`);
      if (out.length > max) errors.push(`${label} must be at most ${max} characters.`);
      return out;
    };
    if (body.title !== undefined) finding.title = cleanText(body.title, "Title", 1, 300);
    if (body.severity !== undefined) {
      const severity = String(body.severity).toLowerCase();
      if (!["critical", "high", "medium", "low"].includes(severity)) {
        errors.push("Severity must be critical, high, medium, or low.");
      } else {
        finding.severity = severity;
      }
    }
    if (body.description !== undefined) {
      const description = cleanText(body.description, "Description", 0, 8000);
      if (description) finding.description = description;
      else delete finding.description;
    }
    if (body.background !== undefined) {
      const background = cleanText(body.background, "Background", 0, 1200);
      if (background) finding.background = background;
      else delete finding.background;
    }
    if (body.impact !== undefined) finding.impact = cleanText(body.impact, "Impact", 10, 4000);
    if (body.recommendation !== undefined) finding.recommendation = cleanText(body.recommendation, "Recommendation", 1, 4000);
    if (body.manual_evidence !== undefined) {
      const items = Array.isArray(body.manual_evidence)
        ? body.manual_evidence
        : String(body.manual_evidence).split(/\r?\n/);
      const cleaned = items.map((item) => String(item).trim()).filter(Boolean).slice(0, 20);
      if (cleaned.some((item) => item.length > 2000)) {
        errors.push("Each evidence note must be at most 2000 characters.");
      }
      finding.manual_evidence = cleaned;
    }
    if (errors.length) return res.status(400).json({ error: errors[0] });

    if (hasEdit) {
      finding.edited = {
        at: new Date().toISOString(),
        by: req.user.name || req.user.email || "user",
      };
    }

    if (hasStatus) {
      if (body.false_positive) {
        const reason = String(body.reason || "").trim().slice(0, 1000);
        finding.false_positive = true;
        finding.false_positive_reason = reason || null;
        finding.false_positive_at = new Date().toISOString();
        finding.false_positive_by = req.user.name || req.user.email || "user";
      } else {
        delete finding.false_positive;
        delete finding.false_positive_reason;
        delete finding.false_positive_at;
        delete finding.false_positive_by;
      }
    }

    const persisted = persistFindings(review, loaded);
    const changes = [];
    if (hasEdit) changes.push("edited");
    if (hasStatus) changes.push(body.false_positive ? "marked as a false positive" : "restored as an active finding");
    store.log(review.id, "warn", `Finding ${finding.id} ${changes.join(" and ")}.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: hasEdit ? "finding.edit" : (body.false_positive ? "finding.false_positive" : "finding.false_positive.remove"),
      targetType: "finding",
      targetId: finding.id,
      metadata: {
        review_id: review.id,
        fields: hasEdit ? editableKeys.filter((key) => body[key] !== undefined) : [],
        false_positive: hasStatus ? Boolean(body.false_positive) : null,
        reason: hasStatus ? (finding.false_positive_reason || null) : null,
      },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: persisted.review, finding });
  });

  router.get("/:id/feedback/summary", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    return res.json({ summary: feedbackSummary({ orgId: review.org_id || req.user.org_id || null, reviewId: review.id }) });
  });

  router.get("/:id/feedback/suppressions", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    return res.json({ suppressions: listSuppressions({ orgId: review.org_id || req.user.org_id || null, reviewId: review.id }) });
  });

  router.get("/:id/findings/:findingId/feedback", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const loaded = readFindingsDocument(review);
    const findings = Array.isArray(loaded?.document?.findings) ? loaded.document.findings : [];
    const finding = findings.find((item) => item.id === req.params.findingId);
    if (!finding) return res.status(404).json({ error: "Finding not found." });
    return res.json({
      feedback: getFindingFeedback(review.id, finding.id),
      fingerprint: fingerprintFinding(finding),
      similar: similarFindings(finding, findings),
      summary: feedbackSummary({ orgId: review.org_id || req.user.org_id || null, reviewId: review.id }),
    });
  });

  router.get("/:id/findings/:findingId/similar", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const loaded = readFindingsDocument(review);
    const findings = Array.isArray(loaded?.document?.findings) ? loaded.document.findings : [];
    const finding = findings.find((item) => item.id === req.params.findingId);
    if (!finding) return res.status(404).json({ error: "Finding not found." });
    return res.json({ similar: similarFindings(finding, findings) });
  });

  router.post("/:id/findings/:findingId/feedback", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can submit feedback." });
    }
    const loaded = readFindingsDocument(review);
    const findings = Array.isArray(loaded?.document?.findings) ? loaded.document.findings : [];
    const finding = findings.find((item) => item.id === req.params.findingId);
    if (!finding) return res.status(404).json({ error: "Finding not found." });
    try {
      const outcome = recordFindingFeedback({ review, finding, user: req.user, body: req.body || {} });
      finding.feedback = {
        disposition: outcome.disposition,
        reason_code: outcome.reason_code,
        scope: outcome.scope,
        confidence: outcome.confidence,
        note: outcome.note,
        reviewer: outcome.reviewer_name,
        at: outcome.updated_at,
        fingerprint: outcome.fingerprint,
      };
      // A false positive is represented by the existing flag, not a new
      // status, so the original false-positive button can restore the prior
      // confirmed/needs-validation state cleanly.
      finding.status = ({
        true_positive: "confirmed",
        accepted_risk: "accepted_risk",
        needs_validation: "needs_validation",
      })[outcome.disposition] || finding.status;
      finding.validation = {
        method: "manual",
        disposition: outcome.disposition,
        reason_code: outcome.reason_code,
        confidence: outcome.confidence,
        evidence: outcome.note || null,
        reviewer: outcome.reviewer_name || null,
        at: outcome.updated_at,
      };
      if (outcome.disposition === "false_positive") {
        finding.false_positive = true;
        finding.false_positive_reason = outcome.note || outcome.reason_code || null;
        finding.false_positive_at = outcome.updated_at;
        finding.false_positive_by = outcome.reviewer_name || "user";
      } else {
        delete finding.false_positive;
        delete finding.false_positive_reason;
        delete finding.false_positive_at;
        delete finding.false_positive_by;
      }
      const persisted = persistFindings(review, loaded);
      store.log(review.id, "info", `Finding ${finding.id}: feedback recorded as ${outcome.disposition}${outcome.reason_code ? ` (${outcome.reason_code})` : ""}.`);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "finding.feedback",
        targetType: "finding",
        targetId: finding.id,
        metadata: {
          review_id: review.id,
          disposition: outcome.disposition,
          reason_code: outcome.reason_code,
          scope: outcome.scope,
          confidence: outcome.confidence,
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.status(201).json({
        feedback: outcome,
        finding,
        review: persisted.review,
        similar: similarFindings(finding, findings),
        summary: feedbackSummary({ orgId: review.org_id || req.user.org_id || null, reviewId: review.id }),
        suppressions: listSuppressions({ orgId: review.org_id || req.user.org_id || null, reviewId: review.id }),
      });
    } catch (error) {
      return res.status(error.status || 400).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/findings/:findingId/screenshots", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can add evidence." });
    }
    evidenceUpload.array("screenshots", 8)(req, res, (uploadError) => {
      if (uploadError) {
        return res.status(uploadError.code === "LIMIT_FILE_SIZE" ? 413 : 400)
          .json({ error: uploadError.message || "Screenshot upload failed." });
      }
      const loaded = readFindingsDocument(review);
      if (!loaded) return res.status(404).json({ error: "Findings are not ready." });
      const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
      const finding = findings.find((item) => item.id === req.params.findingId);
      if (!finding) return res.status(404).json({ error: "Finding not found." });
      const files = Array.isArray(req.files) ? req.files : [];
      if (!files.length) return res.status(400).json({ error: "Select at least one screenshot." });

      const existing = Array.isArray(finding.screenshots) ? finding.screenshots : [];
      const slots = Math.max(0, 12 - existing.length);
      if (!slots) return res.status(400).json({ error: "A finding can have at most 12 screenshots." });
      const dir = evidenceDir(review.id);
      fs.mkdirSync(dir, { recursive: true });
      const added = [];
      const rejected = files.length > slots
        ? files.slice(slots).map((file) => file.originalname || "unnamed file")
        : [];
      for (const file of files.slice(0, slots)) {
        const ext = path.extname(String(file.originalname || "")).toLowerCase();
        if (!EVIDENCE_TYPES.has(ext) || !matchesImageSignature(file.buffer, ext)) {
          rejected.push(file.originalname || "unnamed file");
          continue;
        }
        const name = `finding-${finding.id.toLowerCase()}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}${ext}`;
        fs.writeFileSync(path.join(dir, name), file.buffer);
        added.push({
          name,
          path: `evidence/${name}`,
          caption: String(req.body?.caption || "").trim().slice(0, 300),
          uploaded_at: new Date().toISOString(),
          uploaded_by: req.user.name || req.user.email || "user",
        });
      }
      if (!added.length) {
        return res.status(400).json({
          error: `Only PNG, JPEG, WebP, or GIF images are supported${rejected.length ? `; rejected: ${rejected.join(", ")}` : "."}`,
        });
      }
      finding.screenshots = [...(Array.isArray(finding.screenshots) ? finding.screenshots : []), ...added].slice(0, 12);
      finding.edited = {
        at: new Date().toISOString(),
        by: req.user.name || req.user.email || "user",
      };
      const persisted = persistFindings(review, loaded);
      store.log(review.id, "info", `Finding ${finding.id}: added ${added.length} screenshot${added.length === 1 ? "" : "s"}.`);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "finding.screenshot.add",
        targetType: "finding",
        targetId: finding.id,
        metadata: {
          review_id: review.id,
          files: added.map((item) => item.name),
          rejected,
        },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ review: persisted.review, finding, screenshots: added });
    });
  });

  router.delete("/:id/findings/:findingId/screenshots/:name", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can remove evidence." });
    }
    const name = safeEvidenceName(req.params.name);
    if (!name) return res.status(400).json({ error: "Invalid screenshot name." });
    const loaded = readFindingsDocument(review);
    if (!loaded) return res.status(404).json({ error: "Findings are not ready." });
    const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
    const finding = findings.find((item) => item.id === req.params.findingId);
    if (!finding) return res.status(404).json({ error: "Finding not found." });
    const screenshots = Array.isArray(finding.screenshots) ? finding.screenshots : [];
    const kept = screenshots.filter((item) => item.name !== name && item.path !== `evidence/${name}`);
    if (kept.length === screenshots.length) return res.status(404).json({ error: "Screenshot not found." });
    if (kept.length) finding.screenshots = kept;
    else delete finding.screenshots;
    finding.edited = {
      at: new Date().toISOString(),
      by: req.user.name || req.user.email || "user",
    };
    const file = path.join(evidenceDir(review.id), name);
    if (file.startsWith(`${evidenceDir(review.id)}${path.sep}`)) {
      try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
    }
    const persisted = persistFindings(review, loaded);
    store.log(review.id, "info", `Finding ${finding.id}: removed screenshot ${name}.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "finding.screenshot.remove",
      targetType: "finding",
      targetId: finding.id,
      metadata: { review_id: review.id, file: name },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: persisted.review, finding });
  });

  router.get("/:id/evidence/:name", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const name = safeEvidenceName(req.params.name);
    if (!name) return res.status(400).json({ error: "Invalid evidence name." });
    const dir = evidenceDir(review.id);
    const file = path.join(dir, name);
    if (!file.startsWith(`${dir}${path.sep}`) || !fs.existsSync(file)) {
      return res.status(404).json({ error: "Evidence not found." });
    }
    res.setHeader("Content-Type", EVIDENCE_TYPES.get(path.extname(name).toLowerCase()) || "application/octet-stream");
    res.setHeader("Cache-Control", "private, max-age=300");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Disposition", `inline; filename="${name}"`);
    return res.sendFile(file);
  });

  router.get("/:id/patches", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!review.patches_path) return res.status(404).json({ error: "No validated patches are available." });
    const file = path.resolve(config.dataDir, review.patches_path);
    if (!insideData(file) || !fs.existsSync(file)) return res.status(404).json({ error: "Patch file not found." });
    res.setHeader("Content-Type", "text/x-diff; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Disposition", exportDisposition(review, "patches", "patch"));
    res.sendFile(file);
  });

  router.get("/:id/pocs", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!review.pocs_path) return res.status(404).json({ error: "No PoCs are available." });
    const file = path.resolve(config.dataDir, review.pocs_path);
    if (!insideData(file) || !fs.existsSync(file)) return res.status(404).json({ error: "PoC pack not found." });
    res.setHeader("Content-Type", "text/markdown; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Disposition", exportDisposition(review, "pocs", "md"));
    res.sendFile(file);
  });

  const scanRouteApi = { dynamicQueue, accessibleReview, reviewPayload, canManageReview, androidScanAborts, webScanAborts, upload, launchAndroidScan: null };
  registerDynamicVerifyRoutes(router, scanRouteApi);
  registerAndroidScanEarlyRoutes(router, scanRouteApi);
  registerDynamicDeviceRoutes(router, scanRouteApi);
  registerAndroidScanControlRoutes(router, scanRouteApi);
  registerDynamicRoutesAfterAndroid(router, scanRouteApi);
  registerWebScanDeleteRoute(router, scanRouteApi);
  router.patch("/:id/context", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can change the scan context." });
    }
    const note = String(req.body?.context_note || "").trim().slice(0, 4000);
    store.update(review.id, { context_note: note || null });
    if (review.status === "completed") {
      const contextFile = path.join(reviewDir(review.id), "context.json");
      try {
        const context = fs.existsSync(contextFile) ? JSON.parse(fs.readFileSync(contextFile, "utf8")) : {};
        context.review_context = note || null;
        fs.writeFileSync(contextFile, `${JSON.stringify(context, null, 2)}\n`, "utf8");
      } catch {
        // Keep the review context even if the artifact cannot be updated.
      }
    }
    store.log(review.id, "info", note ? "Scan context updated." : "Scan context cleared.");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.context.update",
      targetType: "review",
      targetId: review.id,
      metadata: { length: note.length },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: reviewPayload(store.get(review.id)) });
  });

  router.patch("/:id/metadata", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can edit project details." });
    }
    const datePattern = /^\d{4}-\d{2}-\d{2}$/;
    const appName = String(req.body?.app_name ?? review.app_name ?? review.project ?? "").trim().slice(0, 120);
    const client = String(req.body?.client ?? "").trim().slice(0, 120);
    const startDate = String(req.body?.start_date ?? "").trim();
    const dueDate = String(req.body?.due_date ?? "").trim();
    const engagementNotesProvided = req.body?.engagement_notes !== undefined;
    const engagementNotes = engagementNotesProvided
      ? String(req.body.engagement_notes || "").trim().slice(0, 4000) || null
      : (review.engagement_notes || null);
    if (startDate && !datePattern.test(startDate)) return res.status(400).json({ error: "Start date must be YYYY-MM-DD." });
    if (dueDate && !datePattern.test(dueDate)) return res.status(400).json({ error: "Due date must be YYYY-MM-DD." });
    if (startDate && dueDate && dueDate < startDate) {
      return res.status(400).json({ error: "Due date cannot be before the start date." });
    }
    const scanSpeed = req.body?.scan_speed
      ? requestedScanSpeed(req, review.scan_speed || DEFAULT_SCAN_SPEED)
      : (review.scan_speed || DEFAULT_SCAN_SPEED);
    const speed = resolveScanSpeed(scanSpeed);
    let aiSettings;
    try {
      aiSettings = readAiSettings(req.body, review);
    } catch (aiError) {
      return res.status(aiError.status || 400).json({ error: aiError.message });
    }
    store.update(review.id, {
      app_name: appName || review.project || null,
      project: appName || review.project || null,
      client: client || null,
      start_date: startDate || null,
      due_date: dueDate || null,
      engagement_notes: engagementNotes || null,
      scan_speed: speed.id,
      enrich: speed.enrich,
      review_mode_override: speed.ai === "none" ? "deterministic" : "opencode",
      ai_provider: aiSettings.provider || null,
      ai_model: aiSettings.model || null,
      metadata_updated_at: new Date().toISOString(),
    });
    if (review.project_id) {
      updateProjectSettings(review.project_id, {
        // Only follow this run's speed when the request explicitly changes it.
        // A completed review saving metadata must not reset the project default.
        ...(req.body?.scan_speed ? { scanSpeed: speed.id } : {}),
        aiProvider: aiSettings.provider,
        aiModel: aiSettings.model,
        ...(appName ? { name: appName } : {}),
        ...(engagementNotesProvided ? { engagementNotes } : {}),
      });
    }
    store.log(review.id, "info", "Project details updated.");
    if (review.status === "completed") {
      const contextFile = path.join(reviewDir(review.id), "context.json");
      let context = {};
      try {
        if (fs.existsSync(contextFile)) context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
      } catch {
        context = {};
      }
      context.project = appName || context.project || review.project || "repository";
      context.client = client || null;
      context.start_date = startDate || null;
      context.due_date = dueDate || null;
      context.engagement_notes = engagementNotes || null;
      fs.writeFileSync(contextFile, `${JSON.stringify(context, null, 2)}\n`, "utf8");
      const loaded = readFindingsDocument(review);
      if (loaded) {
        const rendered = renderHtmlReport({
          reviewDir: reviewDir(review.id),
          document: loaded.document,
          context,
        });
        store.update(review.id, {
          report_path: path.relative(config.dataDir, rendered.reportPath),
          report_updated_at: new Date().toISOString(),
        });
      }
    }
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.metadata.update",
      targetType: "review",
      targetId: review.id,
      metadata: { app_name: appName || null, client: client || null },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: reviewPayload(store.get(review.id)) });
  });

  router.post("/:id/start", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can start this scan." });
    }
    if (review.status !== "draft") {
      return res.status(409).json({ error: "Only a draft project can be started. Use resume or restart for other states." });
    }
    if (!reviewUploadAvailable(review)) {
      return res.status(409).json({ error: "The original upload is no longer available. Start a new review with a fresh upload." });
    }
    const startProject = review.project_id ? findProjectById(review.project_id) : null;
    // The API may have started a draft APK explorer decode after upload. Stop
    // that process before the worker starts its authoritative decode; otherwise
    // both containers run multi-GB jadx jobs on the same review and stall the
    // API as well as the review.
    cancelApkDecode(review.id);
    try {
      await ensureReviewSourceHashes(store, review.id);
    } catch { /* the worker can hash on demand */ }
    await prepareReusableFacts(store, review.id, { fresh: req.body?.fresh === true }).catch(() => null);
    store.update(review.id, {
      status: "queued",
      stage: "queued",
      pause_requested: false,
      restart_requested: false,
      cancel_requested: false,
      resume_from: null,
      started_at: null,
      completed_at: null,
      interrupted_at: null,
      interrupted_count: 0,
      error: null,
      ...(startProject ? { ai_credentials_and_secrets: Boolean(startProject.allow_ai_credentials_and_secrets) } : {}),
    });
    store.log(review.id, "info", `Scan started by ${req.user.name || req.user.email || "user"}.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.start",
      targetType: "review",
      targetId: review.id,
      metadata: { app_name: review.app_name || review.project || null, client: review.client || null },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });

  router.post("/:id/pause", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can pause this review." });
    }
    if (review.status === "queued") {
      store.update(review.id, {
        status: "paused",
        stage: "paused",
        pause_requested: false,
        worker_id: null,
        error: null,
      });
      store.log(review.id, "warn", "Review paused before a worker claimed it.");
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "review.pause",
        targetType: "review",
        targetId: review.id,
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
    }
    if (review.status !== "running") {
      return res.status(409).json({ error: "Only a queued or running review can be paused." });
    }
    store.update(review.id, {
      pause_requested: true,
      stage: "pausing",
      resume_from: review.resume_from || review.stage || null,
    });
    store.log(review.id, "warn", "Pause requested. The worker will stop at the current checkpoint.");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.pause",
      targetType: "review",
      targetId: review.id,
      metadata: { stage: review.stage || null },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });

  router.post("/:id/resume", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can resume this review." });
    }
    if (review.status !== "paused") {
      return res.status(409).json({ error: "Only a paused review can be resumed. Use restart for a failed or cancelled review." });
    }
    if (!reviewUploadAvailable(review)) {
      return res.status(409).json({ error: "The original upload is no longer available. Start a new review or restart with a fresh upload." });
    }
    cancelApkDecode(review.id);
    store.update(review.id, {
      status: "queued",
      stage: "queued",
      pause_requested: false,
      restart_requested: false,
      cancel_requested: false,
      worker_id: null,
      started_at: null,
      completed_at: null,
      error: null,
    });
    store.log(review.id, "info", `Review queued to resume from ${review.resume_from || "the beginning"}.`);
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.resume",
      targetType: "review",
      targetId: review.id,
      metadata: { resume_from: review.resume_from || null },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });

  router.post("/:id/restart", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can restart this review." });
    }
    if (!reviewUploadAvailable(review)) {
      return res.status(409).json({ error: "The original upload is no longer available. Start a new review with a fresh upload." });
    }

    cancelApkDecode(review.id);
    if (review.status === "running") {
      store.update(review.id, {
        restart_requested: true,
        pause_requested: false,
        cancel_requested: false,
        stage: "restarting",
      });
      store.log(review.id, "warn", "Restart requested. The worker will stop the current run and start again from the upload.");
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "review.restart",
        targetType: "review",
        targetId: review.id,
        metadata: { from_stage: review.stage || null },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
    }

    const restartProject = review.project_id ? findProjectById(review.project_id) : null;
    store.update(review.id, {
      status: "queued",
      stage: "queued",
      resume_from: null,
      restart_requested: false,
      pause_requested: false,
      cancel_requested: false,
      worker_id: null,
      started_at: null,
      completed_at: null,
      interrupted_at: null,
      interrupted_count: 0,
      checkpoint_at: null,
      partial: {},
      stack: null,
      counts: null,
      findings_preview: [],
      report_path: null,
      findings_path: null,
      patches_path: null,
      pocs_path: null,
      dynamic_path: null,
      dynamic: null,
      error: null,
      ai_credentials_and_secrets: restartProject ? Boolean(restartProject.allow_ai_credentials_and_secrets) : Boolean(review.ai_credentials_and_secrets),
    });
    store.log(review.id, "warn", "Review restarted from the original upload; previous derived results were cleared.");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.restart",
      targetType: "review",
      targetId: review.id,
      metadata: { from_stage: review.stage || null },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });

  router.post("/:id/rerun", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can start a new review." });
    }
    if (!reviewUploadAvailable(review)) {
      return res.status(409).json({ error: "The original source is no longer retained. Start a new project with a fresh upload." });
    }
    const id = crypto.randomUUID();
    const destination = reviewDir(id);
    const sourceDir = reviewDir(review.id);
    try {
      fs.mkdirSync(destination, { recursive: true });
      let uploadMode = review.upload_mode;
      let uploadPath = null;
      let uploadFiles = [];
      let manifestPath = null;
      if (uploadMode === "zip") {
        const source = path.join(sourceDir, review.upload_path || "upload.zip");
        if (!fs.existsSync(source)) throw new Error("The original archive is missing.");
        uploadPath = "upload.zip";
        fs.copyFileSync(source, path.join(destination, uploadPath));
      } else if (uploadMode === "files") {
        const sourceUpload = path.join(sourceDir, "upload");
        const sourceManifest = path.join(sourceDir, review.manifest_path || "manifest.json");
        if (!fs.existsSync(sourceUpload) || !fs.existsSync(sourceManifest)) {
          throw new Error("The original uploaded files are missing.");
        }
        fs.cpSync(sourceUpload, path.join(destination, "upload"), { recursive: true });
        manifestPath = "manifest.json";
        fs.copyFileSync(sourceManifest, path.join(destination, manifestPath));
        uploadFiles = [...(review.upload_files || [])];
      } else {
        throw new Error("The original upload mode is unknown.");
      }
      // Retain companion source and mapping artifacts with the copied source.
      if (review.companion_source_path) {
        const companionSource = path.join(sourceDir, review.companion_source_path);
        if (fs.existsSync(companionSource)) {
          fs.cpSync(companionSource, path.join(destination, review.companion_source_path), { recursive: true, dereference: false });
        }
        const companionArchive = path.join(sourceDir, "_companion-source.zip");
        if (fs.existsSync(companionArchive)) fs.copyFileSync(companionArchive, path.join(destination, "_companion-source.zip"));
      }
      if (review.mapping_path) {
        const mappingDir = path.join(sourceDir, "_mapping");
        if (fs.existsSync(mappingDir)) {
          fs.cpSync(mappingDir, path.join(destination, "_mapping"), { recursive: true, dereference: false });
        } else {
          const sourceMapping = path.join(sourceDir, String(review.mapping_path).replace(/\\/g, "/"));
          if (fs.existsSync(sourceMapping)) {
            const targetMapping = path.join(destination, String(review.mapping_path).replace(/\\/g, "/"));
            fs.mkdirSync(path.dirname(targetMapping), { recursive: true });
            fs.copyFileSync(sourceMapping, targetMapping);
          }
        }
      }

      const record = newReviewRecord({
        id,
        filename: review.filename || "repository",
        sizeBytes: review.size_bytes || 0,
        projectId: review.project_id || null,
        orgId: review.org_id || req.user.org_id || null,
        createdBy: req.user.id,
        createdByName: req.user.name,
      });
      Object.assign(record, {
        project: review.project || record.project,
        app_name: review.app_name || null,
        repo_url: review.repo_url || null,
        repo_provider: review.repo_provider || null,
        repo_branch: review.repo_branch || null,
        client: review.client || null,
        start_date: review.start_date || new Date().toISOString().slice(0, 10),
        due_date: review.due_date || null,
        engagement_notes: review.engagement_notes || null,
        context_note: review.context_note || null,
        scan_speed: requestedScanSpeed(req, review.scan_speed || DEFAULT_SCAN_SPEED),
        ai_only: Boolean(review.ai_only),
        ai_provider: review.ai_provider || null,
        ai_model: review.ai_model || null,
        enrich: resolveScanSpeed(requestedScanSpeed(req, review.scan_speed || DEFAULT_SCAN_SPEED)).enrich,
        review_mode_override: resolveScanSpeed(requestedScanSpeed(req, review.scan_speed || DEFAULT_SCAN_SPEED)).ai === "none" ? "deterministic" : "opencode",
        ai_credentials_and_secrets: Boolean(findProjectById(review.project_id)?.allow_ai_credentials_and_secrets ?? review.ai_credentials_and_secrets),
        sensitive_artifacts: review.sensitive_artifacts || [],
        env_audits: review.env_audits || [],
        companion_source_path: review.companion_source_path || null,
        companion_source_mode: review.companion_source_mode || null,
        mapping_path: review.mapping_path || null,
        mapping_format: review.mapping_format || null,
        mapping_entries: Number(review.mapping_entries) || 0,
        mapping_file_name: review.mapping_file_name || null,
        upload_mode: uploadMode,
        upload_path: uploadPath,
        upload_files: uploadFiles,
        manifest_path: manifestPath,
        status: "queued",
        stage: "queued",
      });
      try {
        await prepareSourceFingerprint(store, record);
      } catch (hashError) {
        console.warn(`[review ${id.slice(0, 8)}] source fingerprint failed: ${String(hashError?.message || hashError)}`);
      }
      store.create(record);
      logSourceFingerprint(store, id);
      store.log(id, "info", `New review started from the source of ${review.id.slice(0, 8)}.`);
      await prepareReusableFacts(store, id, { fresh: req.body?.fresh === true }).catch(() => null);
      recordAudit({
        orgId: record.org_id,
        actorId: req.user.id,
        action: "review.rerun",
        targetType: "review",
        targetId: id,
        metadata: { source_review_id: review.id, project: record.project },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.status(202).json({ review: reviewPayload(store.get(id)) });
    } catch (error) {
      fs.rmSync(destination, { recursive: true, force: true });
      return res.status(409).json({ error: error.message || "Could not start a new review from this source." });
    }
  });

  router.post("/:id/cancel", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can cancel this review." });
    }
    if (review.status === "completed" || review.status === "failed") {
      return res.status(409).json({ error: "Review is already finished." });
    }
    cancelApkDecode(review.id);
    if (review.status === "queued" || review.status === "paused" || review.status === "draft") {
      store.update(review.id, {
        cancel_requested: true,
        status: "cancelled",
        stage: "cancelled",
        completed_at: new Date().toISOString(),
        pause_requested: false,
        restart_requested: false,
        error: "Review cancelled.",
      });
      fs.rmSync(path.join(config.workspacesDir, review.id), { recursive: true, force: true });
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "review.cancel",
        targetType: "review",
        targetId: review.id,
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ review: reviewPayload(store.get(review.id)) });
    }
    store.update(review.id, { cancel_requested: true, stage: "cancelling" });
    store.log(review.id, "warn", "Stop requested. The worker will terminate the active review process.");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.cancel",
      targetType: "review",
      targetId: review.id,
      metadata: { stage: review.stage || null },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: reviewPayload(store.get(review.id)) });
  });

  router.delete("/:id", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can delete this review." });
    }
    if (review.status === "running") {
      store.update(review.id, { cancel_requested: true, stage: "cancelling" });
      return res.status(202).json({ error: "Cancellation requested. Try deleting again after it stops." });
    }
    try { archiveReviewFindings(review.id, { review }); } catch { /* ignore */ }
    store.delete(review.id);
    pruneEmptyProject(review.project_id);
    try { await removeReviewRunner(review.id); } catch { /* ignore */ }
    try { deleteVaultForReview(review.id); } catch { /* ignore */ }
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "review.delete",
      targetType: "review",
      targetId: review.id,
      metadata: { project: review.project || null },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    removeReviewDir(review.id);
    safeRemoveDir(path.join(config.workspacesDir, review.id));
    return res.status(204).end();
  });

  function apkContentType(entryPath, download = false) {
    if (download) return "application/octet-stream";
    const type = contentTypeFor(entryPath);
    // Never render attacker-controlled active content from the authenticated
    // origin. APK entries and decoded resources are untrusted data.
    if (/^(?:text\/html|application\/xml|text\/xml|image\/svg\+xml|text\/javascript|application\/javascript|text\/css)/i.test(type)) {
      return "text/plain; charset=utf-8";
    }
    return type;
  }

  // APK explorer: decoded manifest, container file browser, and on-demand
  // jadx/apktool output. All views are read-only and confined to the review.
  router.get("/:id/apk/manifest", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const context = readReviewContext(review);
    try {
      const manifest = await readManifest(context, resolveApkPath(review, context));
      if (!manifest) {
        // The manifest can be extracted directly from the APK, but a running
        // decode may still be preparing the apktool copy. Start the decode and
        // let the UI poll instead of showing a permanent error.
        void decodeApk(review, "smali").catch(() => null);
        return res.status(404).json({ error: "AndroidManifest.xml is still being prepared." });
      }
      res.setHeader("Content-Type", "application/xml; charset=utf-8");
      res.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "no-store");
      if (String(req.query.download || "") === "1") {
        res.setHeader("Content-Disposition", exportDisposition(review, "AndroidManifest", "xml"));
      }
      return res.send(manifest);
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/framework-action", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can run framework analysis." });
    }
    try {
      const result = await runFrameworkExtract({ review, action: req.body?.action });
      store.log(review.id, "info", `Framework analysis (${result.action}): ${result.summary || "completed"}`);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "framework.analyze",
        targetType: "review",
        targetId: review.id,
        metadata: { framework_action: result.action, artifacts: result.artifacts?.length || 0 },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
      return res.json({ result });
    } catch (error) {
      return res.status(error.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/framework/artifact", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const file = frameworkArtifactPath(review, String(req.query.path || ""));
      res.setHeader("Content-Type", /\.(?:il|txt|log|md)$/i.test(file) ? "text/plain; charset=utf-8" : "application/octet-stream");
      res.setHeader("Content-Disposition", `inline; filename="${path.basename(file).replace(/["\r\n]/g, "_")}"`);
      return res.send(fs.readFileSync(file));
    } catch (error) {
      return res.status(error.status || 404).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/apk/unmangled", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const mapping = readPseudoMapping(reviewDir(review.id));
      if (!mapping) return res.status(404).json({ error: "No heuristic pseudo-mapping is available for this review." });
      res.setHeader("Cache-Control", "no-store");
      return res.json(mapping);
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.post("/:id/apk/unmangled", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const reviewPath = reviewDir(review.id);
      const existing = readPseudoMapping(reviewPath);
      if (existing && req.body?.force !== true) {
        res.setHeader("Cache-Control", "no-store");
        return res.json(existing);
      }
      const context = readReviewContext(review) || {};
      const deobfuscation = context.apk?.deobfuscation || {};
      const result = await runApkPseudoMapping({
        reviewDir: reviewPath,
        mappingFile: deobfuscation.mapping_file || (review.mapping_path ? path.basename(review.mapping_path) : null),
        mappingUploaded: Boolean(deobfuscation.mapping_uploaded || review.mapping_path),
      });
      if (result.status === "generated") {
        const summary = result.summary || {};
        const detection = result.detection || {};
        store.log(
          review.id,
          "info",
          `Pseudo-mapping generated on demand: ${summary.class_suggestions || 0} class, ${summary.method_suggestions || 0} method, ${summary.field_suggestions || 0} field suggestion(s) from ${detection.files || 0} app source file(s) (analyst navigation only; heuristic, not original names).`,
        );
        recordAudit({
          orgId: review.org_id || req.user.org_id || null,
          actorId: req.user.id,
          action: "apk.unmangle",
          targetType: "review",
          targetId: review.id,
          metadata: { classes: summary.class_suggestions || 0, methods: summary.method_suggestions || 0, fields: summary.field_suggestions || 0 },
          ip: req.ip || req.socket?.remoteAddress || null,
        });
      }
      res.setHeader("Cache-Control", "no-store");
      return res.json(result.status === "generated" ? (readPseudoMapping(reviewPath) || result) : result);
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/apk/tree", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const tree = await listApkEntries(review, readReviewContext(review));
      if (!tree.count) return res.status(409).json({ error: tree.error || "APK container not found." });
      res.setHeader("Cache-Control", "no-store");
      return res.json(tree);
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/apk/file", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const entryPath = String(req.query.path || "");
    if (!entryPath) return res.status(400).json({ error: "path is required." });
    const context = readReviewContext(review);
    const raw = String(req.query.raw || req.query.download || "") === "1";
    try {
      if (raw) {
        const { data } = await readApkEntryBuffer(review, context, entryPath);
        const download = String(req.query.download || "") === "1";
        res.setHeader("Content-Type", apkContentType(entryPath, download));
        res.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "no-store");
        if (download) {
          const name = path.basename(entryPath).replace(/["\\\r\n]/g, "_");
          res.setHeader("Content-Disposition", `attachment; filename="${name}"`);
        }
        return res.send(data);
      }
      const preview = await previewApkEntry(review, context, entryPath);
      res.setHeader("Cache-Control", "no-store");
      return res.json(preview);
    } catch (error) {
      const status = error?.status || (error?.code === "ENTRY_TOO_LARGE" ? 413 : 500);
      return res.status(status).json({ error: String(error?.message || error), size: error?.size || null });
    }
  });

  router.get("/:id/apk/decoded/tree", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const kind = String(req.query.kind || "java");
    if (!["java", "smali"].includes(kind)) return res.status(400).json({ error: "kind must be java or smali." });
    try {
      const tree = listDecoded(review.id, kind);
      // Opening the tab is enough to start decoding. The UI polls while
      // `preparing` is true, so the user never has to click a decompile button.
      if (!tree.available && !tree.preparing) {
        void decodeApk(review, kind).catch((error) => {
          store.log(review.id, "warn", `APK explorer ${kind} decode failed: ${String(error?.message || error).slice(0, 500)}`);
        });
        res.setHeader("Cache-Control", "no-store");
        return res.json({ kind, ...tree, preparing: true });
      }
      res.setHeader("Cache-Control", "no-store");
      return res.json({ kind, ...tree });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/apk/decoded/file", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const kind = String(req.query.kind || "java");
    const relative = String(req.query.path || "");
    if (!relative) return res.status(400).json({ error: "path is required." });
    try {
      const file = readDecodedFile(review.id, kind, relative);
      const download = String(req.query.download || "") === "1";
      if (download && file.text != null) {
        const name = path.basename(relative).replace(/["\\\r\n]/g, "_");
        res.setHeader("Content-Type", "application/octet-stream");
        res.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Content-Disposition", `attachment; filename="${name}"`);
        return res.send(file.text);
      }
      res.setHeader("Content-Type", apkContentType(relative, false));
      res.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "no-store");
      return res.json(file);
    } catch (error) {
      return res.status(error?.status || 500).json({ error: String(error?.message || error), size: error?.size || null });
    }
  });

  router.post("/:id/apk/decode", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const kind = String(req.body?.kind || "").toLowerCase();
    if (!["java", "smali"].includes(kind)) return res.status(400).json({ error: "kind must be java or smali." });
    try {
      const result = await decodeApk(review, kind, { force: req.body?.force === true });
      return res.json({ ...result, tree: listDecoded(review.id, kind) });
    } catch (error) {
      return res.status(error?.status || 500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/ios/info", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const context = readReviewContext(review);
    if (!context?.ios) return res.status(409).json({ error: "iOS package facts are unavailable." });
    res.setHeader("Cache-Control", "no-store");
    return res.json({ ios: iosInfo(context) });
  });

  router.get("/:id/ios/tree", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const tree = await listIosEntries(review, readReviewContext(review));
      if (!tree.count) return res.status(409).json({ error: tree.error || "iOS container not found." });
      res.setHeader("Cache-Control", "no-store");
      return res.json(tree);
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });

  router.get("/:id/ios/file", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    const entryPath = String(req.query.path || "");
    if (!entryPath) return res.status(400).json({ error: "path is required." });
    const context = readReviewContext(review);
    const raw = String(req.query.raw || req.query.download || "") === "1";
    try {
      if (raw) {
        const { data } = await readIosEntryBuffer(review, context, entryPath);
        const download = String(req.query.download || "") === "1";
        res.setHeader("Content-Type", apkContentType(entryPath, download));
        res.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "no-store");
        if (download) {
          const name = path.basename(entryPath).replace(/["\\\r\n]/g, "_");
          res.setHeader("Content-Disposition", `attachment; filename="${name}"`);
        }
        return res.send(data);
      }
      const preview = await previewIosEntry(review, context, entryPath);
      res.setHeader("Cache-Control", "no-store");
      return res.json(preview);
    } catch (error) {
      const status = error?.status || (error?.code === "ENTRY_TOO_LARGE" ? 413 : 500);
      return res.status(status).json({ error: String(error?.message || error), size: error?.size || null });
    }
  });


  registerWebScanRoutes(router, scanRouteApi);
  registerAndroidScanRecoveryTimer(scanRouteApi);
  return router;
}
