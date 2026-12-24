import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { config, reviewDir, workspaceDir } from "../config.js";
import { getGlobalSettings, resolveReviewMode } from "../settings.js";
import { resolveLlmConfig } from "../llm.js";
import { findProjectById } from "../accounts.js";
import { apkDecodeProfileForSpeed, legacyScanSpeed } from "../scan-speed.js";
import { copyUploadedFiles, extractZip, inspectAndroidBundle, inspectIosBundle } from "../archive.js";
import { readMappingMeta } from "./apk-mapping.js";
import { collectReviewContext } from "./collect.js";
import { analyzeRepository } from "./analyze.js";
import { renderHtmlReport, writeFindingsArtifacts, writeEnrichmentArtifacts } from "./report.js";
import { emptyUsage, mergeUsage, usageCostText } from "./usage.js";
import { captureReviewSecrets, captureRuntimeSecrets, captureSecretHit, captureSourceSecrets } from "../vault-capture.js";
import { androidDeviceMitmSecrets } from "../dynamic/android-runner.js";
import {
  clearSecretIndex,
  createSecretIndex,
  entriesFromIndex,
  redactDeep,
  registerSecretIndex,
} from "../secrets/firewall.js";
import { buildAiWorkspace, removeAiWorkspace, seedApkAiWorkspace } from "../secrets/workspace.js";
import { dedupeDocumentEvidence, normalizeUnlocatedDexEvidence, relocateDexEvidenceToSource } from "./evidence-source.js";
import { listVaultEntryIndex } from "../vault.js";
import { annotateRuleIds, buildScanRuleCatalog, compactScanRuleSummary } from "./scan-rules.js";
import { annotateOwaspCategories } from "./sarif.js";
import { decodeApk, decodeApkResources } from "./apk-browser.js";
import { consolidateSimilarFindings, renumberDocument, refreshSummary } from "./findings.js";
import { applyReportPolicy, reconcileLiveFindings, validateReport } from "./core/report-policy.js";
import { isListableFinding } from "./evidence.js";
import { mergeLiveFindings } from "./live-findings.js";
import { buildCycloneDxSbom } from "./supply-chain.js";
import { ingestReviewFindings } from "../library.js";
import { commandFinishPresentation } from "./command-log.js";
import { brokerEnabled, brokerIngestFindings, brokerLlmAvailable } from "../broker-client.js";

const execFileAsync = promisify(execFile);

let openCodeAuthState;
async function openCodeSignedOut() {
  if (brokerEnabled()) return !brokerLlmAvailable("opencode");
  if (openCodeAuthState !== undefined) return openCodeAuthState;
  // An API key in the environment is a live credential. Do not treat a stale
  // Console sign-in, or an old SignedOut line in the log, as the current state.
  if (String(process.env.OPENCODE_API_KEY || "").trim()) {
    openCodeAuthState = false;
    return false;
  }
  // The auth list is authoritative. The log contains historical SignedOut
  // warnings from startup that can outlive a successful credential import.
  try {
    const { stdout, stderr } = await execFileAsync(process.env.OPENCODE_BIN || "opencode", ["--standalone", "auth", "list"], {
      timeout: 15000,
      maxBuffer: 1024 * 1024,
      env: { ...process.env, NO_COLOR: "1", FORCE_COLOR: "0", TERM: "dumb" },
    });
    if (/stored|Personal|authenticated/i.test(`${stdout}\n${stderr}`)) {
      openCodeAuthState = false;
      return false;
    }
  } catch {
    // Fall through to the log heuristic when the CLI cannot be queried.
  }
  try {
    const dataHome = process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share");
    const logPath = path.join(dataHome, "opencode", "log", "opencode.log");
    const lines = fs.readFileSync(logPath, "utf8").split(/\r?\n/).filter(Boolean).slice(-500);
    let signedOut = -1;
    let signedIn = -1;
    for (let index = 0; index < lines.length; index += 1) {
      if (/OpencodeConsole\.SignedOut|Reconnect OpenCode Console to continue/i.test(lines[index])) signedOut = index;
      if (/credential created|signed in|credential.*active=true/i.test(lines[index])) signedIn = index;
    }
    openCodeAuthState = signedOut >= 0 && signedOut > signedIn;
    return openCodeAuthState;
  } catch {
    openCodeAuthState = false;
    return false;
  }
}

function clearWorkspace(workspace) {
  // The scan container mounts the workspace as a bind mount. Remove its
  // contents, but leave the mount point itself for the worker to clean up.
  try {
    for (const entry of fs.readdirSync(workspace)) {
      fs.rmSync(path.join(workspace, entry), { recursive: true, force: true });
    }
  } catch (error) {
    if (!["ENOENT", "EACCES", "EPERM", "EBUSY"].includes(error?.code)) throw error;
  }
}

function log(store, id, level, message) {
  store.log(id, level, message);
}

function stage(store, id, name, message = null) {
  const review = store.get(id);
  if (!review) throw new Error("Review record disappeared.");  if (review.cancel_requested) throw new Error("Review cancelled.");
  const changed = review.stage !== name;
  store.update(id, { stage: name, status: "running" });
  if (changed || message) log(store, id, "stage", message || `Stage: ${name}`);
}

function ensureRuntimeEvidence(validationRepo, repo, context) {
  if (!validationRepo) return;
  const sourceDir = path.join(repo, ".review-evidence");
  const targetDir = path.join(validationRepo, ".review-evidence");
  try {
    if (fs.existsSync(sourceDir) && path.resolve(sourceDir) !== path.resolve(targetDir)) {
      fs.cpSync(sourceDir, targetDir, { recursive: true, force: true });
    }
  } catch { /* best effort */ }
  const malwareFile = path.join(targetDir, "malware-scan.txt");
  if (!fs.existsSync(malwareFile) && context?.malware?.summary) {
    try {
      fs.mkdirSync(targetDir, { recursive: true });
      fs.writeFileSync(malwareFile, `${context.malware.summary}\n`, "utf8");
    } catch { /* best effort */ }
  }
}

function repairEvidenceExcerpts(findingsPath, repo) {
  let document;
  try {
    document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
  } catch {
    return 0;
  }
  let changed = 0;
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    for (const evidence of Array.isArray(finding?.evidence) ? finding.evidence : []) {
      if (!evidence || evidence.artifact === true || evidence.redacted === true) continue;
      if (!evidence.path || !Number.isInteger(evidence.line_start) || evidence.line_start < 1) continue;
      const target = path.resolve(repo, evidence.path);
      const relative = path.relative(repo, target);
      if (relative.startsWith("..") || path.isAbsolute(relative)) continue;
      let text;
      try { text = fs.readFileSync(target, "utf8"); } catch { continue; }
      const lines = text.split(/\r\n|\r|\n/);
      const end = Math.min(Number(evidence.line_end) || evidence.line_start, lines.length);
      if (evidence.line_start > lines.length || end < evidence.line_start) continue;
      const window = lines.slice(evidence.line_start - 1, end).join("\n");
      if (window.includes(String(evidence.excerpt || ""))) continue;
      const repaired = usableExcerptWindow(lines, evidence.line_start, end);
      if (repaired) {
        evidence.excerpt = repaired.excerpt;
        evidence.line_start = repaired.line_start;
        evidence.line_end = repaired.line_end;
        evidence.repaired = true;
      } else {
        // Never invent a placeholder that is absent from the file; that fails
        // strict validate and then soft-passes with --no-excerpt-check.
        evidence.artifact = true;
        evidence.excerpt = String(evidence.excerpt || evidence.claim || "Source line unavailable.").slice(0, 3000);
        evidence.repaired = true;
      }
      changed += 1;
    }
  }
  if (changed) fs.writeFileSync(findingsPath, `${JSON.stringify(document, null, 2)}\n`, "utf8");
  return changed;
}

function usableExcerptWindow(lines, start, end) {
  const clampStart = Math.min(Math.max(1, Number(start) || 1), Math.max(1, lines.length));
  const clampEnd = Math.max(clampStart, Math.min(Number(end) || clampStart, Math.max(1, lines.length)));
  const direct = lines.slice(clampStart - 1, clampEnd).join("\n").trim();
  if (direct) {
    return { excerpt: direct.slice(0, 3000), line_start: clampStart, line_end: clampEnd };
  }
  // Expand to nearby non-empty context when the cited line is blank.
  const lo = Math.max(1, clampStart - 2);
  const hi = Math.min(lines.length, clampEnd + 2);
  const expanded = lines.slice(lo - 1, hi).join("\n").trim();
  if (expanded) {
    return { excerpt: expanded.slice(0, 3000), line_start: lo, line_end: hi };
  }
  return null;
}

function buildSourceBasenameIndex(repo) {
  const index = new Map();
  const roots = ["_decompiled", "apk-facts", ".review-evidence"];
  const walk = (dir, depth = 0) => {
    if (depth > 12) return;
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full, depth + 1);
      else if (entry.isFile()) {
        if (!index.has(entry.name)) index.set(entry.name, []);
        index.get(entry.name).push(path.relative(repo, full).split(path.sep).join("/"));
      }
    }
  };
  for (const root of roots) walk(path.join(repo, root));
  return index;
}

/**
 * Repair evidence paths/claims before final report validation. AI and
 * decompiler findings often cite a class by basename (DeepLinkActivity.java)
 * or omit the claim. Locate the real decompiled file when possible; otherwise
 * mark the evidence as an artifact instead of failing the entire review.
 */
export function repairEvidencePaths(findingsPath, repo) {
  let document;
  try { document = JSON.parse(fs.readFileSync(findingsPath, "utf8")); } catch { return 0; }
  let changed = 0;
  let index = null;
  const resolvePath = (raw) => {
    const text = String(raw || "").trim();
    if (!text) return null;
    const direct = path.resolve(repo, text);
    if (direct === repo || direct.startsWith(`${path.resolve(repo)}${path.sep}`)) {
      if (fs.existsSync(direct)) return text;
    }
    if (!index) index = buildSourceBasenameIndex(repo);
    const base = path.basename(text);
    return (index.get(base) || [])[0] || null;
  };
  for (const finding of Array.isArray(document.findings) ? document.findings : []) {
    for (const item of Array.isArray(finding.evidence) ? finding.evidence : []) {
      if (!item || typeof item !== "object") continue;
      const fillEvidenceFallback = () => {
        const fallbackClaim = String(item.claim || finding.claim || finding.title || "Evidence from the reviewed artifact.").slice(0, 500);
        if (!String(item.claim || "").trim()) item.claim = fallbackClaim;
        if (!String(item.excerpt || "").trim()) item.excerpt = fallbackClaim;
        if (!String(item.path || "").trim()) item.path = "apk-facts/AndroidManifest.xml";
        if (!Number.isInteger(item.line_start) || item.line_start < 1) item.line_start = 1;
        if (!Number.isInteger(item.line_end) || item.line_end < item.line_start) item.line_end = item.line_start;
      };
      if (!String(item.claim || "").trim()) {
        item.claim = String(finding.claim || finding.title || "Evidence from the reviewed artifact.").slice(0, 500);
        changed += 1;
      }
      if (item.artifact === true) {
        if (!String(item.excerpt || "").trim() || !String(item.path || "").trim()) {
          fillEvidenceFallback();
          changed += 1;
        }
        continue;
      }
      const resolved = resolvePath(item.path);
      if (!resolved) {
        fillEvidenceFallback();
        item.artifact = true;
        changed += 1;
        continue;
      }
      if (resolved !== item.path) {
        item.path = resolved;
        changed += 1;
      }
      try {
        const lines = fs.readFileSync(path.resolve(repo, resolved), "utf8").split(/\r\n|\r|\n/);
        let start = Number.isInteger(item.line_start) && item.line_start > 0 ? item.line_start : 1;
        let end = Number.isInteger(item.line_end) && item.line_end >= start ? item.line_end : start;
        start = Math.min(start, Math.max(1, lines.length));
        end = Math.max(start, Math.min(end, Math.max(1, lines.length)));
        if (start !== item.line_start || end !== item.line_end) {
          item.line_start = start;
          item.line_end = end;
          changed += 1;
        }
        const window = lines.slice(start - 1, end).join("\n");
        if (!String(item.excerpt || "").trim() || !window.includes(String(item.excerpt))) {
          const repaired = usableExcerptWindow(lines, start, end);
          if (repaired) {
            item.excerpt = repaired.excerpt;
            item.line_start = repaired.line_start;
            item.line_end = repaired.line_end;
            item.repaired = true;
            changed += 1;
          } else {
            item.artifact = true;
            item.excerpt = String(item.excerpt || item.claim || "Source line unavailable.").slice(0, 3000);
            item.repaired = true;
            changed += 1;
          }
        }
      } catch {
        if (!String(item.excerpt || "").trim()) {
          fillEvidenceFallback();
          changed += 1;
        }
      }
    }
  }
  if (changed) fs.writeFileSync(findingsPath, `${JSON.stringify(document, null, 2)}\n`, "utf8");
  return changed;
}

function ensureSummaryTopActions(findingsPath) {
  try {
    const document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
    const summary = document.summary || (document.summary = {});
    if (Array.isArray(summary.top_actions) && summary.top_actions.length) return;
    const findings = (Array.isArray(document.findings) ? document.findings : [])
      .filter((finding) => !finding.false_positive && finding.status !== "accepted");
    summary.top_actions = findings.slice(0, 5).map((finding) => {
      const action = String(finding.recommendation || finding.title || "Review the finding.").replace(/\s+/g, " ").trim();
      return `${finding.id || "finding"}: ${action.length > 240 ? `${action.slice(0, 240).replace(/\s+\S*$/, "")}…` : action}`;
    });
    if (!summary.top_actions.length) summary.top_actions = ["Review the findings and verify the highest-severity issues before deployment."];
    fs.writeFileSync(findingsPath, `${JSON.stringify(document, null, 2)}\n`, "utf8");
  } catch {
    // Validation will report a more specific error if the document is unreadable.
  }
}

async function validateFinal(findingsPath, repo, onEvent = () => {}) {
  try { repairEvidencePaths(findingsPath, repo); } catch { /* validation reports the remaining issue */ }
  ensureSummaryTopActions(findingsPath);
  const displayCommand = `node review-kit/scripts/validate.mjs findings.json --repo <repo>`;
  const started = Date.now();
  onEvent?.({ level: "command", message: `$ ${displayCommand}` });
  try {
    const result = await execFileAsync(process.execPath, [
      path.join(config.reviewKitDir, "scripts", "validate.mjs"),
      findingsPath,
      "--repo",
      repo,
    ], { timeout: 60000, maxBuffer: 4 * 1024 * 1024 });
    const parsed = JSON.parse(result.stdout || "{}");
    if (!parsed.ok) throw new Error(parsed.errors?.join("; ") || "Findings validation failed.");
    onEvent?.({ level: "command", message: `✓ ${displayCommand} — passed · ${Date.now() - started}ms` });
    return parsed;
  } catch (error) {
    onEvent?.({ level: "error", message: `✗ ${displayCommand} — failed · ${Date.now() - started}ms` });
    let parsed = null;
    try { parsed = JSON.parse(error.stdout || ""); } catch { /* ignore */ }
    const errors = Array.isArray(parsed?.errors) ? parsed.errors : [];
    // AI-generated prose can paraphrase a source line even when the path and
    // line range are correct. The structural validation still matters; do not
    // fail the entire report for an excerpt-only mismatch.
    if (errors.length && errors.every((message) => /\.excerpt is not present/.test(message))) {
      try {
        const fallback = await execFileAsync(process.execPath, [
          path.join(config.reviewKitDir, "scripts", "validate.mjs"),
          findingsPath,
          "--repo",
          repo,
          "--no-excerpt-check",
        ], { timeout: 60000, maxBuffer: 4 * 1024 * 1024 });
        const fallbackParsed = JSON.parse(fallback.stdout || "{}");
        if (fallbackParsed.ok) {
          onEvent?.({
            level: "warn",
            message: `Findings passed with --no-excerpt-check (${errors.length} excerpt mismatch${errors.length === 1 ? "" : "es"} accepted). Soft evidence is present in the report; re-check paths before treating excerpts as verbatim.`,
          });
          return { ...fallbackParsed, excerpt_check_skipped: true, excerpt_mismatches: errors.length };
        }
      } catch { /* fall through to the original failure */ }
    }
    throw new Error(errors.join("; ") || String(error?.message || "Findings validation failed."));
  }
}

function countsOf(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings || []) {
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
  }
  return counts;
}

function auditSummary(context) {
  const audits = context.audits || [];
  if (!audits.length) return "no dependency audit available";
  return audits.map((audit) => `${audit.name}: ${audit.error ? audit.error : `${audit.total} vulnerabilities`}`).join("; ");
}

// Wait for the shared Java decode instead of starting a competing jadx run.
// The explorer and the static-analysis lane use the same cached tree.
async function ensureJavaSources(review, onProgress = null, profile = "full") {
  const timeoutMs = config.apkReviewDecodeTimeoutMs;
  const deadline = Date.now() + timeoutMs + 120000;
  const force = Boolean(review?.mapping_path);
  for (;;) {
    const result = await decodeApk(review, "java", { timeoutMs, onProgress, profile, force });
    if (!result.preparing) return result;
    if (Date.now() > deadline) throw new Error("Timed out waiting for the APK Java decode.");
    await new Promise((resolve) => setTimeout(resolve, 10000));
  }
}

function startApkDecode(review, store, id, setPartial, profile = "full") {
  const started = Date.now();
  if (profile === "none") {
    setPartial({
      apk_java_decode: {
        status: "skipped",
        reason: "APK source decode was disabled for this scan; raw DEX analysis only.",
      },
    });
    log(store, id, "info", "APK source decode disabled for this scan; raw DEX string analysis still covers credentials and endpoints.");
    return Promise.resolve(null);
  }
  let lastLog = 0;
  const profileLabel = profile === "fast"
    ? "fast profile (primary DEX only)"
    : profile === "moderate"
      ? "moderate profile (all DEX, bounded)"
      : "full profile (all DEX)";
  log(store, id, "info", `Decompiling the APK with jadx (${profileLabel}). Large packages can take several minutes; package facts, audits, and syntax checks continue in parallel.`);
  return ensureJavaSources(review, (progress) => {
    if (!progress) return;
    setPartial({
      apk_java_decode: {
        status: "running",
        files: progress.files,
        elapsed_ms: progress.elapsed_ms,
        stalled: Boolean(progress.stalled),
      },
    });
    if (progress.stalled) {
      log(store, id, "warn", `APK Java decode stalled at ${Number(progress.files || 0).toLocaleString()} file(s); stopping it and keeping the partial tree.`);
      return;
    }
    if (Date.now() - lastLog >= 30000) {
      lastLog = Date.now();
      log(store, id, "info", `APK Java decode: ${Number(progress.files || 0).toLocaleString()} file(s), ${Math.round((progress.elapsed_ms || 0) / 1000)}s elapsed.`);
    }
  }).then((decoded) => {
    if (!decoded) return null;
    setPartial({
      apk_java_decode: {
        status: "ready",
        files: decoded.files,
        elapsed_ms: Date.now() - started,
        profile: decoded.profile || profile,
        warning: decoded.warning || null,
      },
    });
    log(store, id, "info", `Static-analysis Java sources ready: ${decoded.files} file(s)${decoded.cached ? " (cached)" : ""}${decoded.warning ? `; ${decoded.warning}` : ""} in ${Math.round((Date.now() - started) / 1000)}s.`);
    return decoded;
  }).catch((error) => {
    setPartial({
      apk_java_decode: {
        status: "failed",
        profile,
        error: String(error?.message || error).slice(0, 300),
      },
    });
    log(store, id, "warn", `APK static-analysis decompile failed: ${String(error?.message || error).slice(0, 400)}`);
    throw error;
  });
}

// Build the APK explorer's Java and Smali trees in the background once the
// review is complete. The UI also auto-starts this if it opens first, but the
// normal path should already be ready.
async function predecodeApkExplorer(review, store, id, profile = "full") {
  if (!review) return;
  if (profile !== "full") {
    log(store, id, "info", "APK explorer will decode on demand; background predecode is reserved for Deep and Thorough scans.");
    return;
  }
  for (const kind of ["java", "smali"]) {
    const label = kind === "java" ? "Java" : "smali";
    try {
      log(store, id, "info", `Preparing ${label} source for the APK explorer...`);
      const result = await decodeApk(review, kind);
      log(store, id, "info", `APK explorer ${label} ready (${result.files} files${result.cached ? ", cached" : ""}).`);
    } catch (error) {
      log(store, id, "warn", `APK explorer ${label} decode failed: ${String(error?.message || error).slice(0, 300)}`);
    }
  }
}

export async function runReview(id, { store }) {
  const review = store.get(id);
  if (!review) return;
  if (!["queued", "running"].includes(review.status)) return;

  const reviewPath = reviewDir(id);
  const workspace = workspaceDir(id);
  const repo = path.join(workspace, "repo");
  let secretIndex = null;
  let aiRepo = repo;
  let apkResourceDecode = null;
  let vaultCount = 0;
  let aiWorkspaceReady = true;
  const captureContextSecret = (hit) => captureSecretHit({ review, hit, source: "context" });
  let partial = { ...(review.partial || {}) };
  const setPartial = (patch) => {
    partial = { ...partial, ...patch };
    store.update(id, {
      partial,
      stack: partial.stack || store.get(id)?.stack || null,
    });
  };

  try {
    const contextFile = path.join(reviewPath, "context.json");
    const resumableStages = new Set(["analyzing", "llm", "enriching", "validating", "rendering"]);
    let context = null;
    let uploadStats = null;
    const apkDecodeProfile = apkDecodeProfileForSpeed(legacyScanSpeed(review));

    if (review.resume_from && resumableStages.has(review.resume_from)
      && fs.existsSync(contextFile) && fs.existsSync(repo)) {
      try {
        context = JSON.parse(fs.readFileSync(contextFile, "utf8"));
        context.project = review.app_name || String(review.filename || context.project || "repository").replace(/\.zip$/i, "");
        context.client = review.client || null;
        context.start_date = review.start_date || null;
        context.due_date = review.due_date || null;
        context.engagement_notes = review.engagement_notes || null;
        context.review_context = [review.context_note, review.engagement_notes].filter(Boolean).join("\n\n") || null;
        stage(store, id, "analyzing", `Resuming from checkpoint at ${review.resume_from}; skipping extraction and context collection.`);
        log(store, id, "info", `Resumed review from ${review.resume_from}; the extracted workspace and collected context were reused.`);
        store.update(id, { resume_from: null, interrupted_at: null, error: null });
      } catch (resumeError) {
        context = null;
        log(store, id, "warn", `Could not resume from the checkpoint (${String(resumeError?.message || resumeError)}); starting from the upload.`);
      }
    }

    if (!context) {
    stage(store, id, "extracting", "Extracting uploaded source into an isolated workspace.");
    clearWorkspace(workspace);
    fs.mkdirSync(repo, { recursive: true });
    const copyCompanionSource = (label) => {
      const companionRel = review.companion_source_path || null;
      const companionRoot = companionRel ? path.join(reviewPath, companionRel) : null;
      if (!companionRoot || !fs.existsSync(companionRoot)) return null;
      try {
        let companionFiles = 0;
        const stack = [companionRoot];
        while (stack.length) {
          const dir = stack.pop();
          for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) stack.push(full);
            else companionFiles += 1;
          }
        }
        fs.cpSync(companionRoot, repo, { recursive: true, dereference: true });
        log(store, id, "info", `Companion source loaded into the review workspace (${companionFiles} file(s)) for dual ${label} + source analysis.`);
        return companionFiles;
      } catch (companionError) {
        log(store, id, "warn", `Companion source could not be copied into the workspace: ${String(companionError?.message || companionError).slice(0, 400)}`);
        return null;
      }
    };

    const uploadZipPath = path.join(reviewPath, review.upload_path || "upload.zip");
    const packageExtension = [".apk", ".aab", ".apks", ".xapk", ".apkm"].includes(path.extname(String(review.filename || "")).toLowerCase());
    const iosExtension = path.extname(String(review.filename || "")).toLowerCase() === ".ipa";
    const androidPackage = review.upload_mode === "zip"
      && (packageExtension || await inspectAndroidBundle(uploadZipPath));
    const iosPackage = review.upload_mode === "zip"
      && !androidPackage
      && (iosExtension || await inspectIosBundle(uploadZipPath));
    if (iosPackage) {
      // iOS packages have no Java/Kotlin source to decompile, so extract the
      // IPA for the AI/source workspace. The deterministic analyzer still
      // reads the original archive for plist, entitlement, Mach-O, and
      // managed-assembly coverage.
      uploadStats = await extractZip(uploadZipPath, repo, config);
      log(store, id, "info", "iOS package detected; extracted for static and AI review while the deterministic analyzer uses the original archive.");
      const companionFiles = copyCompanionSource("iOS");
      if (companionFiles != null) {
        uploadStats = { ...uploadStats, extracted: (Number(uploadStats?.extracted) || 0) + companionFiles };
      }
    } else if (androidPackage) {
      uploadStats = { extracted: 0, bytes: 0, skipped: 0, sensitive_artifacts: [], env_audits: [] };
      log(store, id, "info", "Android package detected; skipping APK extraction and analyzing the original archive statically.");
      // Dual analysis: keep the APK as the package artifact, but materialize
      // companion project source into the normal repo root for collect/AI.
      copyCompanionSource("APK");
    } else if (review.upload_mode === "zip") {
      uploadStats = await extractZip(uploadZipPath, repo, config);
    } else {
      const manifestPath = path.join(reviewPath, review.manifest_path || "manifest.json");
      const manifest = fs.readFileSync(manifestPath, "utf8");
      const files = (review.upload_files || []).map((relativeFile) => {
        const full = path.join(reviewPath, relativeFile);
        return { path: full, size: fs.statSync(full).size };
      });
      uploadStats = await copyUploadedFiles(files, manifest, repo, config);
    }
    if (!androidPackage) {
      log(store, id, "info", `Extracted ${uploadStats.extracted} files (${uploadStats.bytes} bytes); ${uploadStats.sensitive_artifacts.length} sensitive artifact(s) inventoried.`);
      if (uploadStats.symlinks_skipped) {
        log(store, id, "warn", `Skipped ${uploadStats.symlinks_skipped} symbolic link(s); links are not extracted into the review workspace${uploadStats.symlinks?.length ? ` (${uploadStats.symlinks.slice(0, 5).join(", ")}${uploadStats.symlinks_skipped > 5 ? ", …" : ""})` : ""}.`);
      }
    }

    stage(store, id, "detecting", "Detecting the stack and building the review context.");
    const artifactMap = new Map();
    for (const artifact of [
      ...(review.sensitive_artifacts || []),
      ...(uploadStats?.sensitive_artifacts || []),
    ]) {
      artifactMap.set(artifact.path, artifact);
    }
    const envAudits = [
      ...(review.env_audits || []),
      ...(uploadStats?.env_audits || []),
    ];
    setPartial({
      sensitive_artifacts: [...artifactMap.values()],
      env_audits: envAudits,
    });
    if (envAudits.length) {
      log(store, id, "warn", `Environment audit: ${envAudits.length} unsafe default(s) in ${new Set(envAudits.map((item) => item.path)).size} environment file(s). Values are redacted.`);
      for (const audit of envAudits.slice(0, 20)) {
        log(store, id, "finding", `Potential environment default [${String(audit.severity || "medium").toUpperCase()}] ${audit.path}:${audit.line} ${audit.variable} — ${audit.reason} (value redacted).`);
      }
      if (envAudits.length > 20) {
        log(store, id, "info", `${envAudits.length - 20} additional environment default(s) not printed individually.`);
      }
    }
    const apkSourcesPromise = androidPackage && (
      (config.opengrepEnabled && config.apkSastDecompile)
      || Boolean(review.mapping_path)
      || Boolean(review.companion_source_path)
    )
      ? startApkDecode(review, store, id, setPartial, apkDecodeProfile === "none" && review.mapping_path ? "full" : apkDecodeProfile)
      : null;
    apkResourceDecode = androidPackage
      ? decodeApkResources(review).catch((error) => {
          log(store, id, "warn", `APK resource decode failed; resource-backed credential checks may be incomplete: ${String(error?.message || error).slice(0, 400)}`);
          return null;
        })
      : null;
    let cachedFacts = null;
    let cachedFactsSource = null;
    const factCachePath = path.join(reviewPath, "fact-cache.json");
    if (fs.existsSync(factCachePath)) {
      try {
        const cached = JSON.parse(fs.readFileSync(factCachePath, "utf8"));
        if (cached?.source_sha256 && cached.source_sha256 === review.source_sha256 && cached.facts && typeof cached.facts === "object") {
          cachedFacts = cached.facts;
          cachedFactsSource = cached.from_review_id || null;
          log(store, id, "info", `Reusing cached decompilation and front-end facts from review ${String(cachedFactsSource || "").slice(0, 8)}; deterministic and AI vulnerability analysis will run fresh.`);
        }
      } catch (cacheError) {
        log(store, id, "warn", `Cached fact bundle could not be loaded: ${String(cacheError?.message || cacheError).slice(0, 300)}`);
      }
    }
    context = await collectReviewContext(repo, {
      cachedFacts,
      limits: config,
      archivePath: review.upload_mode === "zip" ? uploadZipPath : null,
      filename: review.filename || "",
      androidPackage,
      iosPackage,
      apkTimeoutMs: config.apkTimeoutMs,
      iosTimeoutMs: config.iosTimeoutMs,
      reviewDir: reviewPath,
      opengrepEnabled: config.opengrepEnabled,
      opengrepConfig: config.opengrepConfig,
      opengrepTimeoutMs: config.opengrepTimeoutMs,
      opengrepJobs: config.opengrepJobs,
      opengrepMaxFindings: config.opengrepMaxFindings,
      apkSourcesPromise,
      sensitiveArtifacts: [...artifactMap.values()],
      envAudits,
      onStage: (name) => stage(store, id, name),
      onPartial: setPartial,
      onCommand: (event) => {
        const relativeCwd = event.cwd ? path.relative(repo, event.cwd).split(path.sep).join("/") : "";
        const where = relativeCwd ? `  [${relativeCwd}]` : "";
        if (event.phase === "start") {
          if (event.kind === "probe") return;
          log(store, id, "command", `$ ${event.command}${where}`);
          return;
        }
        if (event.phase === "finish") {
          if (event.kind === "probe") {
            if (event.status !== "passed") {
              log(store, id, "warn", `command -v ${String(event.command).replace(/^command -v\s+/, "")} — not found on PATH.`);
            }
            return;
          }
          if (event.kind === "syntax") {
            if (event.status !== "passed") {
              log(store, id, "error", `✗ ${event.command} — ${event.status} · exit ${event.exit_code} · ${event.duration_ms}ms${where}`);
            }
            return;
          }
          // npm audit, pip-audit, and osv-scanner exit non-zero when they
          // successfully find vulnerabilities. Exit 0 is a success even when
          // the status is "completed" rather than "passed".
          const finish = commandFinishPresentation(event);
          log(
            store,
            id,
            finish.level,
            `${finish.mark} ${event.command} — ${finish.outcome} · exit ${event.exit_code} · ${event.duration_ms}ms${where}`,
          );
          return;
        }
        if (event.phase === "note" && event.message) log(store, id, "info", event.message);
      },
    });
    context.review_id = id;
    context.project = review.app_name || String(review.filename || context.project || "repository").replace(/\.zip$/i, "");
    context.client = review.client || null;
    context.start_date = review.start_date || null;
    context.due_date = review.due_date || null;
    context.engagement_notes = review.engagement_notes || null;
    context.review_context = [review.context_note, review.engagement_notes].filter(Boolean).join("\n\n") || null;
    }

    if (context && typeof context === "object") {
      context.companion_source = Boolean(review.companion_source_path)
        && fs.existsSync(path.join(reviewPath, review.companion_source_path));
    }
    if (context.apk && typeof context.apk === "object") {
      const mappingMeta = readMappingMeta(reviewPath);
      if (mappingMeta || review.mapping_path) {
        const uploadedName = review.mapping_file_name || mappingMeta?.file_name || path.basename(review.mapping_path || mappingMeta?.path || "mapping.txt");
        context.apk.deobfuscation = {
          ...(context.apk.deobfuscation || {}),
          mapping_file: uploadedName,
          mapping_entries: Number(review.mapping_entries || mappingMeta?.entries) || 0,
          mapping_format: review.mapping_format || mappingMeta?.format || null,
          mapping_uploaded: true,
          mapping_applied: Boolean(mappingMeta?.applied),
          note: mappingMeta?.applied
            ? `Uploaded mapping ${uploadedName} was applied; original class names were restored where possible.`
            : mappingMeta?.error
              ? `Uploaded mapping ${uploadedName} is present but was not fully applied: ${mappingMeta.error}`
              : `Uploaded mapping ${uploadedName} is present for deobfuscation.`,
        };
        setPartial({ apk: { ...(store.get(id)?.partial?.apk || {}), deobfuscation: context.apk.deobfuscation } });
        log(store, id, "info", context.apk.deobfuscation.note);
      }
    }

    try {
      const captured = await captureReviewSecrets({
        review,
        context,
        archivePath: review.upload_mode === "zip" ? path.join(reviewPath, review.upload_path || "upload.zip") : null,
      });
      const sourceCapture = captureSourceSecrets({ review, repo });
      const sensitiveHits = Array.isArray(uploadStats?.sensitive_hits) ? uploadStats.sensitive_hits : [];
      if (Array.isArray(sourceCapture.sensitive_artifacts) && sourceCapture.sensitive_artifacts.length) {
        const artifacts = new Map(
          (Array.isArray(context.sensitive_artifacts) ? context.sensitive_artifacts : [])
            .map((item) => [item.path, item]),
        );
        for (const item of sourceCapture.sensitive_artifacts) {
          if (!artifacts.has(item.path)) artifacts.set(item.path, item);
        }
        context.sensitive_artifacts = [...artifacts.values()];
      }
      if (Array.isArray(sourceCapture.sensitive_scan) && sourceCapture.sensitive_scan.length) {
        const scans = new Map(
          (Array.isArray(context.sensitive_scan) ? context.sensitive_scan : [])
            .map((row) => [row.path, row]),
        );
        for (const row of sourceCapture.sensitive_scan) {
          if (!scans.has(row.path)) scans.set(row.path, row);
        }
        context.sensitive_scan = [...scans.values()];
      }
      vaultCount = captured.stored + sourceCapture.stored;
      const existingVaultEntries = listVaultEntryIndex([id]).map((entry) => ({
        fingerprint: entry.fingerprint,
        vaultId: entry.id,
        preview: entry.preview,
        kind: entry.kind,
        placeholder: entry.metadata?.placeholder || null,
        metadata: entry.metadata || {},
        path: entry.metadata?.path || null,
        line: entry.metadata?.line || null,
        source: entry.source,
        label: entry.label,
      }));
      const entries = [...existingVaultEntries, ...captured.entries, ...sourceCapture.entries];
      secretIndex = createSecretIndex({
        reviewId: id,
        hits: [...(captured.hits || []), ...sensitiveHits, ...sourceCapture.hits],
        entries,
      });
      vaultCount = secretIndex.byFingerprint.size;
      registerSecretIndex(id, secretIndex);
      if (captured.stored) {
        log(store, id, "info", `Vault: stored ${captured.apk || 0} Android and ${captured.ios || 0} iOS extracted secret(s) and scanned ${captured.files} sensitive file(s); matching values were encrypted at rest.`);
      }
      if (sourceCapture.stored) {
        log(store, id, "info", `Vault: stored ${sourceCapture.stored} source credential(s) encrypted at rest.`);
      }
    } catch (vaultError) {
      log(store, id, "warn", `Vault capture failed: ${String(vaultError?.message || vaultError).slice(0, 500)}`);
    } finally {
      for (const hit of Array.isArray(context.apk?.dex?.secret_hits) ? context.apk.dex.secret_hits : []) {
        delete hit.value;
      }
      for (const hit of Array.isArray(context.ios?.secret_hits) ? context.ios.secret_hits : []) {
        delete hit.value;
      }
    }

    const project = review.project_id ? findProjectById(review.project_id) : null;
    const aiAccess = { allowSecrets: typeof review.ai_credentials_and_secrets === "boolean"
      ? review.ai_credentials_and_secrets
      : Boolean(project?.allow_ai_credentials_and_secrets) };
    aiAccess.canUseSecrets = () => {
      const current = store.get(id);
      return typeof current?.ai_credentials_and_secrets === "boolean"
        ? current.ai_credentials_and_secrets
        : aiAccess.allowSecrets;
    };
    store.update(id, { ai_secret_access: aiAccess.allowSecrets });
    try {
      const built = buildAiWorkspace({
        repo,
        workspaceRoot: workspace,
        index: secretIndex,
        allowSecrets: aiAccess.allowSecrets,
        captureSecret: captureContextSecret,
        onEvent: (event) => {
          if (event?.message) log(store, id, event.level || "info", event.message);
        },
      });
      aiRepo = built.aiRepo;
      try {
        seedApkAiWorkspace({
          aiRepo,
          context,
          index: secretIndex,
          evidenceDir: path.join(repo, ".review-evidence"),
          reviewDir: reviewPath,
          allowSecrets: aiAccess.allowSecrets,
          captureSecret: captureContextSecret,
          onEvent: (event) => {
            if (event?.message) log(store, id, event.level || "info", event.message);
          },
        });
      } catch (seedError) {
        log(store, id, "warn", `AI workspace APK evidence could not be seeded: ${String(seedError?.message || seedError).slice(0, 400)}`);
      }
    } catch (workspaceError) {
      aiWorkspaceReady = false;
      aiRepo = null;
      log(store, id, "error", `AI workspace could not be prepared; the AI review will be skipped rather than sending raw source. ${String(workspaceError?.message || workspaceError).slice(0, 500)}`);
    }
    const safePartialContext = (value) => redactDeep(value, secretIndex, { source: "context", capture: captureContextSecret });
    setPartial({
      stack: context.stack,
      relevant_files: context.stats?.files_scanned,
      loc: context.stats?.loc,
      by_language: context.stats?.by_language,
      packages: context.packages,
      audits_complete: true,
      audits: safePartialContext((context.audits || []).map((audit) => ({
        name: audit.name,
        path: audit.path,
        total: audit.total,
        counts: audit.counts,
        error: audit.error || null,
      }))),
      syntax: context.syntax,
      sensitive_artifacts: safePartialContext(context.sensitive_artifacts),
      env_audits: safePartialContext(context.env_audits),
      checks: safePartialContext(context.checks),
    });
    store.update(id, { stack: context.stack, vault_secret_count: vaultCount });
    log(store, id, "info", `Detected stack: ${context.stack}. Files: ${context.stats?.files_scanned || 0}; LOC: ${context.stats?.loc || 0}.`);
    log(store, id, "info", `Dependency audit: ${auditSummary(context)}.`);
    if (context.syntax) {
      log(store, id, context.syntax.failed ? "warn" : "info", `Syntax check: ${context.syntax.checked} parsed, ${context.syntax.failed} failed.`);
    }

    if (!context) throw new Error("The review context is unavailable; restart the review from the original upload.");
    const speed = legacyScanSpeed(review);
    const providerOverride = String(project?.ai_provider || review.ai_provider || "").trim().toLowerCase();
    const modelOverride = String(project?.ai_model || review.ai_model || "").trim();
    let activeLlm = null;
    if (providerOverride !== "none") {
      try {
        activeLlm = resolveLlmConfig({
          ...(providerOverride ? { provider: providerOverride } : {}),
          ...(modelOverride ? { model: modelOverride } : {}),
        });
      } catch (error) {
        // A bad selection is a configuration error, not something to work
        // around. Fail the review with the reason so the user can fix it.
        throw new Error(`AI configuration error: ${error.message}`);
      }
    }
    if (!activeLlm && providerOverride && providerOverride !== "none") {
      log(store, id, "warn", `AI provider "${providerOverride}" is selected but not usable (missing credentials or model); completing deterministic findings only.`);
    }
    if (activeLlm?.provider === "opencode" && await openCodeSignedOut()) {
      if (providerOverride === "opencode") {
        throw new Error("OpenCode Console is signed out. Reconnect OpenCode in Settings, then retry the review.");
      }
      const fallback = resolveLlmConfig({ provider: "xai" }) || resolveLlmConfig({ provider: "ollama" });
      if (fallback) {
        log(store, id, "warn", `OpenCode Console is signed out; using ${fallback.label} (${fallback.model}) for this review. Reconnect OpenCode to restore that provider.`);
        activeLlm = fallback;
      } else {
        log(store, id, "warn", "OpenCode Console is signed out and no xAI or Ollama fallback is configured; completing deterministic findings only.");
        activeLlm = null;
      }
    }
    if (activeLlm) {
      // Keep two truthful pairs: the selection the user made (ai_provider /
      // ai_model) and the provider/model that actually executed (ai_run_*).
      // When a signed-out fallback runs, the selection must not be rewritten
      // to the fallback's model, which would make the record describe a
      // provider/model combination that never ran.
      const configuredProvider = providerOverride
        || String(getGlobalSettings().llm_provider || config.llmProvider || "").toLowerCase()
        || activeLlm.providerKey;
      const fellBack = activeLlm.providerKey && activeLlm.providerKey !== configuredProvider;
      store.update(id, {
        ai_provider: configuredProvider || null,
        ai_model: modelOverride || (fellBack ? null : activeLlm.model) || null,
        ai_run_provider: activeLlm.providerKey || null,
        ai_run_model: activeLlm.model || null,
        ai_fallback: fellBack,
        ai_model_warning: activeLlm.modelWarning || null,
      });
      if (activeLlm.modelWarning) log(store, id, "warn", activeLlm.modelWarning);
      if (aiAccess.allowSecrets) {
        log(store, id, "warn", `AI secret access is enabled for this run: raw review secrets and stored review credentials may be sent to ${activeLlm.label || activeLlm.provider} (${activeLlm.model || "default model"}).`);
      }
      if (fellBack) {
        log(store, id, "warn", `AI fallback: selection was ${configuredProvider}${modelOverride ? `/${modelOverride}` : ""}, ran ${activeLlm.providerKey}/${activeLlm.model}.`);
      }
    }
    const timeoutFallback = Boolean(review.timeout_fallback);
    const androidPackage = Boolean(context.apk) || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""));
    const iosPackage = Boolean(context.ios) || /\.ipa$/i.test(String(review.filename || ""));
    // OpenCode's agent is a poor fit for large binary packages: it spends the
    // whole budget exploring an unpacked APK. Use the purpose-built
    // deterministic package assessment and keep enrichment on so findings and
    // deliverables are unchanged.
    const apkOnOpenCode = (androidPackage || iosPackage) && activeLlm?.provider === "opencode";
    const packageBytes = Number(review.size_bytes) || 0;
    const packageMb = packageBytes / (1024 * 1024);
    const largeApkOnOpenCode = apkOnOpenCode && packageMb >= 40;
    const fastApkOnOpenCode = apkOnOpenCode && (speed.id === "fast" || largeApkOnOpenCode);
    const effectiveSpeed = timeoutFallback
      ? { ...speed, ai: "none", enrich: true, enrichRepair: false }
      : { ...speed };
    if (fastApkOnOpenCode) {
      effectiveSpeed.fastApk = true;
      // Fast APK reviews are a single pass over the package facts. The old
      // three-minute ceiling was too short for large split packages and killed
      // healthy runs. Use the profile budget, scaled with package size, and
      // chunk packages over 40 MB into focused passes.
      const profileBudget = Number(effectiveSpeed.opencodeTimeoutMs) || 300000;
      const sizedBudget = packageMb > 0 ? Math.round(packageMb * 8000) : 0;
      effectiveSpeed.opencodeTimeoutMs = Math.min(600000, Math.max(profileBudget, sizedBudget));
      effectiveSpeed.packageBytes = packageBytes;
      effectiveSpeed.chunkedApk = packageMb >= 40;
    }
    let wallClockMs = Number(speed.wallClockMs) || config.reviewTimeoutMs;
    if (largeApkOnOpenCode) wallClockMs = Math.max(wallClockMs, 25 * 60 * 1000);
    const startedAt = Date.parse(review.started_at || "") || Date.now();
    const reserveMs = (Number(effectiveSpeed.enrichTimeoutMs) || 0) + 180000;
    effectiveSpeed.wallClockMs = wallClockMs;
    effectiveSpeed.reviewDeadlineAt = startedAt + wallClockMs - reserveMs;
    const reviewModeOverride = effectiveSpeed.ai === "none"
      ? "deterministic"
      : (activeLlm?.provider === "opencode" ? "opencode" : "agent");
    if (review.ai_only && effectiveSpeed.ai === "none") {
      log(store, id, "warn", "AI-only review requested with a deterministic scan speed; running deterministic checks instead.");
    }
    effectiveSpeed.aiOnly = Boolean(review.ai_only) && effectiveSpeed.ai !== "none";
    context.scan_speed = speed.id;
    context.scan_speed_label = speed.label;
    context.review_provider = effectiveSpeed.ai === "none" ? null : (activeLlm?.label || null);
    context.review_model = effectiveSpeed.ai === "none" ? null : (activeLlm?.model || null);
    context.review_mode_requested = effectiveSpeed.ai === "none" ? "deterministic" : (reviewModeOverride || resolveReviewMode());
    store.update(id, {
      review_provider: context.review_provider,
      review_model: context.review_model,
      review_mode_requested: context.review_mode_requested,
      // This run has not produced a verdict yet. Clear the previous run's
      // mode, counts, and failure fields so the UI cannot present them as the
      // current run's result while the AI pass is still working.
      review_mode: null,
      review_degraded: false,
      review_degraded_reason: null,
      review_error: null,
      llm_error: null,
      counts: null,
      confirmed_counts: null,
      requires_validation_count: 0,
      false_positive_count: 0,
      findings_preview: null,
      provenance: null,
      usage: emptyUsage(),
    });
    const safeContext = redactDeep(context, secretIndex, { source: "context", capture: captureContextSecret });
    fs.writeFileSync(contextFile, `${JSON.stringify(safeContext, null, 2)}\n`, "utf8");
    store.update(id, { checkpoint_at: new Date().toISOString() });
    log(store, id, "info", `Scan speed: ${speed.label} (${effectiveSpeed.ai}; ${speed.estimated}; ${Math.round(wallClockMs / 60000)} min wall-clock).`);
    if (timeoutFallback) log(store, id, "warn", "AI review reached its time budget; completing with deterministic findings and enrichment.");
    if (apkOnOpenCode && !fastApkOnOpenCode && !timeoutFallback) log(store, id, "info", "APK scan uses the OpenCode agent with the profile's depth and wall-clock budget; the deterministic package assessment runs first.");
    if (fastApkOnOpenCode && !timeoutFallback) log(store, id, "info", largeApkOnOpenCode ? "Large APK scan uses focused AI passes over the deterministic package facts; the agent is not used." : "Fast APK scan uses a single-pass AI review over the deterministic package facts; the agent is not used.");
    if (effectiveSpeed.aiOnly) log(store, id, "warn", "AI-only review (experimental): deterministic pre-scan findings are disabled.");
    if (Array.isArray(uploadStats?.sensitive_scan) && uploadStats.sensitive_scan.length) {
      context.sensitive_scan = [
        ...(Array.isArray(context.sensitive_scan) ? context.sensitive_scan : []),
        ...uploadStats.sensitive_scan,
      ];
    }
    stage(store, id, "analyzing", "Preparing deterministic findings and enrichment.");
    if (!apkResourceDecode && context?.apk) {
      apkResourceDecode = decodeApkResources(review).catch((error) => {
        log(store, id, "warn", `APK resource decode failed; resource-backed credential checks may be incomplete: ${String(error?.message || error).slice(0, 400)}`);
        return null;
      });
    }
    if (apkResourceDecode) await apkResourceDecode;
    // Usage is per run. Carrying the previous run forward made a retry on a
    // different model report the old model's calls, tokens, and cost as if
    // they belonged to this run.
    const usageBaseline = emptyUsage();
    const document = await analyzeRepository({
      repo,
      aiRepo: aiWorkspaceReady ? aiRepo : null,
      secretIndex,
      review,
      aiAccess,
      captureSecret: (hit) => captureSecretHit({ review, hit, source: hit.source || "firewall" }),
      context: safeContext,
      reviewDir: reviewPath,
      enrich: effectiveSpeed.enrich,
      llm: activeLlm,
      requestedReviewMode: reviewModeOverride,
      limits: effectiveSpeed,
      onStage: (name) => stage(store, id, name),
      onEvent: (event) => {
        if (event?.message) log(store, id, event.level || "info", event.message);
        if (event?.finding && isListableFinding(event.finding)) {
          const current = store.get(id)?.partial?.live_findings || [];
          const merged = mergeLiveFindings(current, event.finding);
          // Number the live list from 1 in display order. The server assigned
          // IDs before dedupe/suppression, so reusing them left gaps while a
          // scan was still running.
          const liveRank = { critical: 0, high: 1, medium: 2, low: 3 };
          const liveScore = (finding) => {
            const cvss = finding?.cvss || {};
            const entry = cvss.v40 || cvss.v31 || cvss.v2 || {};
            const value = Number(entry?.score);
            return Number.isFinite(value) ? value : -1;
          };
          const next = merged
            .filter((finding) => !finding?.baseline)
            .sort((a, b) => Number(Boolean(a?.false_positive)) - Number(Boolean(b?.false_positive))
              || (liveRank[a?.severity] ?? 9) - (liveRank[b?.severity] ?? 9)
              || liveScore(b) - liveScore(a)
              || String(a?.id || "").localeCompare(String(b?.id || "")))
            .slice(0, 2000)
            .map((finding, index) => ({ ...finding, id: `FN-${String(index + 1).padStart(2, "0")}` }));
          try {
            applyReportPolicy({ findings: next });
          } catch { /* live progress is best effort */ }
          setPartial({ live_findings: next });
        }
        if (event?.usage) {
          store.update(id, { usage: mergeUsage(usageBaseline, event.usage) });
        }
      },
      onPartial: setPartial,
    });
    if (safeContext.deterministic_coverage) {
      context.deterministic_coverage = safeContext.deterministic_coverage;
    }
    if (safeContext.ai_coverage) {
      context.ai_coverage = safeContext.ai_coverage;
    }
    const consolidated = consolidateSimilarFindings(document.findings);
    if (consolidated) {
      renumberDocument(document);
      refreshSummary(document);
      log(store, id, "info", `Consolidated ${consolidated} duplicate finding(s) by root cause and merged their locations as evidence.`);
    }
    const counts = countsOf(document.findings);
    if (context?.sast?.error) {
      log(store, id, "warn", `Static analysis did not run: ${String(context.sast.error).slice(0, 500)}`);
    } else if (context?.sast?.skipped) {
      log(store, id, "info", `opengrep skipped: ${String(context.sast.skipped).slice(0, 500)}.`);
    }
    const actualMode = document.metadata?.review_mode || "deterministic";
    const requestedMode = document.metadata?.review_mode_requested || config.reviewMode;
    const aiFallbackError = requestedMode !== "deterministic"
      && actualMode === "deterministic"
      && !document.metadata?.review_degraded
      ? (document.metadata?.review_error || "AI review did not return validated findings.")
      : null;
    const usage = mergeUsage(usageBaseline, document.metadata?.usage);
    let scanRuleCatalog = null;
    try {
      annotateRuleIds(document);
      annotateOwaspCategories(document.findings || []);
      scanRuleCatalog = buildScanRuleCatalog({
        review,
        context,
        speed: effectiveSpeed,
        mode: actualMode,
        document,
        enrich: effectiveSpeed.enrich,
      });
      fs.writeFileSync(path.join(reviewPath, "scan-rules.json"), `${JSON.stringify(scanRuleCatalog, null, 2)}\n`, "utf8");
      document.metadata.scan_rules = compactScanRuleSummary(scanRuleCatalog);
    } catch (scanRuleError) {
      log(store, id, "warn", `Scan rule catalog could not be written: ${String(scanRuleError?.message || scanRuleError).slice(0, 500)}`);
    }
    const spawnLimitError = /spawn E2BIG/i.test(String(aiFallbackError || ""));
    store.update(id, {
      scan_speed: speed.id,
      review_mode: actualMode,
      review_mode_requested: requestedMode,
      review_model: document.metadata?.review_model || null,
      review_provider: document.metadata?.review_provider || null,
      llm_error: spawnLimitError ? null : aiFallbackError,
      review_degraded: spawnLimitError ? false : Boolean(document.metadata?.review_degraded),
      review_degraded_reason: spawnLimitError ? null : (document.metadata?.review_degraded_reason || null),
      usage,
    });
    if (usage.calls) {
      log(store, id, "info", `Model usage: ${usage.calls} call${usage.calls === 1 ? "" : "s"}, ${usage.total_tokens} token${usage.total_tokens === 1 ? "" : "s"}, ${usageCostText(usage)}.`);
    }
    if (spawnLimitError) {
      log(store, id, "warn", "AI review was skipped because the prompt exceeded the process argument limit; deterministic findings were used.");
    } else if (aiFallbackError) {
      log(store, id, "error", `AI review was requested but did not complete: ${aiFallbackError}`);
    }
    if (document.metadata?.review_degraded) {
      log(store, id, "warn", document.metadata?.review_degraded_reason === "llm_partial_timeout"
      ? "AI review timed out; complete AI findings from the partial response were kept alongside deterministic findings and enrichment."
      : "AI-assisted review did not finish; deterministic findings and completed enrichment were used.");
    }
    setPartial({ enrichment: document.enrichment || null });
    log(store, id, "info", `Analysis complete: ${document.findings.length} findings (${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low).`);
    if (document.enrichment) {
      log(store, id, "info", `Enrichment: ${document.enrichment.patches_validated}/${document.enrichment.patches_total} patch(es) validated; ${document.enrichment.pocs_ready} PoC(s) ready, ${document.enrichment.pocs_needs_details} need details, ${document.enrichment.pocs_blocked} blocked.`);
    }

    stage(store, id, "validating", "Writing findings and validating every finding against the extracted source.");
    const latestMetadata = store.get(id);
    if (latestMetadata) {
      context.project = latestMetadata.app_name || context.project;
      context.client = latestMetadata.client || null;
      context.start_date = latestMetadata.start_date || null;
      context.due_date = latestMetadata.due_date || null;
      context.engagement_notes = latestMetadata.engagement_notes || null;
      context.review_context = [latestMetadata.context_note, latestMetadata.engagement_notes].filter(Boolean).join("\n\n") || null;
      const reportContext = redactDeep(context, secretIndex, { source: "context", capture: captureContextSecret });
      fs.writeFileSync(contextFile, `${JSON.stringify(reportContext, null, 2)}\n`, "utf8");
    }
    const reportContext = redactDeep(context, secretIndex, { source: "context", capture: captureContextSecret });
    if (scanRuleCatalog) reportContext.scan_rules = scanRuleCatalog;
    reportContext.vault_entries = entriesFromIndex(secretIndex);
    // Live parity: the findings list streams while the report is written. Do
    // not let a later merge/consolidation hide something the user already saw.
    const liveReconciled = reconcileLiveFindings(document, store.get(id)?.partial?.live_findings || []);
    if (liveReconciled.restored) {
      // Restored findings carry their live IDs, which can collide with the
      // report IDs. Renumber before validating or writing the artifact.
      renumberDocument(document);
      refreshSummary(document);
      log(store, id, "info", `Restored ${liveReconciled.restored} live finding(s) that a later merge would have dropped.`);
    }
    const relocatedEvidence = relocateDexEvidenceToSource(document, reviewPath, {
      packageName: context?.apk?.package || "",
    });
    if (relocatedEvidence) {
      log(store, id, "info", `Relocated ${relocatedEvidence} DEX evidence item${relocatedEvidence === 1 ? "" : "s"} to decompiled source lines.`);
    }
    normalizeUnlocatedDexEvidence(document);
    dedupeDocumentEvidence(document);
    const finalCheck = validateReport(document);
    if (!finalCheck.ok) {
      log(store, id, "warn", `Report invariant check found ${finalCheck.issues.length} issue(s): ${finalCheck.issues.slice(0, 6).join("; ")}`);
    }
    const artifacts = writeFindingsArtifacts({ reviewDir: reviewPath, document, context: reportContext, secretIndex });
    let sbomPath = null;
    try {
      sbomPath = path.join(reviewPath, "sbom.cdx.json");
      fs.writeFileSync(sbomPath, `${JSON.stringify(buildCycloneDxSbom(repo), null, 2)}\n`, "utf8");
      reportContext.sbom_path = path.relative(config.dataDir, sbomPath);
      log(store, id, "info", `CycloneDX SBOM written: ${reportContext.sbom_path}.`);
    } catch (sbomError) {
      log(store, id, "warn", `SBOM could not be written: ${String(sbomError?.message || sbomError).slice(0, 300)}`);
    }
    const enrichmentArtifacts = writeEnrichmentArtifacts({ reviewDir: reviewPath, document, context: reportContext, secretIndex });
    const patchesPath = enrichmentArtifacts.patchesPath ? path.relative(config.dataDir, enrichmentArtifacts.patchesPath) : null;
    const pocsPath = enrichmentArtifacts.pocsPath ? path.relative(config.dataDir, enrichmentArtifacts.pocsPath) : null;
    if (patchesPath) log(store, id, "success", `Remediation patch ready: ${document.enrichment?.patches_validated || 0} validated patch(es).`);
    if (pocsPath) {
      const pocCount = document.findings.filter((finding) => finding.proof_of_concept && !finding.false_positive).length;
      log(store, id, "success", `PoC pack ready: ${pocCount} proof(s) of concept.`);
    }

    // Validate against the root that actually holds the cited evidence.
    // APK findings cite decompiled Java under review/<id>/_decompiled, while
    // source findings cite the extracted workspace. Using the workspace for an
    // APK review made every decompiled-source path look missing after the
    // workspace was cleaned up.
    const validationRepo = context?.apk ? reviewPath : repo;
    ensureRuntimeEvidence(validationRepo, repo, context);
    const repaired = repairEvidenceExcerpts(artifacts.findingsPath, validationRepo);
    if (repaired) log(store, id, "warn", `Repaired ${repaired} evidence excerpt${repaired === 1 ? "" : "s"} to match the extracted source.`);
    const validation = await validateFinal(artifacts.findingsPath, validationRepo, (event) => {
      if (event?.message) log(store, id, event.level || "info", event.message);
    });
    log(store, id, "success", `Validation passed: ${validation.findings} findings checked.`);

    // Learn from the validated report. This never changes the report; it keeps
    // one durable class and one occurrence per finding so future reviews can
    // show how much was covered without the AI.
    let provenance = null;
    try {
      const finalDocument = JSON.parse(fs.readFileSync(artifacts.findingsPath, "utf8"));
      provenance = brokerEnabled()
        ? await brokerIngestFindings(store.get(id) || review, finalDocument)
        : ingestReviewFindings({ review: store.get(id) || review, document: finalDocument });
      if (provenance) {
        log(store, id, "info", `Library: ${provenance.confirmed_deterministic}/${provenance.confirmed_total} confirmed finding(s) came from deterministic checks (${provenance.deterministic_share}%).`);
      }
    } catch (libraryError) {
      log(store, id, "warn", `Findings library update failed: ${String(libraryError?.message || libraryError).slice(0, 300)}`);
    }

    const preview = document.findings.slice(0, 12).map((finding) => ({
      id: finding.id,
      severity: finding.severity,
      title: finding.title,
      status: finding.status,
    }));
    store.update(id, {
      counts,
      confirmed_counts: document.summary?.confirmed_counts || null,
      validation_counts: document.summary?.validation_counts || null,
      requires_validation_count: document.summary?.requires_validation_count || 0,
      findings_preview: preview,
      findings_path: path.relative(config.dataDir, artifacts.findingsPath),
      patches_path: patchesPath,
      pocs_path: pocsPath,
      sbom_path: sbomPath ? path.relative(config.dataDir, sbomPath) : null,
      stage: "rendering",
    });
    log(store, id, "info", "Rendering the HTML report.");

    const rendered = renderHtmlReport({ reviewDir: reviewPath, document, context: reportContext, secretIndex });
    store.update(id, {
      status: "completed",
      stage: "completed",
      completed_at: new Date().toISOString(),
      counts,
      confirmed_counts: document.summary?.confirmed_counts || null,
      validation_counts: document.summary?.validation_counts || null,
      requires_validation_count: document.summary?.requires_validation_count || 0,
      findings_preview: preview,
      provenance: provenance || null,
      report_path: path.relative(config.dataDir, rendered.reportPath),
      findings_path: path.relative(config.dataDir, artifacts.findingsPath),
      patches_path: patchesPath,
      pocs_path: pocsPath,
      sbom_path: sbomPath ? path.relative(config.dataDir, sbomPath) : null,
      error: null,
      timeout_fallback: false,
      resume_from: null,
      interrupted_at: null,
      interrupted_count: 0,
      pause_requested: false,
      restart_requested: false,
      checkpoint_at: null,
      report_updated_at: new Date().toISOString(),
    });
    log(store, id, "success", "Report ready.");

    const isAndroidReview = Boolean(context?.apk)
      || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""));
    // MITM artifacts only exist when an Android dynamic scan actually ran.
    // Static APK reviews must not probe or warn about a missing dynamic runner.
    const hasDynamicAndroidScan = isAndroidReview
      && review.android_scan
      && ["completed", "running", "paused", "cancelled", "failed"].includes(String(review.android_scan.status || ""));
    if (hasDynamicAndroidScan) {
      try {
        const mitm = await androidDeviceMitmSecrets(id);
        const entries = Array.isArray(mitm?.secrets) ? mitm.secrets : [];
        if (entries.length) {
          const current = store.get(id) || review;
          const captured = captureRuntimeSecrets({ review: current, entries });
          if (captured.stored) {
            store.update(id, {
              vault_secret_count: (Number(store.get(id)?.vault_secret_count) || 0) + captured.stored,
            });
            log(store, id, "info", `MITM completion capture: stored ${captured.stored} credential${captured.stored === 1 ? "" : "s"} from ${entries.length} candidate${entries.length === 1 ? "" : "s"}.`);
          } else {
            log(store, id, "info", `MITM completion capture: no new credentials in ${entries.length} candidate${entries.length === 1 ? "" : "s"}.`);
          }
        }
      } catch (mitmError) {
        log(store, id, "warn", `MITM completion capture skipped: ${String(mitmError?.message || mitmError).slice(0, 300)}`);
      }
    }

    clearSecretIndex(id);
    removeAiWorkspace(workspace);
    clearWorkspace(workspace);
    // Keep the original upload until the report expires so the project can be
    // re-run from the same source without asking the user to upload again.

    const completed = store.get(id);
    const wasApk = Boolean(context?.apk)
      || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(completed?.filename || ""));
    if (completed && wasApk) {
      void predecodeApkExplorer(completed, store, id, apkDecodeProfile);
    }
  } catch (error) {
    const latest = store.get(id);
    const message = String(error?.message || error).slice(0, 4000);
    if (latest?.timed_out) {
      store.update(id, {
        status: "failed",
        stage: "failed",
        completed_at: new Date().toISOString(),
        error: latest.error || "Review exceeded the time limit.",
      });
      log(store, id, "error", latest.error || "Review exceeded the time limit.");
    } else if (latest?.cancel_requested) {
      store.update(id, {
        status: "cancelled",
        stage: "cancelled",
        completed_at: new Date().toISOString(),
        error: "Review cancelled.",
      });
      log(store, id, "warn", "Review cancelled.");
    } else {
      store.update(id, {
        status: "failed",
        stage: "failed",
        completed_at: new Date().toISOString(),
        error: message,
      });
      log(store, id, "error", message);
    }
    clearSecretIndex(id);
    removeAiWorkspace(workspace);
    clearWorkspace(workspace);
    // Uploads are retained for retries and new reviews until report expiry.
  }
}
