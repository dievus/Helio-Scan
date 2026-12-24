import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { config, reviewDir } from "../config.js";
import { store } from "../store.js";
import {
  canAccessProject,
  canManageProject,
  findProjectById,
  recordAudit,
  updateProjectSettings,
} from "../accounts.js";
import { assertLlmTargetSafe, llmRequestHeaders, resolveLlmConfig } from "../llm.js";
import { resolveOllamaTimeoutMs } from "../settings.js";
import { runOpenCodeJsonPrompt } from "../review/opencode.js";
import { renderHtmlReport } from "../review/report.js";
import { refreshSummary } from "../review/findings.js";
import { applyDispositions, countActiveBySeverity } from "../review/disposition.js";
import { ingestReviewFindings } from "../library.js";
import { buildValidationEvidence } from "../review/validation-evidence.js";
import { buildSourceDispositions } from "../review/source-dispositions.js";
import { readAiSettings } from "../routes/reviews.js";
import { SCAN_SPEEDS } from "../scan-speed.js";
import { ANDROID_SUITE_CATALOG } from "../dynamic/android-suite.js";
import { startAgentFollowUp } from "./autonomy.js";
import { WEB_SUITE_CATALOG } from "../dynamic/web-suite.js";
import { getConversation, appendMessages, clearConversation } from "./store.js";

const MAX_MESSAGE = 4000;
const MAX_CONTEXT_FINDINGS = 160;
const ALLOWED_PROVIDERS = new Set(["", "opencode", "xai", "openai", "ollama", "none"]);
const INVESTIGATION_ACTIONS = new Set(["inspect_finding", "revalidate_finding", "search_source", "read_source", "inspect_poc", "inspect_scan", "list_dynamic_checks"]);
const RUN_ACTION_TYPES = new Set(["run_verification", "run_android_scan", "run_web_scan"]);
const EDITABLE_FINDING_FIELDS = new Set([
  "title", "severity", "status", "description", "background", "impact", "recommendation", "manual_evidence",
  "false_positive", "false_positive_reason",
]);

function insideData(file) {
  const root = path.resolve(config.dataDir);
  const resolved = path.resolve(file);
  const relative = path.relative(root, resolved);
  return relative && !relative.startsWith("..") && !path.isAbsolute(relative);
}

function projectReviews(projectId) {
  return store.list().filter((review) => review.project_id === projectId);
}

function readFindings(review) {
  if (!review?.findings_path) return null;
  const file = path.resolve(config.dataDir, review.findings_path);
  if (!insideData(file) || !fs.existsSync(file)) return null;
  try {
    return { file, document: JSON.parse(fs.readFileSync(file, "utf8")) };
  } catch {
    return null;
  }
}

function readContext(review) {
  try {
    const file = path.join(reviewDir(review.id), "context.json");
    return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  } catch {
    return {};
  }
}

function isAndroidPackage(review) {
  return Boolean(review?.partial?.apk)
    || Boolean(review?.apk)
    || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review?.filename || ""));
}

function isAndroidSource(review) {
  return Boolean(review?.partial?.android_source)
    || /^android\s*\(source\)/i.test(String(review?.stack || ""));
}

function mentionsCatalog(text, catalog) {
  const lower = String(text || "").toLowerCase();
  return catalog.some((entry) => {
    const id = String(entry?.id || "").trim().toLowerCase();
    const label = String(entry?.label || "").trim().toLowerCase();
    return (id && lower.includes(id)) || (label && lower.includes(label));
  });
}

function catalogOptions(catalog) {
  return catalog.map((entry) => ({
    id: entry.id,
    label: entry.label,
    description: String(entry.description || "").slice(0, 300),
    safety: entry.safety || null,
    default: entry.default !== false,
    ...(entry.requires ? { requires: entry.requires } : {}),
  }));
}

function actionList(value) {
  return [...new Set(
    (Array.isArray(value) ? value : String(value || "").split(/[\s,]+/))
      .map((item) => String(item || "").trim())
      .filter(Boolean),
  )];
}

function compactFinding(finding) {
  if (!finding || typeof finding !== "object") return null;
  return {
    id: finding.id || null,
    title: String(finding.title || "").slice(0, 240),
    severity: finding.severity || null,
    category: finding.category || null,
    status: finding.status || null,
    source: finding.source || null,
    false_positive: Boolean(finding.false_positive),
    impact: String(finding.impact || "").slice(0, 900),
    recommendation: String(finding.recommendation || "").slice(0, 900),
    evidence: (Array.isArray(finding.evidence) ? finding.evidence : []).slice(0, 4).map((item) => ({
      path: item?.path || null,
      line_start: item?.line_start ?? null,
      line_end: item?.line_end ?? null,
      excerpt: String(item?.excerpt || "").slice(0, 300),
      claim: String(item?.claim || "").slice(0, 200),
    })),
    claims: (Array.isArray(finding.claims) ? finding.claims : []).slice(0, 6).map((claim) => ({
      id: claim?.id || null,
      verdict: claim?.verdict || null,
      statement: String(claim?.statement || "").slice(0, 300),
      reason: String(claim?.reason || "").slice(0, 400),
    })),
    proof_of_concept: finding.proof_of_concept ? {
      type: finding.proof_of_concept.type || null,
      title: String(finding.proof_of_concept.title || "").slice(0, 240),
      code: String(finding.proof_of_concept.code || "").slice(0, 1200),
    } : null,
    dynamic_validation: finding.dynamic_validation ? {
      status: finding.dynamic_validation.status || null,
      reason: String(finding.dynamic_validation.reason || "").slice(0, 700),
      probe_markers: finding.dynamic_validation.probe_markers || null,
      probe_output: String(finding.dynamic_validation.probe_output || "").slice(0, 2500),
      attempts: (Array.isArray(finding.dynamic_validation.attempts) ? finding.dynamic_validation.attempts : []).slice(0, 4),
      artifacts: (Array.isArray(finding.dynamic_validation.artifacts) ? finding.dynamic_validation.artifacts : []).slice(0, 4).map((artifact) => ({
        role: artifact?.role || null,
        package_name: artifact?.package_name || null,
        sha256: String(artifact?.sha256 || "").slice(0, 64),
        helper_id: artifact?.helper_id || null,
      })),
    } : null,
  };
}

function reviewRoots(review) {
  const root = reviewDir(review.id);
  return [
    path.join(root, "_decompiled", "sources"),
    path.join(root, "_apktool-resources"),
    path.join(root, "_apktool"),
  ].filter((candidate) => fs.existsSync(candidate));
}

function walkTextFiles(root, limit = 4000) {
  const out = [];
  const stack = [root];
  while (stack.length && out.length < limit) {
    const dir = stack.pop();
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (out.length >= limit) break;
      if (entry.name.startsWith(".") && entry.name !== ".github") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
        continue;
      }
      if (!entry.isFile() || !/\.(?:java|kt|xml|txt|json|smali|properties|html|js|ts)$/i.test(entry.name)) continue;
      try { if (fs.statSync(full).size > 500 * 1024) continue; } catch { continue; }
      out.push(full);
    }
  }
  return out;
}

function sourceRoot(review) {
  return path.join(reviewDir(review.id), "_decompiled", "sources");
}

function apkFacts(review) {
  return readContext(review).apk || null;
}

function findingInReview(review, findingId) {
  const loaded = readFindings(review);
  const finding = (loaded?.document?.findings || []).find((item) => item.id === findingId);
  return { loaded, finding };
}

function evidenceSummary(pack) {
  return (pack?.snippets || []).slice(0, 8).map((snippet) => ({
    path: snippet.path,
    line_start: snippet.line_start,
    line_end: snippet.line_end,
    code: String(snippet.code || "").slice(0, 1200),
  }));
}

function inspectFinding(review, findingId) {
  const { finding } = findingInReview(review, findingId);
  if (!finding) throw new Error(`Finding ${findingId} was not found.`);
  const root = sourceRoot(review);
  const apktool = path.join(reviewDir(review.id), "_apktool");
  const smaliRoots = fs.existsSync(apktool)
    ? fs.readdirSync(apktool, { withFileTypes: true }).filter((entry) => entry.isDirectory() && /^smali/i.test(entry.name)).map((entry) => path.join(apktool, entry.name))
    : [];
  const pack = buildValidationEvidence(finding, { sourceRoot: root, smaliRoots, apk: apkFacts(review) });
  const snippets = evidenceSummary(pack);
  const fallback = (Array.isArray(finding.evidence) ? finding.evidence : []).slice(0, 6).map((item) => ({
    path: item?.path || null,
    line_start: item?.line_start ?? null,
    line_end: item?.line_end ?? null,
    code: String(item?.excerpt || "").slice(0, 1200),
  }));
  return {
    type: "inspect_finding",
    review_id: review.id,
    finding_id: findingId,
    summary: `Inspected ${findingId}; ${snippets.length || fallback.length} evidence item(s).`,
    finding: compactFinding(finding),
    snippets: snippets.length ? snippets : fallback,
    gaps: Array.isArray(pack?.gaps) ? pack.gaps.slice(0, 8) : [],
  };
}

function parseJsonObject(text) {
  const value = String(text || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
  try { return JSON.parse(value); } catch { /* fall through */ }
  const first = value.indexOf("{");
  const last = value.lastIndexOf("}");
  if (first >= 0 && last > first) {
    try { return JSON.parse(value.slice(first, last + 1)); } catch { /* ignore */ }
  }
  return null;
}

async function validateFindingWithModel(review, finding, pack, project) {
  const llm = resolveLlmConfig({ provider: project?.ai_provider || "", model: project?.ai_model || "" });
  if (!llm) return null;
  await assertLlmTargetSafe(llm);
  const system = [
    "You are validating exactly one security finding. Return JSON only.",
    "Shape: {\"verdict\":\"confirmed|downgraded|false_positive|needs_validation\",\"confidence\":\"high|medium|low\",\"severity\":\"low|medium\",\"reason\":\"...\",\"missing_evidence\":[\"...\"],\"next_steps\":[\"...\"]}",
    "confirmed: the cited evidence shows the claimed impact and a reachable path, with no mitigating control.",
    "downgraded: the cited code fact is real, but its security impact is absent or overstated (for example a non-cryptographic RNG used only for retry jitter). Keep the finding, set severity low or medium, and explain the actual use.",
    "false_positive: the evidence contradicts the claimed code fact, the artifact is absent, or a complete mitigating control prevents the claimed path. Do not use false_positive only because the impact is low or not security-relevant.",
    "needs_validation: the evidence is genuinely insufficient and a reachable path may still exist. List exactly what is missing.",
    "Unreadable or missing source files are NOT counterevidence. If the cited files cannot be found, do not lower confidence and do not choose false_positive; the finding must remain unchanged and the validation is blocked.",
    "Do not invent evidence. Do not request or run a full scan.",
  ].join("\n");
  const user = [
    "Finding:",
    JSON.stringify(compactFinding(finding), null, 2),
    "",
    "Source/artifact evidence:",
    JSON.stringify(evidenceSummary(pack), null, 2),
    "",
    "Existing validation and runtime evidence:",
    JSON.stringify({
      validation: finding.validation || null,
      ai_validation: finding.ai_validation || null,
      dynamic_validation: finding.dynamic_validation || null,
      proof_of_concept: finding.proof_of_concept || null,
    }, null, 2),
    "",
    "Return only the single-finding verdict JSON.",
  ].join("\n");
  const timeout = agentTimeoutMs(llm);
  let content = "";
  if (llm.provider === "ollama") content = await callOllamaAgent(llm, system, user, timeout);
  else if (llm.provider === "openai") content = await callOpenAiAgent(llm, system, user, timeout);
  else if (llm.provider === "opencode") content = await callOpenCodeAgent(llm, system, user, timeout);
  else return null;
  const parsed = parseJsonObject(content);
  if (!parsed || !["confirmed", "downgraded", "false_positive", "needs_validation"].includes(String(parsed.verdict))) return null;
  const verdict = String(parsed.verdict);
  const confidence = ["high", "medium", "low"].includes(String(parsed.confidence)) ? String(parsed.confidence) : "medium";
  const severity = ["low", "medium"].includes(String(parsed.severity || "").toLowerCase())
    ? String(parsed.severity).toLowerCase()
    : (verdict === "downgraded" ? "low" : null);
  const evidence = evidenceSummary(pack).map((item) => `${item.path}:${item.line_start || 1}${item.line_end && item.line_end !== item.line_start ? `-${item.line_end}` : ""}`);
  const reason = String(parsed.reason || "Targeted single-finding validation.").slice(0, 1200);
  const missing = (Array.isArray(parsed.missing_evidence) ? parsed.missing_evidence : []).map((item) => String(item || "")).filter(Boolean).slice(0, 6);
  const next = (Array.isArray(parsed.next_steps) ? parsed.next_steps : []).map((item) => String(item || "")).filter(Boolean).slice(0, 6);
  return {
    id: finding.id,
    verdict,
    confidence,
    severity,
    basis: "targeted_ai_validation",
    reason,
    supporting_evidence: verdict === "confirmed" || verdict === "downgraded" ? evidence : [],
    counterevidence: verdict === "confirmed"
      ? ["Targeted validation found no mitigating control in the inspected evidence."]
      : (verdict === "false_positive" || verdict === "downgraded" ? [reason, ...evidence].filter(Boolean) : []),
    missing_evidence: verdict === "needs_validation" ? (missing.length ? missing : ["The inspected evidence does not establish a reachable source-to-sink path or runtime effect."]) : [],
    next_steps: verdict === "needs_validation" ? next : [],
    pass: 2,
  };
}

async function revalidateFinding(review, findingId, { user, mayApply, ip = null }) {
  const { loaded, finding } = findingInReview(review, findingId);
  if (!loaded || !finding) throw new Error(`Finding ${findingId} was not found.`);
  const root = sourceRoot(review);
  const apktool = path.join(reviewDir(review.id), "_apktool");
  const smaliRoots = fs.existsSync(apktool)
    ? fs.readdirSync(apktool, { withFileTypes: true }).filter((entry) => entry.isDirectory() && /^smali/i.test(entry.name)).map((entry) => path.join(apktool, entry.name))
    : [];
  const pack = buildValidationEvidence(finding, { sourceRoot: root, smaliRoots, apk: apkFacts(review) });
  // If none of the finding's cited evidence can be read, there is nothing to
  // validate against. Missing source is not proof of absence: leave the
  // finding untouched and report the block instead of downgrading it.
  if (!evidenceSummary(pack).length) {
    return {
      type: "revalidate_finding",
      review_id: review.id,
      finding_id: findingId,
      applied: false,
      conclusive: false,
      verdict: "blocked",
      source: "unavailable_source",
      summary: `${findingId} was not revalidated because none of its cited evidence files are available in the stored review. The finding is unchanged; re-decode the APK or restore the source before retrying.`,
      gaps: Array.isArray(pack?.gaps) ? pack.gaps.slice(0, 8) : [],
      missing_evidence: [
        ...(Array.isArray(pack?.gaps) ? pack.gaps.slice(0, 4) : []),
        "The cited evidence paths could not be read from the stored review.",
      ],
    };
  }
  let dispositions = buildSourceDispositions([finding], { [findingId]: pack }, apkFacts(review));
  let source = "deterministic_source_rules";
  if (!dispositions.length && mayApply) {
    const project = findProjectById(review.project_id);
    if (project) {
      const targeted = await validateFindingWithModel(review, finding, pack, project);
      if (targeted) {
        dispositions = [targeted];
        source = "targeted_ai_validation";
      }
    }
  }
  if (!dispositions.length) {
    return {
      type: "revalidate_finding",
      review_id: review.id,
      finding_id: findingId,
      applied: false,
      conclusive: false,
      summary: `No deterministic source rule or targeted AI disposition resolved ${findingId}; the existing evidence remains.`,
      snippets: evidenceSummary(pack),
      gaps: Array.isArray(pack?.gaps) ? pack.gaps.slice(0, 8) : [],
      missing_evidence: [
        ...(Array.isArray(pack?.gaps) ? pack.gaps.slice(0, 4) : []),
        "No reachable source-to-sink path or runtime effect was established.",
      ],
    };
  }
  const disposition = dispositions[0];
  const conclusive = disposition.verdict === "confirmed" || disposition.verdict === "downgraded" || disposition.verdict === "false_positive";
  let applied = false;
  if (mayApply) {
    applyDispositions([finding], dispositions);
    persistFindings(review, loaded, user);
    applied = true;
    auditAgentAction({ id: review.project_id, org_id: review.org_id }, user, { type: "revalidate_finding", review, finding_id: findingId }, ip);
  }
  return {
    type: "revalidate_finding",
    review_id: review.id,
    finding_id: findingId,
    applied,
    conclusive,
    verdict: disposition.verdict,
    source,
    disposition: {
      verdict: disposition.verdict,
      confidence: disposition.confidence,
      basis: disposition.basis,
      reason: disposition.reason,
      evidence: disposition.supporting_evidence,
    },
    summary: `${findingId}: ${disposition.verdict.replace(/_/g, " ")} (${disposition.confidence} confidence).${applied ? (conclusive ? " Applied." : " Validation metadata updated.") : ""}`,
    snippets: evidenceSummary(pack),
    missing_evidence: Array.isArray(disposition.missing_evidence) ? disposition.missing_evidence.slice(0, 4) : [],
    next_steps: Array.isArray(disposition.next_steps) ? disposition.next_steps.slice(0, 4) : [],
  };
}

function searchSource(review, query) {
  const needle = String(query || "").trim();
  if (!needle) throw new Error("query is required.");
  if (needle.length > 200) throw new Error("query must be at most 200 characters.");
  const pattern = new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
  const matches = [];
  for (const root of reviewRoots(review)) {
    for (const file of walkTextFiles(root, 2500)) {
      if (matches.length >= 12) break;
      let text = "";
      try { text = fs.readFileSync(file, "utf8"); } catch { continue; }
      const lines = text.split(/\r?\n/);
      const index = lines.findIndex((line) => pattern.test(line));
      if (index < 0) continue;
      matches.push({
        path: path.relative(reviewDir(review.id), file).split(path.sep).join("/"),
        line: index + 1,
        excerpt: lines[index].trim().slice(0, 400),
      });
    }
    if (matches.length >= 12) break;
  }
  return {
    type: "search_source",
    review_id: review.id,
    query: needle,
    summary: `${matches.length} source match(es) for ${JSON.stringify(needle)}.`,
    matches,
  };
}

function readSource(review, file, lineStart = 1, lineEnd = null) {
  const raw = String(file || "").trim();
  if (!raw) throw new Error("file is required.");
  const root = reviewDir(review.id);
  const candidates = [
    raw,
    path.join("_decompiled", "sources", raw),
    path.join("_apktool-resources", raw),
    path.join("_apktool", raw),
  ];
  let resolved = null;
  for (const candidate of candidates) {
    const full = path.resolve(root, candidate);
    const relative = path.relative(root, full);
    if (relative.startsWith("..") || path.isAbsolute(relative) || !fs.existsSync(full) || !fs.statSync(full).isFile()) continue;
    resolved = full;
    break;
  }
  if (!resolved) throw new Error(`Source file ${raw} is not available in this project.`);
  const lines = fs.readFileSync(resolved, "utf8").split(/\r?\n/);
  const start = Math.max(1, Math.min(lines.length, Number(lineStart) || 1));
  const end = Math.max(start, Math.min(lines.length, Number(lineEnd) || start + 120));
  return {
    type: "read_source",
    review_id: review.id,
    file: path.relative(root, resolved).split(path.sep).join("/"),
    line_start: start,
    line_end: end,
    summary: `Read ${path.basename(resolved)} lines ${start}-${end}.`,
    code: lines.slice(start - 1, end).join("\n").slice(0, 12000),
  };
}

function inspectPoc(review, findingId) {
  const { finding } = findingInReview(review, findingId);
  if (!finding) throw new Error(`Finding ${findingId} was not found.`);
  return {
    type: "inspect_poc",
    review_id: review.id,
    finding_id: findingId,
    summary: `Inspected proof-of-concept status for ${findingId}.`,
    proof_of_concept: finding.proof_of_concept || null,
    dynamic_validation: finding.dynamic_validation || null,
    remediation: finding.remediation || null,
  };
}

function inspectScan(review) {
  return {
    type: "inspect_scan",
    review_id: review.id,
    summary: `Inspected scan status for ${review.id.slice(0, 8)}.`,
    android_scan: review.android_scan ? {
      status: review.android_scan.status || null,
      gate: review.android_scan.gate || null,
      counts: review.android_scan.counts || null,
      modules: (review.android_scan.modules || []).slice(0, 20).map((module) => ({ id: module.id, status: module.status, reason: String(module.reason || "").slice(0, 240) })),
    } : null,
    dynamic: review.dynamic ? { status: review.dynamic.status || null, counts: review.dynamic.counts || null } : null,
    web_scan: review.web_scan ? { status: review.web_scan.status || null, counts: review.web_scan.counts || null } : null,
    error: review.error || null,
  };
}

function listDynamicChecks(review) {
  const completed = review.status === "completed";
  const loaded = completed ? readFindings(review) : null;
  const findings = Array.isArray(loaded?.document?.findings) ? loaded.document.findings : [];
  const androidPackage = isAndroidPackage(review);
  const candidates = findings
    .filter((finding) => finding.proof_of_concept && !finding.false_positive)
    .filter((finding) => androidPackage || !["adb", "manual"].includes(String(finding.proof_of_concept?.type || "").toLowerCase()))
    .map((finding) => ({
      finding_id: finding.id,
      title: String(finding.title || "").slice(0, 240),
      severity: finding.severity || null,
      poc_type: finding.proof_of_concept?.type || null,
      poc_title: String(finding.proof_of_concept?.title || "").slice(0, 240),
      dynamic_status: finding.dynamic_validation?.status || null,
    }));
  const android = androidPackage;
  const androidSource = isAndroidSource(review);
  const ios = Boolean(review.partial?.ios);
  return {
    type: "list_dynamic_checks",
    review_id: review.id,
    summary: completed
      ? `${candidates.length} runnable finding PoC(s); Android scan ${android ? "available" : "not applicable"}; web scan ${!android && !ios ? "available" : "not applicable"}.`
      : "Runnable checks become available when the review is completed.",
    verification: {
      available: completed && Boolean(review.pocs_path) && candidates.length > 0,
      status: review.dynamic?.status || null,
      target: review.dynamic?.target || null,
      finding_ids: review.dynamic?.finding_ids || [],
      findings: candidates,
    },
    android_scan: {
      available: completed && android,
      status: review.android_scan?.status || null,
      modules: catalogOptions(ANDROID_SUITE_CATALOG),
    },
    web_scan: {
      available: completed && !android && !androidSource && !ios,
      status: review.web_scan?.status || null,
      target: review.web_scan?.target || (review.dynamic?.target && !/^android:/i.test(review.dynamic.target) ? review.dynamic.target : null),
      modules: catalogOptions(WEB_SUITE_CATALOG),
    },
  };
}

async function executeInvestigation(action, { project, reviewsById, user, mayApply, ip = null }) {
  const type = String(action.type || "");
  const review = reviewsById.get(String(action.review_id || "").trim());
  if (!review) throw new Error(`Review ${action.review_id || "(missing)"} is not part of this project.`);
  if (type === "inspect_finding") return inspectFinding(review, String(action.finding_id || "").trim());
  if (type === "revalidate_finding") return revalidateFinding(review, String(action.finding_id || "").trim(), { user, mayApply, ip });
  if (type === "search_source") return searchSource(review, action.query);
  if (type === "read_source") return readSource(review, action.file, action.line_start, action.line_end);
  if (type === "inspect_poc") return inspectPoc(review, String(action.finding_id || "").trim());
  if (type === "inspect_scan") return inspectScan(review);
  if (type === "list_dynamic_checks") return listDynamicChecks(review);
  throw new Error(`Unsupported investigation action: ${type}.`);
}

function buildContext(project, reviews, { focusReviewId = null } = {}) {
  const compactReviews = [];
  let remainingFindings = MAX_CONTEXT_FINDINGS;
  for (const review of reviews) {
    const loaded = readFindings(review);
    const findings = Array.isArray(loaded?.document?.findings) ? loaded.document.findings : [];
    const kept = findings.slice(0, Math.max(0, remainingFindings)).map(compactFinding).filter(Boolean);
    remainingFindings -= kept.length;
    const android = review.android_scan
      ? {
        status: review.android_scan.status || null,
        gate: review.android_scan.gate || null,
        counts: review.android_scan.counts || null,
        reason: review.android_scan.reason || null,
        modules: (review.android_scan.modules || []).slice(0, 12).map((module) => ({
          id: module.id, label: module.label, status: module.status, reason: String(module.reason || "").slice(0, 240),
        })),
      }
      : null;
    compactReviews.push({
      id: review.id,
      filename: review.filename || null,
      status: review.status || null,
      stage: review.stage || null,
      created_at: review.created_at || null,
      completed_at: review.completed_at || null,
      scan_speed: review.scan_speed || null,
      review_provider: review.review_provider || null,
      review_model: review.review_model || null,
      counts: review.counts || null,
      error: review.error || null,
      llm_error: review.llm_error || null,
      checks: (loaded?.document?.checks || []).slice(0, 20).map((check) => ({
        name: String(check?.name || "").slice(0, 160), status: check?.status || null, summary: String(check?.summary || "").slice(0, 500),
      })),
      findings: kept,
      finding_total: findings.length,
      engagement_notes: review.engagement_notes || null,
      android_scan: android,
      dynamic: review.dynamic ? {
        status: review.dynamic.status || null,
        counts: review.dynamic.counts || null,
        target: review.dynamic.target || null,
      } : null,
    });
    if (remainingFindings <= 0) break;
  }
  return {
    project: {
      id: project.id,
      name: project.name,
      scan_speed: project.scan_speed || null,
      ai_provider: project.ai_provider || null,
      ai_model: project.ai_model || null,
      ai_only: Boolean(project.ai_only),
      engagement_notes: project.engagement_notes || null,
    },
    focus_review_id: focusReviewId || null,
    reviews: compactReviews,
    findings_total: compactReviews.reduce((total, review) => total + review.finding_total, 0),
    runtime_capabilities: {
      poc_apk_provisioning: "Verification builds and signs a benign APK and a modified APK, computes both SHA-256 digests, and serves the modified build to the emulator for checksum/OTA tests. Never ask the user to supply APKs or digests.",
      runtime_probes: "Verification can launch and attach to the app with Frida and drive its update/plugin handlers on the review emulator.",
      state_changing: "An explicitly requested Android verification may execute state-changing adb and Frida steps; cleanup commands are allowed. Destructive device commands remain blocked.",
    },
  };
}

export function systemPrompt(canApply) {
  return [
    "You are a project-scoped security review assistant inside HelioScan.",
    "You can only see and act on the project supplied in the context. Never claim to access users, other projects, global settings, system configuration, secrets, or the host.",
    "You do have static knowledge of HelioScan's own review UI described below. You cannot click it or read the user's screen, but you must give exact navigation and control names when asked how to use it.",
    "Product UI map: the review workspace tabs are Overview, Findings, Project agent, Vault, Report, Downloads, Dynamic verification, Proxy, Android scanning, Attack paths, Request map, URLs, Run history, Logs, APK explorer, Project details, and Scan context.",
    "The Android scanning tab contains the device selection, Android scan modules, stored credentials, and the Helper APK builder.",
    "Helper APK builder: open the review, choose the Android scanning tab, then set Operation (Permission self-grant, Start exported activity, Start exported service, Bind exported service, Send broadcast, Query content provider, Call content provider, or Read exported provider file), Target package, and Data URI. Under Advanced options set Target component, Permission, Action, and Extras (JSON) as needed. Click Build helper APK, then use Run in the helper table to execute it on the selected device, and Delete when finished.",
    "The benign and modified APK pair used by OTA/checksum checks is provisioned automatically by the verification runner. That pair is separate from the Helper APK builder, which builds a probe for an exported component.",
    "Never claim that a documented HelioScan tab, menu, or builder does not exist or is outside your scope. If the user asks for steps, give the tab and the exact controls.",
    "Answer questions about findings, checks, proof-of-concept status, scans, remediation, and next steps using only the supplied context. Be concrete and cite finding IDs.",
    "Return JSON only with this shape: {\"reply\":\"...\",\"actions\":[...]}.",
    "Investigate before changing findings. Use the investigation actions and wait for the server to return their results before deciding what to update. Do not pretend you ran a check.",
    "Do not add placeholder evidence such as 'more review needed'. Only add evidence that you actually retrieved through a tool or that the user supplied.",
    "Never invent finding IDs, review IDs, paths, or scan results. Never restart a review or start a verification or dynamic scan unless the user explicitly asks for that run and has enabled changes.",
    "Never tell the user you cannot build or supply test APKs. The dynamic verifier builds and signs a benign build and a modified build automatically for PoCs that need them (checksum/OTA tests), computes both SHA-256 digests, and serves the files to the emulator.",
    "Never ask the user for a benign APK, a tampered APK, a signing key, an expected SHA-256, an HTTP server, or adb reverse setup. Those are provisioned by the verification run.",
    "When the user asks to confirm, validate, or reproduce named PoCs, queue run_verification with those finding_ids and allow_state_changing true for an Android review. Do not ask the user to set up the environment.",
    "You are expected to exhaust reasonable verification strategies. When a run returns inconclusive or failed, read its probe output, markers, and reason; identify the failing stage (install, launch, attach, trigger, marker); then try a concrete alternative and run again. Bounded automatic follow-up turns are provided after each verification, so use them. Stop only when the finding is confirmed, not reproduced, or you have genuinely exhausted the approaches available.",
    "Dynamic failure playbook. Treat these as execution failures, not unconfirmed findings, and retry after fixing the stage:",
    "- system-server-down (Can't find service: activity / Broken pipe): the Android system server crashed; reboot the guest and retry.",
    "- app-not-running (HELIOSCAN_APP_NOT_RUNNING / unable to resolve Intent): install with runtime permissions granted, launch an explicit MainActivity component, wait for pidof, then attach.",
    "- plugin-not-initialized (HELIOSCAN_OTA_NO_INSTANCE): wait for a live handler instance or drive the app to the update screen before triggering.",
    "- handler-not-found (CLASS_MISSING/METHOD_MISSING): re-derive the handler from the current decoded tree.",
    "- verifier-timeout (INSTALL_FAILED_VERIFICATION_FAILURE): disable verification and retry the install.",
    "- spawn-timeout (Failed to spawn): launch first, wait for the process, then attach instead of spawning.",
    "The follow-up message includes a diagnosis line with the stage, marker, and remediation. Apply it and queue another verification without asking the user for setup.",
    "Use list_dynamic_checks before proposing a run. It returns the runnable finding PoCs and the exact Android/web module IDs. Prefer the smallest requested scope: pass finding_ids or modules when the user names them; omit them only for a full run.",
    "Runs are asynchronous. Once queued, tell the user what was queued and where to follow it. Do not claim the run finished or fabricate results.",
    "Do not include a mutation action unless the user explicitly asks to change something.",
    canApply
      ? "The user has granted permission to apply changes. Revalidation and final mutation actions will be applied if they validate."
      : "The user has not granted permission to apply changes. You may propose mutations, but they will be shown as proposals only.",
    "Investigation actions (the server executes these and calls you again with results):",
    "{\"type\":\"inspect_finding\",\"review_id\":\"...\",\"finding_id\":\"HI-01\"}",
    "{\"type\":\"revalidate_finding\",\"review_id\":\"...\",\"finding_id\":\"HI-01\"}",
    "{\"type\":\"search_source\",\"review_id\":\"...\",\"query\":\"symbol or text\"}",
    "{\"type\":\"read_source\",\"review_id\":\"...\",\"file\":\"com/example/Foo.java\",\"line_start\":1,\"line_end\":80}",
    "{\"type\":\"inspect_poc\",\"review_id\":\"...\",\"finding_id\":\"HI-01\"}",
    "{\"type\":\"inspect_scan\",\"review_id\":\"...\"}",
    "{\"type\":\"list_dynamic_checks\",\"review_id\":\"...\"}",
    "Mutation actions (only after investigation):",
    "{\"type\":\"update_finding\",\"review_id\":\"...\",\"finding_id\":\"HI-01\",\"fields\":{\"title\":\"...\",\"severity\":\"high|critical|medium|low\",\"status\":\"confirmed|needs_validation|partially_confirmed|accepted\",\"impact\":\"...\",\"recommendation\":\"...\",\"description\":\"...\",\"background\":\"...\",\"manual_evidence\":[\"...\"],\"false_positive\":true,\"false_positive_reason\":\"...\"}}",
    "{\"type\":\"set_finding_false_positive\",\"review_id\":\"...\",\"finding_id\":\"HI-01\",\"false_positive\":true,\"reason\":\"...\"}",
    "{\"type\":\"add_finding_evidence\",\"review_id\":\"...\",\"finding_id\":\"HI-01\",\"notes\":[\"...\"]}",
    "{\"type\":\"update_project\",\"fields\":{\"name\":\"...\",\"scan_speed\":\"fast|moderate|slow|deep|turbo\",\"ai_provider\":\"opencode|xai|openai|ollama|none\",\"ai_model\":\"...\"}}",
    "{\"type\":\"update_review_context\",\"review_id\":\"...\",\"context_note\":\"...\"}",
    "{\"type\":\"run_verification\",\"review_id\":\"...\",\"finding_ids\":[\"HI-01\"],\"target\":\"https://target.example\",\"allow_state_changing\":false}",
    "{\"type\":\"run_verification\",\"review_id\":\"...\",\"finding_ids\":[\"HI-04\",\"HI-06\"],\"allow_state_changing\":true}",
    "{\"type\":\"run_android_scan\",\"review_id\":\"...\",\"modules\":[\"components\",\"storage\"],\"allow_state_changing\":true,\"device_mode\":\"emulator\"}",
    "{\"type\":\"run_web_scan\",\"review_id\":\"...\",\"modules\":[\"auth\",\"input\"],\"target\":\"https://target.example\",\"allow_state_changing\":false}",
    "{\"type\":\"restart_review\",\"review_id\":\"...\"}",
    "Only propose run_verification, run_android_scan, or run_web_scan when the user explicitly asks to run/start/verify/test that scope. Omit finding_ids for all runnable PoCs; omit modules for all modules. A completed review is required. These runs need the user's changes permission.",
    "For Android package verification and Android scans, omit target so the server uses the local emulator. For HTTP verification and web scans, include an http(s) target. Set allow_state_changing only when the user explicitly asks for state-changing probes. For an Android review on the local emulator, a request to confirm, validate, or reproduce named PoCs counts as that explicit request: set allow_state_changing to true when a PoC's safety field is state_changing, because installs, broadcasts, and cleanup commands need it.",
    "Only propose restart_review when the user explicitly asks to start, rerun, restart, rescan, or run a new scan. Never propose it on your own. A restart replaces the current review's derived results and runs a new scan from the retained upload.",
    "Do not use any other action type. Do not edit proof-of-concept fields; use inspect_poc. Do not change global settings, users, memberships, or other projects.",
  ].join("\n");
}

function parseAgentResponse(content) {
  const text = String(content || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    const first = text.indexOf("{");
    const last = text.lastIndexOf("}");
    if (first >= 0 && last > first) {
      try { parsed = JSON.parse(text.slice(first, last + 1)); } catch { /* ignore */ }
    }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { reply: text.slice(0, 4000) || "The model did not return a readable answer.", actions: [] };
  }
  return {
    reply: String(parsed.reply || parsed.message || "").trim().slice(0, 8000) || "No reply was returned.",
    actions: Array.isArray(parsed.actions) ? parsed.actions.slice(0, 20) : [],
  };
}

function agentTimeoutMs(llm) {
  if (llm?.provider === "ollama") return resolveOllamaTimeoutMs();
  return config.llmTimeoutMs;
}

async function callOllamaAgent(llm, system, user, timeoutMs) {
  const controller = new AbortController();
  const timer = timeoutMs > 0 ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const response = await fetch(`${llm.baseUrl}/api/chat`, {
      method: "POST",
      headers: llmRequestHeaders(llm),
      signal: controller.signal,
      redirect: "manual",
      body: JSON.stringify({
        model: llm.model,
        stream: false,
        format: "json",
        options: { temperature: 0.2 },
        messages: [
          { role: "system", content: system },
          { role: "user", content: user },
        ],
      }),
    });
    if (response.status >= 300 && response.status < 400) throw new Error("Ollama base URL redirected; redirects are blocked.");
    if (!response.ok) {
      let detail = "";
      try {
        const body = await response.json();
        detail = body?.error?.message || body?.error || body?.message || "";
      } catch { /* ignore */ }
      throw new Error(`Ollama returned ${response.status}${detail ? `: ${detail}` : ""}`);
    }
    const data = await response.json();
    return String(data?.message?.content || "");
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function callOpenAiAgent(llm, system, user, timeoutMs) {
  const controller = new AbortController();
  const timer = timeoutMs > 0 ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const response = await fetch(`${llm.baseUrl}/chat/completions`, {
      method: "POST",
      headers: llmRequestHeaders(llm),
      signal: controller.signal,
      redirect: "manual",
      body: JSON.stringify({
        model: llm.model,
        temperature: 0.2,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: system },
          { role: "user", content: user },
        ],
      }),
    });
    if (response.status >= 300 && response.status < 400) throw new Error("AI provider redirected; redirects are blocked.");
    if (!response.ok) {
      let detail = "";
      try {
        const body = await response.json();
        detail = body?.error?.message || body?.error || body?.message || "";
      } catch { /* ignore */ }
      throw new Error(`AI provider returned ${response.status}${detail ? `: ${detail}` : ""}`);
    }
    const data = await response.json();
    return String(data?.choices?.[0]?.message?.content || "");
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function callOpenCodeAgent(llm, system, user, timeoutMs) {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-agent-"));
  try {
    fs.writeFileSync(path.join(workspace, "context.json"), `${JSON.stringify({ system, user }, null, 2)}\n`, "utf8");
    const effectiveTimeout = timeoutMs > 0 ? timeoutMs : 24 * 60 * 60 * 1000;
    const result = await runOpenCodeJsonPrompt({
      repo: workspace,
      prompt: `${system}\n\nUser request:\n${user}\n\nReturn only the JSON object described above.`,
      title: `Project agent: ${llm.model || "default"}`,
      timeoutMs: effectiveTimeout,
      hardTimeoutMs: effectiveTimeout,
      model: llm.model || null,
    });
    if (result?.document && typeof result.document === "object") {
      return JSON.stringify(result.document);
    }
    return String(result?.text || "");
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
}

async function callAgentModel(project, context, message, history, canApply, toolResults = []) {
  const llm = resolveLlmConfig({ provider: project.ai_provider || "", model: project.ai_model || "" });
  if (!llm) {
    throw Object.assign(new Error("No AI provider is configured for this project. Set the project AI provider or the platform default."), { status: 503 });
  }
  await assertLlmTargetSafe(llm);
  const system = systemPrompt(canApply);
  const user = [
    "Project context:",
    JSON.stringify(context, null, 2),
    "",
    "Conversation so far:",
    history.slice(-12).map((entry) => `${entry.role === "assistant" ? "Assistant" : "User"}: ${String(entry.content || "").slice(0, 2000)}`).join("\n"),
    "",
    "Investigation results from previous turns:",
    JSON.stringify((toolResults || []).slice(-8), null, 2),
    "",
    "Current user request:",
    message,
  ].join("\n");
  const timeout = agentTimeoutMs(llm);
  let content = "";
  if (llm.provider === "ollama") content = await callOllamaAgent(llm, system, user, timeout);
  else if (llm.provider === "openai") content = await callOpenAiAgent(llm, system, user, timeout);
  else if (llm.provider === "opencode") content = await callOpenCodeAgent(llm, system, user, timeout);
  else throw Object.assign(new Error(`The project agent does not support the ${llm.label || llm.provider} provider.`), { status: 400 });
  return {
    ...parseAgentResponse(content),
    provider: llm.label || llm.provider,
    model: llm.model || null,
  };
}

function validateFindingFields(fields) {
  if (!fields || typeof fields !== "object" || Array.isArray(fields)) throw new Error("fields must be an object.");
  const unknown = Object.keys(fields).filter((key) => !EDITABLE_FINDING_FIELDS.has(key));
  if (unknown.length) throw new Error(`Unsupported finding field(s): ${unknown.join(", ")}.`);
  const out = {};
  if (fields.title !== undefined) {
    out.title = String(fields.title).trim().slice(0, 300);
    if (!out.title) throw new Error("Finding title cannot be empty.");
  }
  if (fields.severity !== undefined) {
    const severity = String(fields.severity).toLowerCase();
    if (!["critical", "high", "medium", "low"].includes(severity)) throw new Error("Finding severity is invalid.");
    out.severity = severity;
  }
  if (fields.status !== undefined) {
    const status = String(fields.status).toLowerCase();
    if (!["confirmed", "partially_confirmed", "needs_validation", "accepted"].includes(status)) throw new Error("Finding status is invalid.");
    out.status = status;
  }
  if (fields.false_positive !== undefined) {
    if (typeof fields.false_positive !== "boolean") throw new Error("false_positive must be true or false.");
    out.false_positive = fields.false_positive;
  }
  if (fields.false_positive_reason !== undefined) out.false_positive_reason = String(fields.false_positive_reason).trim().slice(0, 1000);
  for (const [key, max] of [["description", 8000], ["background", 1200], ["impact", 4000], ["recommendation", 4000]]) {
    if (fields[key] === undefined) continue;
    const value = String(fields[key]).trim().slice(0, max);
    if (key === "impact" && value.length < 10) throw new Error("Finding impact must be at least 10 characters.");
    if (key === "recommendation" && !value) throw new Error("Finding recommendation cannot be empty.");
    out[key] = value;
  }
  if (fields.manual_evidence !== undefined) {
    const values = Array.isArray(fields.manual_evidence)
      ? fields.manual_evidence
      : String(fields.manual_evidence).split(/\r?\n/);
    out.manual_evidence = values.map((value) => String(value).trim()).filter(Boolean).slice(0, 20);
    if (out.manual_evidence.some((value) => value.length > 2000)) throw new Error("Each evidence note must be at most 2000 characters.");
  }
  if (!Object.keys(out).length) throw new Error("No supported finding fields were supplied.");
  return out;
}

function persistFindings(review, loaded, user) {
  const document = loaded.document;
  refreshSummary(document);
  fs.writeFileSync(loaded.file, `${JSON.stringify(document, null, 2)}\n`, "utf8");
  const context = readContext(review);
  const rendered = renderHtmlReport({ reviewDir: reviewDir(review.id), document, context });
  try {
    ingestReviewFindings({ review, document });
  } catch {
    // Automatic library learning must not fail the agent update.
  }
  store.update(review.id, {
    counts: countActiveBySeverity(document.findings || []),
    requires_validation_count: document.summary?.requires_validation_count || 0,
    findings_preview: (document.findings || []).slice(0, 12).map((finding) => ({
      id: finding.id, severity: finding.severity, title: finding.title, status: finding.status,
    })),
    report_path: path.relative(config.dataDir, rendered.reportPath),
    report_updated_at: new Date().toISOString(),
  });
  store.log(review.id, "warn", `Project agent updated a finding on behalf of ${user.name || user.email || "user"}.`);
}

function validateAction(action, project, reviewsById, {
  scanRequested = false,
  runRequested = false,
  verificationRequested = false,
  androidScanRequested = false,
  webScanRequested = false,
  text = "",
} = {}) {
  if (!action || typeof action !== "object" || Array.isArray(action)) throw new Error("Action must be an object.");
  const type = String(action.type || "").trim();
  if (!type) throw new Error("Action type is required.");
  if (type === "update_project") {
    const fields = action.fields && typeof action.fields === "object" ? action.fields : {};
    const allowed = new Set(["name", "scan_speed", "ai_provider", "ai_model"]);
    const unknown = Object.keys(fields).filter((key) => !allowed.has(key));
    if (unknown.length) throw new Error(`Unsupported project field(s): ${unknown.join(", ")}.`);
    const normalized = {};
    if (fields.name !== undefined) {
      normalized.name = String(fields.name).trim().slice(0, 120);
      if (!normalized.name) throw new Error("Project name cannot be empty.");
    }
    if (fields.scan_speed !== undefined) {
      normalized.scan_speed = String(fields.scan_speed).toLowerCase();
      if (!SCAN_SPEEDS.includes(normalized.scan_speed)) throw new Error("Unknown scan speed.");
    }
    if (fields.ai_provider !== undefined) {
      normalized.ai_provider = String(fields.ai_provider).toLowerCase();
      if (!ALLOWED_PROVIDERS.has(normalized.ai_provider)) throw new Error("Unknown AI provider.");
    }
    if (fields.ai_model !== undefined) normalized.ai_model = String(fields.ai_model).trim().slice(0, 200);
    readAiSettings({ ai_provider: normalized.ai_provider, ai_model: normalized.ai_model }, project);
    return { type, fields: normalized };
  }
  const reviewId = String(action.review_id || "").trim();
  const review = reviewsById.get(reviewId);
  if (!review) throw new Error(`Review ${reviewId || "(missing)"} is not part of this project.`);
  if (type === "update_finding") {
    const findingId = String(action.finding_id || "").trim();
    if (!findingId) throw new Error("finding_id is required.");
    const loaded = readFindings(review);
    if (!loaded || !(loaded.document.findings || []).some((finding) => finding.id === findingId)) {
      throw new Error(`Finding ${findingId} was not found in the selected review.`);
    }
    return { type, review, finding_id: findingId, fields: validateFindingFields(action.fields) };
  }
  if (type === "set_finding_false_positive") {
    if (typeof action.false_positive !== "boolean") throw new Error("false_positive must be true or false.");
    const findingId = String(action.finding_id || "").trim();
    if (!findingId) throw new Error("finding_id is required.");
    const loaded = readFindings(review);
    if (!loaded || !(loaded.document.findings || []).some((finding) => finding.id === findingId)) {
      throw new Error(`Finding ${findingId} was not found in the selected review.`);
    }
    return {
      type,
      review,
      finding_id: findingId,
      false_positive: action.false_positive,
      reason: String(action.reason || "").trim().slice(0, 1000),
    };
  }
  if (type === "add_finding_evidence") {
    const notes = (Array.isArray(action.notes) ? action.notes : [action.note])
      .map((note) => String(note || "").trim()).filter(Boolean).slice(0, 20);
    if (!notes.length) throw new Error("At least one evidence note is required.");
    if (notes.some((note) => note.length > 2000)) throw new Error("Each evidence note must be at most 2000 characters.");
    const findingId = String(action.finding_id || "").trim();
    if (!findingId) throw new Error("finding_id is required.");
    const loaded = readFindings(review);
    if (!loaded || !(loaded.document.findings || []).some((finding) => finding.id === findingId)) {
      throw new Error(`Finding ${findingId} was not found in the selected review.`);
    }
    return { type, review, finding_id: findingId, notes };
  }
  if (type === "update_review_context") {
    const note = String(action.context_note || "").trim().slice(0, 4000);
    if (!note) throw new Error("context_note cannot be empty.");
    return { type, review, context_note: note };
  }
  if (type === "run_verification") {
    if (!runRequested || !verificationRequested) {
      throw new Error("Dynamic verification was not explicitly requested. Ask the user which findings or PoCs to verify, then wait for approval.");
    }
    if (review.status !== "completed") throw new Error("Dynamic verification requires a completed review.");
    if (!review.pocs_path) throw new Error("No runnable proof-of-concept pack is available for this review.");
    if (["queued", "running"].includes(review.dynamic?.status)) {
      throw new Error(`Dynamic verification for review ${review.id.slice(0, 8)} is already ${review.dynamic.status}.`);
    }
    const loaded = readFindings(review);
    if (!loaded) throw new Error("Findings are not available for this review.");
    const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
    const androidPackage = isAndroidPackage(review);
    const findingIds = actionList(action.finding_ids);
    if (findingIds.length) {
      const missing = findingIds.filter((id) => !findings.some((finding) => finding.id === id));
      if (missing.length) throw new Error(`Finding(s) not found in this review: ${missing.join(", ")}.`);
      const unavailable = findingIds.filter((id) => {
        const finding = findings.find((item) => item.id === id);
        const pocType = String(finding?.proof_of_concept?.type || "").toLowerCase();
        return !finding?.proof_of_concept || finding?.false_positive
          || (!androidPackage && ["adb", "manual"].includes(pocType));
      });
      if (unavailable.length) throw new Error(`No runnable proof of concept is available for: ${unavailable.join(", ")}.`);
    }
    const android = androidPackage;
    let target = String(action.target || review.dynamic?.target || "").trim();
    if (android && /^android:/i.test(target)) target = "";
    if (!target && !android) throw new Error("A target URL is required for HTTP verification.");
    if (target && !android && /^android:/i.test(target)) throw new Error("An Android target cannot be used for an HTTP review.");
    const stateChangingRequested = /\b(?:state[- ]changing|write|mutat|modify|destructive)\b/i.test(text)
      || (android && verificationRequested && /\b(?:confirm|validate|reproduce|prove|pocs?|proof[- ]of[- ]concept)\b/i.test(text));
    return {
      type,
      review,
      finding_ids: findingIds,
      target: target || null,
      allow_state_changing: action.allow_state_changing === true && stateChangingRequested,
    };
  }
  if (type === "run_android_scan") {
    if (!runRequested || (!androidScanRequested && !mentionsCatalog(text, ANDROID_SUITE_CATALOG))) {
      throw new Error("An Android scan was not explicitly requested. Ask the user which module(s) to run, then wait for approval.");
    }
    if (!isAndroidPackage(review)) {
      throw new Error(isAndroidSource(review)
        ? "This is Android source, not a built APK/AAB. Build the package and upload it to run the Android scan."
        : "This review is not an Android package, so the Android scan is not available.");
    }
    if (review.status !== "completed") throw new Error("The Android scan requires a completed review.");
    if (["queued", "running", "paused"].includes(review.android_scan?.status)) {
      throw new Error(`An Android scan for review ${review.id.slice(0, 8)} is already ${review.android_scan.status}.`);
    }
    const modules = actionList(action.modules);
    const known = new Set(ANDROID_SUITE_CATALOG.map((entry) => entry.id));
    const invalid = modules.filter((id) => !known.has(id));
    if (invalid.length) throw new Error(`Unknown Android module(s): ${invalid.join(", ")}.`);
    const deviceMode = String(action.device_mode || "").toLowerCase() === "external" ? "external" : "emulator";
    const apiLevel = Number(action.api_level) || null;
    return {
      type,
      review,
      modules,
      allow_state_changing: action.allow_state_changing !== false,
      device_mode: deviceMode,
      api_level: apiLevel,
    };
  }
  if (type === "run_web_scan") {
    if (!runRequested || (!webScanRequested && !mentionsCatalog(text, WEB_SUITE_CATALOG))) {
      throw new Error("A web scan was not explicitly requested. Ask the user which module(s) to run, then wait for approval.");
    }
    if (isAndroidPackage(review) || isAndroidSource(review)) {
      throw new Error(isAndroidPackage(review)
        ? "This is an Android review; use run_android_scan or run_verification for its PoCs."
        : "This is Android source; web scanning is not available for it. Build an APK/AAB for the Android scan, or verify a runnable PoC.");
    }
    if (review.status !== "completed") throw new Error("Web scanning requires a completed review.");
    if (["queued", "running", "paused"].includes(review.web_scan?.status)) {
      throw new Error(`A web scan for review ${review.id.slice(0, 8)} is already ${review.web_scan.status}.`);
    }
    const modules = actionList(action.modules);
    const known = new Set(WEB_SUITE_CATALOG.map((entry) => entry.id));
    const invalid = modules.filter((id) => !known.has(id));
    if (invalid.length) throw new Error(`Unknown web module(s): ${invalid.join(", ")}.`);
    const target = String(action.target || review.web_scan?.target || review.dynamic?.target || "").trim();
    if (!target || /^android:/i.test(target)) throw new Error("A valid HTTP target URL is required for a web scan.");
    const stateChangingRequested = /\b(?:state[- ]changing|write|mutat|modify|destructive)\b/i.test(text);
    return {
      type,
      review,
      modules,
      target,
      allow_state_changing: action.allow_state_changing === true && stateChangingRequested,
    };
  }
  if (type === "restart_review") {
    if (!scanRequested) throw new Error("A new scan was not explicitly requested. Ask the user to confirm the restart before proposing it.");
    if (["queued", "running", "pausing", "restarting"].includes(review.status)) {
      throw new Error(`Review ${review.id.slice(0, 8)} is ${review.status}; stop or wait for it before restarting.`);
    }
    if (!review.upload_path) throw new Error("The original upload is no longer retained for this review.");
    const upload = path.resolve(reviewDir(review.id), review.upload_path);
    if (!fs.existsSync(upload)) throw new Error("The original upload is no longer retained for this review.");
    return { type, review };
  }
  throw new Error(`Unsupported action type: ${type}.`);
}

function auditAgentAction(project, user, action, ip = null) {
  try {
    recordAudit({
      orgId: project.org_id || user.org_id || null,
      actorId: user.id,
      action: `project.agent.${action.type}`,
      targetType: action.type === "update_project" ? "project" : "review",
      targetId: action.type === "update_project" ? project.id : action.review?.id || project.id,
      metadata: {
        project_id: project.id,
        review_id: action.review?.id || null,
        finding_id: action.finding_id || null,
        finding_ids: action.finding_ids || [],
        modules: action.modules || [],
        target: action.target || null,
        allow_state_changing: action.allow_state_changing ?? null,
        fields: action.fields ? Object.keys(action.fields) : [],
      },
      ip,
    });
  } catch { /* auditing must not block the requested change */ }
}

async function postInternalReviewAction(reviewId, actionPath, body, sessionToken) {
  if (!sessionToken) throw new Error("An authenticated session is required to start this run.");
  const response = await fetch(`http://127.0.0.1:${config.port}/api/reviews/${encodeURIComponent(reviewId)}/${actionPath}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: `helioscan_session=${encodeURIComponent(sessionToken)}`,
    },
    body: JSON.stringify(body),
    redirect: "manual",
    signal: AbortSignal.timeout(30000),
  });
  const text = await response.text();
  let payload = {};
  try { payload = text ? JSON.parse(text) : {}; } catch { /* keep the raw error below */ }
  if (!response.ok) {
    throw new Error(payload.error || `HelioScan returned HTTP ${response.status}.`);
  }
  return payload;
}

async function applyAction(action, project, user, ip = null, sessionToken = null) {
  if (action.type === "update_project") {
    const updated = updateProjectSettings(project.id, {
      name: action.fields.name,
      scanSpeed: action.fields.scan_speed,
      aiProvider: action.fields.ai_provider,
      aiModel: action.fields.ai_model,
    });
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `Updated project settings for ${updated.name}.` };
  }
  const review = action.review;
  if (action.type === "restart_review") {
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
      timeout_fallback: false,
    });
    store.log(review.id, "warn", `Project agent restarted the review on behalf of ${user.name || user.email || "user"} after an explicit request.`);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `Review ${review.id.slice(0, 8)} queued for a new scan.` };
  }
  if (action.type === "run_verification") {
    await postInternalReviewAction(review.id, "verify", {
      authorization: true,
      target: action.target || undefined,
      allow_state_changing: action.allow_state_changing === true,
      finding_ids: action.finding_ids,
    }, sessionToken);
    const scope = action.finding_ids?.length ? action.finding_ids.join(", ") : "all runnable PoCs";
    // Follow-up turns are bounded per user request so an inconclusive run is
    // retried by the agent with a different strategy instead of ending here.
    startAgentFollowUp({
      projectId: project.id,
      userId: user.id,
      reviewId: review.id,
      findingIds: action.finding_ids || [],
      allowStateChanging: action.allow_state_changing === true,
    });
    store.log(review.id, "warn", `Project agent queued dynamic verification (${scope}) on behalf of ${user.name || user.email || "user"}.`);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `Queued dynamic verification for ${scope}.` };
  }
  if (action.type === "run_android_scan") {
    await postInternalReviewAction(review.id, "android-scan", {
      authorization: true,
      modules: action.modules,
      allow_state_changing: action.allow_state_changing !== false,
      device_mode: action.device_mode,
      api_level: action.api_level || undefined,
    }, sessionToken);
    const scope = action.modules?.length ? action.modules.join(", ") : "all modules";
    store.log(review.id, "warn", `Project agent queued an Android scan (${scope}) on behalf of ${user.name || user.email || "user"}.`);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `Queued Android scan for ${scope}.` };
  }
  if (action.type === "run_web_scan") {
    await postInternalReviewAction(review.id, "web-scan", {
      authorization: true,
      target: action.target,
      modules: action.modules,
      allow_state_changing: action.allow_state_changing === true,
    }, sessionToken);
    const scope = action.modules?.length ? action.modules.join(", ") : "all modules";
    store.log(review.id, "warn", `Project agent queued a web scan (${scope}) on behalf of ${user.name || user.email || "user"}.`);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `Queued web scan for ${scope}.` };
  }
  if (action.type === "update_review_context") {
    store.update(review.id, { context_note: action.context_note });
    store.log(review.id, "info", `Project agent updated the scan context on behalf of ${user.name || user.email || "user"}.`);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: "Updated the review context." };
  }
  const loaded = readFindings(review);
  if (!loaded) throw new Error(`Findings are not available for review ${review.id.slice(0, 8)}.`);
  const findings = Array.isArray(loaded.document.findings) ? loaded.document.findings : [];
  const finding = findings.find((item) => item.id === action.finding_id);
  if (!finding) throw new Error(`Finding ${action.finding_id} was not found in the selected review.`);
  if (action.type === "update_finding") {
    Object.assign(finding, action.fields);
    if (action.fields.false_positive === true) {
      finding.false_positive = true;
      finding.false_positive_reason = action.fields.false_positive_reason || "Marked by the project agent.";
      finding.false_positive_at = new Date().toISOString();
      finding.false_positive_by = `Project agent (${user.name || user.email || "user"})`;
      delete finding.remediation;
      delete finding.proof_of_concept;
    } else if (action.fields.false_positive === false) {
      delete finding.false_positive;
      delete finding.false_positive_reason;
      delete finding.false_positive_at;
      delete finding.false_positive_by;
    }
    finding.edited = { at: new Date().toISOString(), by: `Project agent (${user.name || user.email || "user"})` };
    persistFindings(review, loaded, user);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `Updated finding ${finding.id}.` };
  }
  if (action.type === "set_finding_false_positive") {
    if (action.false_positive) {
      finding.false_positive = true;
      finding.false_positive_reason = action.reason || "Marked by the project agent.";
      finding.false_positive_at = new Date().toISOString();
      finding.false_positive_by = `Project agent (${user.name || user.email || "user"})`;
      delete finding.remediation;
      delete finding.proof_of_concept;
    } else {
      delete finding.false_positive;
      delete finding.false_positive_reason;
      delete finding.false_positive_at;
      delete finding.false_positive_by;
    }
    persistFindings(review, loaded, user);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `${finding.id} ${action.false_positive ? "marked as a false positive" : "restored as active"}.` };
  }
  if (action.type === "add_finding_evidence") {
    finding.manual_evidence = [...(Array.isArray(finding.manual_evidence) ? finding.manual_evidence : []), ...action.notes].slice(-20);
    finding.edited = { at: new Date().toISOString(), by: `Project agent (${user.name || user.email || "user"})` };
    persistFindings(review, loaded, user);
    auditAgentAction(project, user, action, ip);
    return { type: action.type, status: "applied", summary: `Added ${action.notes.length} evidence note(s) to ${finding.id}.` };
  }
  throw new Error(`Unsupported action type: ${action.type}.`);
}

export function getProjectAgentState({ projectId, user, focusReviewId = null }) {
  const project = findProjectById(projectId);
  if (!project) throw Object.assign(new Error("Project not found."), { status: 404 });
  if (!canAccessProject(user, project.id)) throw Object.assign(new Error("You do not have access to this project."), { status: 403 });
  const reviews = projectReviews(project.id);
  const canApply = canManageProject(user, project.id);
  return {
    project: {
      id: project.id,
      name: project.name,
      scan_speed: project.scan_speed || null,
      ai_provider: project.ai_provider || null,
      ai_model: project.ai_model || null,
      ai_only: Boolean(project.ai_only),
    },
    can_apply: canApply,
    can_chat: canAccessProject(user, project.id),
    conversation: getConversation(project.id, user.id),
    reviews: reviews.map((review) => ({
      id: review.id,
      filename: review.filename,
      status: review.status,
      stage: review.stage,
      counts: review.counts || null,
      findings_path: review.findings_path || null,
      completed_at: review.completed_at || null,
    })),
    focus_review_id: focusReviewId || null,
  };
}

function autoInvestigationActions(text, reviews, reviewsById, focusReviewId, mayApply) {
  const actions = [];
  const scoped = focusReviewId && reviewsById.has(focusReviewId)
    ? [reviewsById.get(focusReviewId)]
    : reviews;
  const runHint = /\b(?:run|start|execute|perform|scan|verify|re-?verify|test)\b/i.test(text)
    || /\bcheck(?:ed)?\b[^.]{0,80}\b(?:dynamically|poc|proof[- ]of[- ]concept|verification)\b/i.test(text);
  if (runHint) {
    for (const review of scoped.slice(0, focusReviewId ? 1 : 3)) {
      actions.push({ type: "list_dynamic_checks", review_id: review.id });
    }
  }
  const ids = [...new Set([...String(text || "").matchAll(/\b(?:CR|HI|ME|LO|FN)-\d{2}\b/g)].map((match) => match[0]))].slice(0, 4);
  // A confirmation request only needs the run. Falling back to the targeted
  // model revalidation here adds a minute of latency without changing the
  // decision, so reserve it for explicit revalidation questions.
  const confirmOnly = isVerificationRequest(text) && !isExplicitRevalidation(text);
  const pushFor = (review, findingId) => {
    actions.push({ type: "inspect_finding", review_id: review.id, finding_id: findingId });
    if (mayApply && !confirmOnly) actions.push({ type: "revalidate_finding", review_id: review.id, finding_id: findingId });
  };
  if (ids.length) {
    for (const findingId of ids) {
      for (const review of scoped) {
        const loaded = readFindings(review);
        if ((loaded?.document?.findings || []).some((finding) => finding.id === findingId)) {
          pushFor(review, findingId);
          break;
        }
      }
    }
    return actions.slice(0, 8);
  }
  if (/validate|validation|evidence|check|confirm|false.?positive|weak|insufficient|need(?:s|ed)? (?:review|validation|evidence)/i.test(text)) {
    const candidates = [];
    for (const review of scoped) {
      const loaded = readFindings(review);
      for (const finding of loaded?.document?.findings || []) {
        if (finding.false_positive) continue;
        if (finding.status === "needs_validation" || finding.status === "partially_confirmed"
          || (Array.isArray(finding.claims) && finding.claims.some((claim) => claim.verdict !== "supported"))) {
          candidates.push({ review, findingId: finding.id });
        }
        if (candidates.length >= 4) break;
      }
      if (candidates.length >= 4) break;
    }
    for (const candidate of candidates) pushFor(candidate.review, candidate.findingId);
    return actions.slice(0, 8);
  }
  return actions;
}

export function isRunRequest(text) {
  return /\b(?:run|start|execute|perform|re-?run|scan|verify|re-?verify|test|re-?test|confirm|validate|reproduce|prove)\b/i.test(text)
    || /\bcheck(?:ed)?\b[^.]{0,80}\b(?:dynamically|poc|proof[- ]of[- ]concept|verification)\b/i.test(text);
}

// "revalidate"/"re-validate" is an explicit request to re-check the finding's
// evidence. It must not be treated as a confirm-only PoC request just because
// it also contains the word "validate".
export function isExplicitRevalidation(text) {
  return /\bre-?validat\w*/i.test(String(text || ""));
}

export function isVerificationRequest(text) {
  if (/\b(?:verification|verify|re-?verify|confirm(?:ed|ing)?|validat\w*|reproduc\w*|prove|dynamic(?:ally)?(?:\s+(?:check|test|validate))?|pocs?|proof[- ]of[- ]concept)\b/i.test(text)) {
    return true;
  }
  // "Re-run the finding" is explicit authorization to run that finding's
  // proof of concept. Requiring the literal word "verification" made the
  // agent queue a run and then refuse to execute it.
  return isRunRequest(text)
    && /\b(?:CR|HI|ME|LO|FN)-\d{2}\b|\bfindings?\b|\bpocs?\b|\bproof[- ]of[- ]concept\b|\bre-?test\b|\bagain\b/i.test(text);
}

export function isProductHelpRequest(text) {
  const value = String(text || "");
  const mentions = /\b(?:helper\s*apk|apk\s*builder|helper\s*app|android\s*scanning)\b/i.test(value);
  const correction = /\b(?:wrong|ignored me|idiot|isn'?t listening|does(?:n't| not) (?:exist|have)|no such menu|literally|functionality in the application)\b/i.test(value);
  const howto = /\b(?:how|where|steps?|instructions?|guide|use|create|build|find|menu|tab)\b/i.test(value);
  return (mentions && (howto || correction)) || /functionality in the application/i.test(value);
}

export function helperBuilderReply(packageName = "the target package shown in the Android scanning tab") {
  return [
    "You're right — I was wrong, and I should not have dismissed it. The review's Android scanning tab contains a Helper APK builder, and you can build the probe yourself there:",
    "1. Open the review and click Android scanning.",
    "2. In Helper APK builder, choose the Operation: Start exported activity for HI-01, Send broadcast for HI-05, or the matching service/provider operation.",
    `3. Set Target package: ${packageName}.`,
    "4. Open Advanced options and set Target component, Permission, Action, and Extras (JSON) for that component.",
    "5. Click Build helper APK.",
    "6. In the helper table click Run to execute it on the selected emulator, and Delete when finished.",
    "The OTA benign/modified APK pair for HI-04 is separate: the verification runner provisions that pair automatically, so the Helper APK builder is not used for it.",
  ].join("\n");
}

export function isApkHandoffReply(text) {
  const value = String(text || "");
  // Guidance about the product's own Helper APK builder is not an APK
  // hand-off; the guard rail must not replace it with the OTA message.
  if (/helper\s*apk|apk\s*builder|android\s*scanning|helper\s*app/i.test(value)) return false;
  if (/can(?:not|'t)\s+build\s+(?:an?\s+)?apk|supply\s+(?:the\s+)?(?:two\s+)?(?:signed\s+)?apk|provide\s+(?:the\s+)?(?:two\s+)?(?:signed\s+)?apk|drop\s+(?:the\s+)?two\s+(?:signed\s+)?apk|\bbenign\b[^.\n]{0,60}\bapk\b|\btampered\b[^.\n]{0,60}\bapk\b|hand\s+you.{0,40}apk/i.test(value)) return true;
  return /\bapk\b/i.test(value)
    && /\b(?:can(?:not|'t)\s+(?:build|supply|provide)|no\s+(?:build|shell)\s+capability|not\s+able\s+to\s+build|only\s+have\s+review\s+actions)\b/i.test(value);
}

export async function askProjectAgent({ projectId, user, message, apply = false, focusReviewId = null, ip = null, sessionToken = null }) {
  const project = findProjectById(projectId);
  if (!project) throw Object.assign(new Error("Project not found."), { status: 404 });
  if (!canAccessProject(user, project.id)) throw Object.assign(new Error("You do not have access to this project."), { status: 403 });
  const text = String(message || "").trim().slice(0, MAX_MESSAGE);
  if (!text) throw Object.assign(new Error("Message cannot be empty."), { status: 400 });
  const reviews = projectReviews(project.id);
  const reviewsById = new Map(reviews.map((review) => [review.id, review]));
  const canManage = canManageProject(user, project.id);
  const mayApply = Boolean(apply) && canManage;
  const scanRequested = /\b(?:restart|rerun|re-run|rescan|scan again|new scan|fresh scan|start\s+(?:a\s+|the\s+)?(?:new\s+)?scan|run\s+(?:a\s+|the\s+)?(?:new\s+)?scan)\b/i.test(text);
  const runRequested = isRunRequest(text);
  const verificationRequested = isVerificationRequest(text);
  const androidScanRequested = /\b(?:android|apk|device|emulator)\b/i.test(text) && /\b(?:scan|checks?|modules?|test|verify|verification)\b/i.test(text);
  const webScanRequested = /\b(?:web|http|url|site|target)\b/i.test(text) && /\b(?:scan|checks?|modules?|test|verify|verification)\b/i.test(text);
  const conversation = getConversation(project.id, user.id);
  const userMessage = {
    role: "user",
    content: text,
    at: new Date().toISOString(),
    focus_review_id: focusReviewId || null,
  };
  const context = buildContext(project, reviews, { focusReviewId });
  const toolHistory = [];
  const investigations = [];
  const appliedInvestigations = [];
  const errors = [];
  const seenInvestigations = new Set();
  const investigationKey = (action) => `${action.type}|${action.review_id || ""}|${action.finding_id || ""}|${action.query || ""}|${action.file || ""}|${action.line_start || ""}|${action.line_end || ""}`;
  const autoActions = autoInvestigationActions(text, reviews, reviewsById, focusReviewId, mayApply);
  for (const action of autoActions) {
    const key = investigationKey(action);
    if (seenInvestigations.has(key)) continue;
    seenInvestigations.add(key);
    try {
      const result = await executeInvestigation(action, { project, reviewsById, user, mayApply, ip });
      toolHistory.push({ action, result });
      investigations.push({
        type: action.type,
        review_id: action.review_id,
        finding_id: action.finding_id || null,
        summary: result.summary,
        applied: Boolean(result.applied),
        conclusive: result.conclusive ?? null,
        verdict: result.verdict || result.disposition?.verdict || null,
        missing_evidence: Array.isArray(result.missing_evidence) ? result.missing_evidence.slice(0, 4) : [],
        next_steps: Array.isArray(result.next_steps) ? result.next_steps.slice(0, 4) : [],
      });
      if (result.applied) {
        appliedInvestigations.push({ type: action.type, status: "applied", summary: result.summary });
      }
    } catch (error) {
      const messageText = String(error?.message || error);
      toolHistory.push({ action, error: messageText });
      investigations.push({
        type: action.type,
        review_id: action.review_id,
        finding_id: action.finding_id || null,
        summary: `Failed: ${messageText}`,
        error: messageText,
      });
    }
  }
  const androidContext = reviews.find((review) => isAndroidPackage(review)) || null;
  const androidPackageName = androidContext?.partial?.apk?.package_name
    || androidContext?.partial?.apk?.package
    || androidContext?.package_name
    || null;
  const productHelp = isProductHelpRequest(text) ? helperBuilderReply(androidPackageName) : null;
  let answer = productHelp ? { reply: productHelp, actions: [], provider: "product-help", model: null } : null;
  const maxSteps = 6;
  const maxInvestigations = 30;
  for (let step = 0; step < maxSteps && !productHelp; step += 1) {
    answer = await callAgentModel(project, context, text, conversation.messages, mayApply, toolHistory);
    const requested = answer.actions.filter((action) => (
      INVESTIGATION_ACTIONS.has(String(action?.type || ""))
      && !seenInvestigations.has(investigationKey(action))
    ));
    if (!requested.length) break;
    for (const action of requested) {
      seenInvestigations.add(investigationKey(action));
      try {
        const result = await executeInvestigation(action, { project, reviewsById, user, mayApply, ip });
        toolHistory.push({ action, result });
        investigations.push({
          type: action.type,
          review_id: action.review_id || null,
          finding_id: action.finding_id || null,
          query: action.query || null,
          file: action.file || null,
          summary: result.summary,
          applied: Boolean(result.applied),
          conclusive: result.conclusive ?? null,
          verdict: result.verdict || result.disposition?.verdict || null,
          missing_evidence: Array.isArray(result.missing_evidence) ? result.missing_evidence.slice(0, 4) : [],
          next_steps: Array.isArray(result.next_steps) ? result.next_steps.slice(0, 4) : [],
        });
        if (result.applied) {
          appliedInvestigations.push({ type: action.type, status: "applied", summary: result.summary });
        }
      } catch (error) {
        const message = String(error?.message || error);
        toolHistory.push({ action, error: message });
        investigations.push({
          type: action.type,
          review_id: action.review_id || null,
          finding_id: action.finding_id || null,
          summary: `Failed: ${message}`,
          error: message,
        });
      }
    }
    if (step === maxSteps - 1 || investigations.length >= maxInvestigations) {
      answer = { ...answer, actions: [] };
      break;
    }
  }
  const conclusive = investigations.filter((item) => item.verdict === "confirmed" || item.verdict === "downgraded" || item.verdict === "false_positive");
  const revalidated = investigations.filter((item) => item.type === "revalidate_finding" && !item.error);
  const unresolved = revalidated.filter((item) => !["confirmed", "downgraded", "false_positive"].includes(String(item.verdict || "")));
  if (investigations.length) {
    const lines = [];
    if (conclusive.length) lines.push(`Resolved: ${conclusive.map((item) => item.summary).join(" ")}`);
    if (unresolved.length) {
      const unresolvedLines = unresolved.map((item) => {
        const missing = (item.missing_evidence || []).filter(Boolean).slice(0, 2).join(" ");
        return `${item.finding_id || "finding"}: ${item.summary}${missing ? ` Missing: ${missing}` : ""}`;
      });
      lines.push(`Still unresolved: ${unresolvedLines.join(" ")}`);
    }
    if (!lines.length && revalidated.length) {
      lines.push(`I completed ${revalidated.length} targeted validation${revalidated.length === 1 ? "" : "s"}; none produced a conclusive disposition.`);
    }
    const runProposed = (answer?.actions || []).some((action) => RUN_ACTION_TYPES.has(String(action?.type || "")));
    if (lines.length && !runProposed) {
      lines.push("No full scan was started.");
    }
    if (lines.length) {
      const generic = !answer?.reply || /^(?:investigat|i will|checking|attempt|the following)/i.test(String(answer.reply).trim());
      answer = {
        ...(answer || {}),
        reply: `${generic ? "" : `${answer.reply}\n\n`}${lines.join("\n")}`.trim(),
        actions: generic ? [] : (answer?.actions || []),
      };
    }
  }
  // Guard rail: the agent must never hand the APK/checksum setup back to the
  // operator. The verifier provisions those artifacts itself.
  const mentionedFindingIds = [...new Set((text.match(/\b(?:CR|HI|ME|LO|FN)-\d{2}\b/gi) || []).map((id) => id.toUpperCase()))];
  const androidReview = reviews.find((review) => isAndroidPackage(review)) || null;
  if (androidReview && !productHelp && isApkHandoffReply(String(answer?.reply || ""))) {
    const findings = (readFindings(androidReview)?.document?.findings || []);
    const ids = mentionedFindingIds.filter((id) => findings.some((finding) => finding.id === id));
    const scope = ids.length ? ids.join(", ") : "the affected finding";
    const existingRun = (answer?.actions || []).some((action) => String(action?.type || "") === "run_verification");
    const canRun = mayApply && verificationRequested && ids.length > 0;
    const runAction = { type: "run_verification", review_id: androidReview.id, finding_ids: ids, allow_state_changing: true };
    const dyn = androidReview.dynamic || {};
    const dynResults = Array.isArray(dyn.results) ? dyn.results : [];
    const relevant = ids.length ? dynResults.filter((result) => ids.includes(result.id)) : dynResults;
    const pending = ["running", "queued"].includes(String(dyn.status || ""));
    const hasFinalResult = relevant.length > 0 && !pending;
    const needsRun = !relevant.length
      || relevant.some((result) => ["inconclusive", "failed", "skipped", "prepared"].includes(String(result.status)));
    const statusLines = [];
    if (dyn.status) {
      statusLines.push(`Latest dynamic verification: ${dyn.status}${dyn.started_at ? ` (started ${dyn.started_at})` : ""}.`);
    }
    if (relevant.length) {
      statusLines.push(...relevant.slice(0, 4).map((result) => (
        `${result.id}: ${result.status}${result.reason ? ` — ${String(result.reason).slice(0, 240)}` : ""}`
      )));
    } else if (pending) {
      statusLines.push(`No result yet for ${scope}; the run is still in progress.`);
    } else {
      statusLines.push(`No dynamic result exists yet for ${scope}.`);
    }
    answer = {
      ...(answer || {}),
      reply: [
        "I don't need you to supply APKs or checksums. The verifier builds and signs a benign build and a modified build, computes both SHA-256 digests, serves the modified build to the emulator, and drives the update handler on the device.",
        ...statusLines,
        canRun && needsRun && !existingRun
          ? `I've queued the runtime verification for ${scope}.`
          : !hasFinalResult && !canRun
            ? mayApply
              ? `Say "run ${scope}" and I'll queue it.`
              : `Enable Allow changes, then ask me to run ${scope}.`
            : "",
      ].filter(Boolean).join(" "),
      actions: canRun && needsRun && !existingRun
        ? [...(answer?.actions || []).filter((action) => !INVESTIGATION_ACTIONS.has(String(action?.type || ""))), runAction]
        : (answer?.actions || []),
    };
  }
  const finalActions = (answer?.actions || []).filter((action) => !INVESTIGATION_ACTIONS.has(String(action?.type || "")));

  const validated = [];
  for (const action of finalActions) {
    try {
      validated.push(validateAction(action, project, reviewsById, {
        scanRequested,
        runRequested,
        verificationRequested,
        androidScanRequested,
        webScanRequested,
        text,
      }));
    } catch (error) {
      errors.push(String(error?.message || error));
    }
  }

  const applied = [...appliedInvestigations];
  if (mayApply) {
    for (const action of validated) {
      try {
        applied.push(await applyAction(action, project, user, ip, sessionToken));
      } catch (error) {
        errors.push(String(error?.message || error));
      }
    }
  } else if (apply && !canManage) {
    errors.push("You can review proposed actions, but only a project owner or administrator can apply changes.");
  }

  const assistantMessage = {
    role: "assistant",
    content: answer.reply,
    actions: validated.map((action) => {
      if (action.type === "update_project") return { type: action.type, fields: action.fields };
      if (action.type === "update_review_context") return { type: action.type, review_id: action.review.id, context_note: action.context_note };
      if (action.type === "add_finding_evidence") return { type: action.type, review_id: action.review.id, finding_id: action.finding_id, notes: action.notes };
      if (action.type === "set_finding_false_positive") return { type: action.type, review_id: action.review.id, finding_id: action.finding_id, false_positive: action.false_positive, reason: action.reason };
      if (action.type === "run_verification") return { type: action.type, review_id: action.review.id, finding_ids: action.finding_ids, target: action.target || (isAndroidPackage(action.review) ? "Android local emulator" : null), allow_state_changing: action.allow_state_changing };
      if (action.type === "run_android_scan") return { type: action.type, review_id: action.review.id, modules: action.modules, device_mode: action.device_mode, api_level: action.api_level, allow_state_changing: action.allow_state_changing };
      if (action.type === "run_web_scan") return { type: action.type, review_id: action.review.id, modules: action.modules, target: action.target, allow_state_changing: action.allow_state_changing };
      return { type: action.type, review_id: action.review.id, finding_id: action.finding_id, fields: action.fields };
    }),
    applied,
    investigations,
    errors,
    can_apply: canManage,
    provider: answer.provider,
    model: answer.model,
    applied_on_request: mayApply,
    at: new Date().toISOString(),
  };
  appendMessages(project.id, user.id, [userMessage, assistantMessage]);
  return {
    reply: answer.reply,
    actions: assistantMessage.actions,
    applied,
    investigations,
    errors,
    can_apply: canManage,
    applied_on_request: mayApply,
    provider: answer.provider,
    model: answer.model,
    conversation: getConversation(project.id, user.id),
  };
}

export function resetProjectAgent({ projectId, user }) {
  const project = findProjectById(projectId);
  if (!project) throw Object.assign(new Error("Project not found."), { status: 404 });
  if (!canAccessProject(user, project.id)) throw Object.assign(new Error("You do not have access to this project."), { status: 403 });
  clearConversation(project.id, user.id);
  return getProjectAgentState({ projectId, user });
}
