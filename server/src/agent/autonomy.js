import fs from "node:fs";
import path from "node:path";
import { config } from "../config.js";
import { createSession, findUserById } from "../accounts.js";
import { diagnoseDynamicFailure } from "../dynamic/diagnose.js";

const FILE = path.join(config.dataDir, "agent-followups.json");

function load() {
  try {
    const parsed = JSON.parse(fs.readFileSync(FILE, "utf8"));
    return Array.isArray(parsed?.followups) ? parsed.followups : [];
  } catch {
    return [];
  }
}

function save(followups) {
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  const temporary = `${FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify({ followups }, null, 2)}\n`, "utf8");
  fs.renameSync(temporary, FILE);
}

function recordId({ projectId, userId, reviewId }) {
  return `${projectId}:${userId}:${reviewId}`;
}

export function startAgentFollowUp({ projectId, userId, reviewId, findingIds = [], allowStateChanging = false }) {
  if (!config.agentFollowUpEnabled || !projectId || !userId || !reviewId) return null;
  const followups = load();
  const id = recordId({ projectId, userId, reviewId });
  let record = followups.find((item) => item.id === id);
  const now = new Date().toISOString();
  if (!record) {
    record = {
      id,
      projectId,
      userId,
      reviewId,
      findingIds,
      allowStateChanging: Boolean(allowStateChanging),
      attempts: 0,
      maxAttempts: config.agentFollowUpMaxAttempts,
      status: "running",
      started_at: now,
      updated_at: now,
    };
    followups.push(record);
  } else {
    record.findingIds = findingIds.length ? findingIds : record.findingIds;
    record.allowStateChanging = record.allowStateChanging || Boolean(allowStateChanging);
    record.updated_at = now;
    if (record.status !== "running") {
      record.status = "running";
      record.attempts = 0;
      record.started_at = now;
    }
  }
  save(followups);
  return record;
}

export function getAgentFollowUp(reviewId) {
  return load().find((item) => item.reviewId === reviewId && item.status === "running") || null;
}

export function finishAgentFollowUp(reviewId, status = "concluded") {
  const followups = load();
  const record = followups.find((item) => item.reviewId === reviewId && item.status === "running");
  if (!record) return null;
  record.status = status;
  record.updated_at = new Date().toISOString();
  save(followups);
  return record;
}

function readFindings(review) {
  if (!review?.findings_path) return [];
  try {
    const file = path.isAbsolute(review.findings_path)
      ? review.findings_path
      : path.join(config.dataDir, review.findings_path);
    const document = JSON.parse(fs.readFileSync(file, "utf8"));
    return Array.isArray(document.findings) ? document.findings : [];
  } catch {
    return [];
  }
}

function resultLine(finding, dynamicResult = null) {
  const dynamic = finding.dynamic_validation || {};
  const markers = dynamic.probe_markers
    ? ` markers=${JSON.stringify(dynamic.probe_markers)}`
    : "";
  const output = dynamic.probe_output
    ? ` output=${String(dynamic.probe_output).replace(/\s+/g, " ").slice(0, 700)}`
    : "";
  const diagnosis = dynamicResult ? diagnoseDynamicFailure(dynamicResult) : null;
  const diagnosisLine = diagnosis
    ? `\n  diagnosis=${diagnosis.stage}/${diagnosis.marker}: ${diagnosis.remediation}`
    : "";
  return `${finding.id}: ${dynamic.status || "no result"} — ${String(dynamic.reason || "").slice(0, 500)}${markers}${output}${diagnosisLine}`;
}

/**
 * After a verification finishes, give the agent another turn with the actual
 * result so it can adapt and retry instead of handing the problem back to the
 * user. Bounded by maxAttempts per user request.
 */
export async function continueAgentAfterVerification({ reviewId, store, logger = console }) {
  if (!config.agentFollowUpEnabled) return null;
  const record = getAgentFollowUp(reviewId);
  if (!record) return null;
  if (Date.now() - Date.parse(record.started_at) > config.agentFollowUpTtlMs) {
    finishAgentFollowUp(reviewId, "expired");
    return null;
  }
  const review = store.get(reviewId);
  if (!review) return null;
  const findings = readFindings(review);
  const selected = record.findingIds.length
    ? findings.filter((finding) => record.findingIds.includes(finding.id))
    : findings.filter((finding) => finding.proof_of_concept && !finding.false_positive);
  const unresolved = selected.filter((finding) => !["confirmed", "not_reproduced"].includes(String(finding.dynamic_validation?.status || "")));
  if (!unresolved.length) {
    finishAgentFollowUp(reviewId, "resolved");
    return null;
  }
  if (record.attempts >= record.maxAttempts) {
    finishAgentFollowUp(reviewId, "exhausted");
    store.log(reviewId, "warn", `Automatic verification follow-up stopped after ${record.attempts} attempt(s); the remaining findings need a different environment or a manual decision.`);
    return null;
  }
  const user = findUserById(record.userId);
  if (!user) {
    finishAgentFollowUp(reviewId, "user-missing");
    return null;
  }
  record.attempts += 1;
  record.updated_at = new Date().toISOString();
  const followups = load();
  const stored = followups.find((item) => item.id === record.id);
  if (stored) {
    stored.attempts = record.attempts;
    stored.updated_at = record.updated_at;
    save(followups);
  }
  const dynamicById = new Map(
    (Array.isArray(review.dynamic?.results) ? review.dynamic.results : []).map((result) => [String(result.id), result]),
  );
  const lines = unresolved.slice(0, 4).map((finding) => resultLine(finding, dynamicById.get(String(finding.id)))).join("\n");
  for (const finding of unresolved.slice(0, 4)) {
    const dynamicResult = dynamicById.get(String(finding.id));
    if (!dynamicResult) continue;
    const diagnosis = diagnoseDynamicFailure(dynamicResult);
    store.log(reviewId, "info", `Dynamic diagnosis: ${finding.id} — ${diagnosis.stage}/${diagnosis.marker}. ${diagnosis.remediation}`);
  }
  const message = [
    `Automatic follow-up ${record.attempts}/${record.maxAttempts} for the verification you requested. No action is needed from the user.`,
    `Results:\n${lines}`,
    "Continue autonomously: read the probe output and reason, identify the exact failing stage (install, launch, attach, trigger, marker), and try a concrete alternative before concluding. You may inspect the source/finding, adjust the target finding or API level, and queue another verification. Do not ask the user for APKs, checksums, servers, or manual setup. Stop only when the finding is confirmed, not reproduced, or you have genuinely exhausted the approaches available to you.",
  ].join("\n\n");
  try {
    const token = createSession(user.id, user.org_id || null);
    const { askProjectAgent } = await import("./project-agent.js");
    const response = await askProjectAgent({
      projectId: record.projectId,
      user,
      message,
      // The original action was applied, so the user already granted changes for this request.
      apply: true,
      focusReviewId: reviewId,
      ip: null,
      sessionToken: token,
    });
    const queued = (response.actions || []).some((action) => action.type === "run_verification");
    const active = ["queued", "running"].includes(String(store.get(reviewId)?.dynamic?.status || ""));
    // The model may queue the retry during an intermediate step and then give
    // a final answer with no action. Keep the follow-up open while a run is
    // active so its completion triggers the next turn.
    if (!queued && !active) finishAgentFollowUp(reviewId, "concluded");
    return response;
  } catch (error) {
    logger.error(`[agent-autonomy] ${reviewId}: ${error?.message || error}`);
    finishAgentFollowUp(reviewId, "failed");
    return null;
  }
}
