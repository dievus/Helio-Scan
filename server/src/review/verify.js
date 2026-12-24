import { binderProbeReturnedData } from "../dynamic/binder-reply.js";
import fs from "node:fs";
import path from "node:path";
import { config, reviewDir } from "../config.js";
import { ingestReviewFindings } from "../library.js";
import { renderHtmlReport } from "./report.js";
import { ensureBasicPocs, isFabricatedBrowserPoc, isSyntheticBasicPoc } from "./enrich.js";
import { refreshSummary } from "./findings.js";
import { applyRuntimeConfirmation } from "./runtime-severity.js";
import { attachCvssScores } from "./cvss.js";
import {
  abortableSleep,
  abortError,
  buildHttpPoC,
  normalizeTarget,
  parseCurl,
  replacePlaceholders,
  runHttpPoC,
  CREDENTIAL_VALUES,
} from "../dynamic/http-runner.js";
import { buildAndroidPoC, runAndroidPoC, runAndroidTlsProxyCheck, androidAttackerHost, androidAttackerResult, androidDeviceUninstall } from "../dynamic/android-runner.js";
import { nativeGateHints } from "../dynamic/android-suite.js";
import { buildHelperApk, helperSpecFromFinding, helperSpecFromAmStart, runHelperProbe, needsBenignApk, buildBenignApkPair } from "../dynamic/helper-apk.js";
import { buildBrowserPoC, runBrowserPoC } from "../dynamic/browser-runner.js";
import { isSsrfFinding, runSsrfProbes } from "../dynamic/ssrf.js";
import { captureRuntimeSecrets, captureSecretHit } from "../vault-capture.js";
import { mergeSecretEntries, scrubDocument } from "../secrets/firewall.js";
import { credentialMarkerMap, reviewCredentialEntries, reviewSecretIndex } from "../secrets/ai-access.js";
import { resolveCredentialMarkersDeep } from "../dynamic/credential-markers.js";
import { findProjectById } from "../accounts.js";

export { normalizeTarget, parseCurl, replacePlaceholders };
export { isSyntheticBasicPoc };

function artifactPath(id) {
  return path.join(reviewDir(id), "dynamic-evidence.json");
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function decodeUiText(value) {
  return String(value || "")
    .replace(/&#10;/g, "\n")
    .replace(/&#9;/g, "\t")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function summarizeUiXml(xml) {
  const text = String(xml || "");
  const texts = [...text.matchAll(/text="([^"]*)"/g)].map((match) => decodeUiText(match[1]).trim()).filter(Boolean);
  const descs = [...text.matchAll(/content-desc="([^"]*)"/g)].map((match) => decodeUiText(match[1]).trim()).filter(Boolean);
  const labels = [...new Set([...texts, ...descs])].slice(0, 8);
  if (labels.length) return `Captured UI text: ${labels.map((item) => JSON.stringify(item.slice(0, 120))).join(", ")}`;
  const nodes = (text.match(/<node\b/g) || []).length;
  return nodes ? `Captured UI rendered ${nodes} node(s) with no visible text.` : "";
}

export function sanitizeUiText(value) {
  const raw = String(value || "");
  if (!/(?:<\?xml|<hierarchy|<node\b)/i.test(raw)) return raw;
  const start = raw.search(/<\?xml|<hierarchy|<node\b/i);
  const prefix = raw.slice(0, start).replace(/Captured UI:\s*$/i, "").trim();
  const summary = summarizeUiXml(raw.slice(start)) || "Captured UI captured no readable text.";
  return prefix ? `${prefix} ${summary}` : summary;
}

export function condenseAndroidUiOutput(stdout) {
  const text = String(stdout || "");
  if (!/<hierarchy|<node/i.test(text)) {
    const plain = text.match(/uid=\d+\([^)]*\)\s+gid=\d+\([^)]*\)[^\n]*/i);
    return plain ? `Relevant output:\n${plain[0].slice(0, 1800)}` : text;
  }
  const texts = [...text.matchAll(/text="([^"]*)"/g)].map((match) => decodeUiText(match[1]));
  const matched = texts.find((value) => /uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(value))
    || texts.find((value) => /Row:\s*\d+|SQLiteException|No result found|HELIOSCAN|Error while accessing provider/i.test(value));
  if (matched) return `Relevant output:\n${matched.slice(0, 1800)}`;
  return summarizeUiXml(text) || "Captured UI produced no readable output.";
}

export function helperCaptureKind(result) {
  const evidence = result?.evidence || {};
  if (evidence.capture_kind) return evidence.capture_kind;
  if (evidence.captured_app_data) return "target_data";
  if (evidence.effect?.type === "ui_output") return "ui_output";
  return "probe_status";
}

export function helperCallbackSuffix(result) {
  if (!result?.evidence?.exfil) return "";
  const kind = helperCaptureKind(result);
  if (kind === "target_data") return " The helper callback delivered target-derived data to HelioScan.";
  if (kind === "ui_output") return " The helper callback delivered the observed UI output to HelioScan.";
  return " HelioScan received the helper's probe-status callback; the payload contains no target data.";
}

function appendHelperCallback(reason, result) {
  if (!result?.evidence?.exfil) return reason;
  if (/helper callback delivered|probe-status callback/i.test(String(reason || ""))) return reason;
  return `${reason}${helperCallbackSuffix(result)}`;
}

function isAuthorizationPrecondition(text) {
  const value = String(text || "");
  return /\b(?:written|explicit|prior|documented|signed)?\s*(?:authorization|authorisation|consent|approval)\b/i.test(value)
    || /\bpermission to test\b/i.test(value)
    || /\bauthorized (?:testing|test|penetration|assessment)\b/i.test(value);
}

export function environmentBlockers(poc) {
  return (Array.isArray(poc?.preconditions) ? poc.preconditions : [])
    .map((item) => String(item || "").trim())
    .filter((item) => item && !isAuthorizationPrecondition(item));
}

export function isAndroidTlsProxyPoc(finding, poc) {
  const findingText = `${finding?.title || ""} ${finding?.impact || ""}`;
  const text = `${findingText} ${poc?.title || ""} ${poc?.expected_vulnerable || ""} ${poc?.code || ""}`;
  const pinningClaim = /\b(?:certificate pinning|ssl pinning|tls pinning|network security config(?:uration)?)\b/i.test(findingText)
    || /\bpinning\b/i.test(String(finding?.title || ""));
  const proxyClaim = /\b(?:proxy|mitm|intercept|tls|ssl|https|ca\b|certificate)\b/i.test(text);
  return pinningClaim && proxyClaim;
}

async function waitForAttackerPageResult(reviewId, token, signal) {
  const deadline = Date.now() + 25000;
  while (Date.now() < deadline) {
    if (signal?.aborted) throw abortError();
    try {
      const payload = await androidAttackerResult(reviewId, token, { signal });
      if (payload?.received) return payload;
    } catch { /* keep polling until the page posts or the wait expires */ }
    await abortableSleep(500, signal);
  }
  return null;
}

async function applyAttackerPageResult({ reviewId, result, attackerPage, signal }) {
  if (!attackerPage?.token || !result) return result;
  const collected = await waitForAttackerPageResult(reviewId, attackerPage.token, signal);
  const helperUsed = Boolean(result.evidence?.helper);
  if (collected?.received) {
    let data = collected.body;
    if (!data && collected.raw) {
      try { data = JSON.parse(collected.raw); } catch { data = null; }
    }
    const files = Array.isArray(data?.files) ? data.files : [];
    const readable = files.filter((item) => item
      && typeof item.content === "string"
      && item.content.trim().length > 0
      && !/^error:/i.test(item.content.trim()));
    const tokenValue = typeof data?.token === "string" ? data.token : "";
    const launchText = helperUsed
      ? "The helper APK (different package) launched the exported activity with the hosted URL; the attacker page loaded in its WebView and"
      : "The auto-hosted attacker page loaded in the exported WebView and";
    if (data?.bridge_present === true && (readable.length > 0 || tokenValue.length > 0)) {
      result.status = "confirmed";
      result.reason = `${launchText} executed JavaScript against DocumentBridge: getToken()${tokenValue ? " returned a stored token" : " executed (returned empty)"}${readable.length ? `; readFile() returned ${readable.length} app-private file(s)` : ""}. The exfiltrated page result was received by HelioScan.`;
    } else if (data?.bridge_present === true && data?.token_called === true) {
      result.status = "inconclusive";
      result.reason = `${helperUsed ? "The helper APK launched the exported activity and the attacker page" : "The attacker page"} executed in the WebView and called DocumentBridge, but the bridge returned no stored token or readable app-private file.`;
    } else {
      result.status = "inconclusive";
      result.reason = `${helperUsed ? "The helper APK launched the exported activity, but the attacker page" : "The attacker page"} loaded without reaching the exported DocumentBridge interface.`;
    }
    const priorExfil = result.evidence?.exfil || null;
    const capturedTargetData = Boolean(data?.bridge_present === true && (readable.length > 0 || tokenValue.length > 0));
    result.evidence = {
      ...(result.evidence || {}),
      ...(priorExfil ? { helper_exfil: priorExfil } : {}),
      capture_kind: capturedTargetData ? "target_data" : "probe_status",
      captured_app_data: capturedTargetData,
      attacker_page: { url: attackerPage.url, result: data || null, received_at: collected.received_at },
      exfil: {
        helper_package: result.evidence?.helper?.package_name || null,
        via: "attacker_page_webview",
        body: data || { raw: collected.raw || "" },
        received_at: collected.received_at,
      },
    };
  } else {
    result.status = "inconclusive";
    result.reason = helperUsed
      ? "The helper APK launched the exported activity, but no attacker-page result reached HelioScan; URL loading and JavaScript bridge execution were not confirmed."
      : "The exported activity started, but no attacker-page result reached HelioScan; URL loading and JavaScript bridge execution were not confirmed.";
  }
  return result;
}

function discoverProviderUri(dataUri, document) {
  const text = String(dataUri || "");
  const authority = (text.match(/^content:\/\/([^/]+)/i) || [])[1];
  if (!authority) return text;
  if (/^content:\/\/[^/]+\/.+/i.test(text)) return text;
  const haystack = JSON.stringify(document?.findings || []);
  const escaped = authority.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const matches = [...haystack.matchAll(new RegExp(`content://${escaped}/[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]+`, "g"))]
    .map((match) => match[0].replace(/\\+$/, ""))
    .filter((item) => item.length > `content://${authority}/`.length);
  return matches.sort((a, b) => a.length - b.length)[0] || text;
}

function downgradeUnprovenAndroidClaim(finding, result) {
  if (!result || result.status !== "confirmed") return result;
  const claim = `${finding?.title || ""} ${finding?.impact || ""}`;
  if (/bindable|bind service|binder|aidl/i.test(claim) && /\bservice\b/i.test(claim) && !/\bactivity\b/i.test(claim)) {
    const commands = Array.isArray(result.evidence?.commands) ? result.evidence.commands : [];
    const bound = Boolean(result.evidence?.helper)
      || commands.some((command) => /(?:^|\s)(?:am\s+bind|service\s+call|cmd\s+\S+\s+service|bindService)/i.test((command.argv || []).join(" ")));
    if (!bound) {
      result.status = "inconclusive";
      result.reason = "The exported service was started, but no client bound to it. Starting a service does not prove bindable/Binder access; use the helper APK bind probe or a Binder transaction.";
    }
  }
  return result;
}

export function androidScanHttpConfirmation(finding) {
  const candidates = [finding?.dynamic_validation, finding?.android_scan_validation].filter(Boolean);
  return candidates.find((validation) => (
    validation.status === "confirmed"
    && (validation.kind === "android_scan" || validation.runner === "android")
  )) || null;
}

function androidBrowserHasAdbPoc(poc) {
  if (!poc || poc.type !== "browser") return false;
  const code = String(poc.code || "");
  if (/(?:^|\r?\n)\s*adb\s+/i.test(code)) return true;
  const commands = Array.isArray(poc.request?.commands) ? poc.request.commands : [];
  return commands.some((command) => {
    if (Array.isArray(command?.argv)) return command.argv[0] === "adb" || command.argv[0] === "shell";
    const text = String(command?.command || command?.code || "");
    return /(?:^|\r?\n)\s*adb\s+/i.test(text);
  });
}

export function dynamicCandidatePlan(candidates = []) {
  const plan = [];
  const seen = new Set();
  for (const finding of Array.isArray(candidates) ? candidates : []) {
    const id = finding?.id;
    if (!id || seen.has(id)) continue;
    seen.add(id);
    plan.push({
      id,
      severity: finding.severity || "medium",
      title: finding.title || id,
    });
  }
  return plan;
}

export async function runDynamicVerification(id, { store, requestConfig = {} }) {
  const review = store.get(id);
  if (!review) throw new Error("Review not found.");
  if (review.status !== "completed") throw new Error("Only completed reviews can be dynamically verified.");
  if (!review.findings_path) throw new Error("Findings are not available for this review.");
  if (requestConfig.authorization !== true) throw new Error("Authorization confirmation is required.");
  if (requestConfig.signal?.aborted) {
    store.update(id, {
      dynamic: {
        ...(review.dynamic || {}),
        status: "cancelled",
        completed_at: new Date().toISOString(),
        error: "Verification cancelled.",
        cancel_requested: false,
      },
    });
    store.log(id, "warn", "Dynamic verification cancelled before starting.");
    return { counts: null, results: [], evidenceFile: null };
  }
  if (review.dynamic?.cancel_requested) {
    store.update(id, {
      dynamic: {
        ...review.dynamic,
        status: "cancelled",
        completed_at: new Date().toISOString(),
        error: "Verification cancelled.",
        cancel_requested: false,
      },
    });
    store.log(id, "warn", "Dynamic verification cancelled before starting.");
    return { counts: null, results: [], evidenceFile: null };
  }

  const androidPackage = /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""));
  const localAndroidTarget = { href: "android://local-emulator", origin: null, basePath: "" };
  const target = !requestConfig.target
    ? (androidPackage ? localAndroidTarget : normalizeTarget(requestConfig.target))
    : String(requestConfig.target).startsWith("android://")
      ? localAndroidTarget
      : normalizeTarget(requestConfig.target);
  const targetSupportsHttp = /^https?:/i.test(String(target.href || ""));
  const allowStateChanging = Boolean(requestConfig.allow_state_changing);
  const variables = requestConfig.variables && typeof requestConfig.variables === "object" ? { ...requestConfig.variables } : {};
  const defaultHeaders = requestConfig.headers && typeof requestConfig.headers === "object" ? requestConfig.headers : {};
  const project = review.project_id ? findProjectById(review.project_id) : null;
  const allowCredentialUse = Boolean(project?.allow_ai_credentials_and_secrets || review.ai_secret_access);
  let credentialSecretIndex = null;
  if (allowCredentialUse) {
    const credentialMap = credentialMarkerMap(reviewCredentialEntries({ reviewId: id }));
    if (Object.keys(credentialMap).length) {
      Object.defineProperty(variables, CREDENTIAL_VALUES, { value: credentialMap, enumerable: true, configurable: true });
    }
    credentialSecretIndex = reviewSecretIndex(id);
  }
  const maxRequests = Math.min(
    Math.max(1, Number(requestConfig.max_requests) || config.dynamicMaxRequests),
    config.dynamicMaxRequests,
  );
  const startedAt = new Date().toISOString();
  const findingsFile = path.resolve(config.dataDir, review.findings_path);
  const contextFile = path.join(reviewDir(id), "context.json");
  let document;
  let context;
  let findings;
  let candidates;
  try {
    document = readJson(findingsFile);
    context = fs.existsSync(contextFile) ? readJson(contextFile) : {};
    if (context && typeof context === "object") context.review_id = id;
    findings = Array.isArray(document.findings) ? document.findings : [];
    for (const finding of findings) {
      if (finding?.proof_of_concept && isFabricatedBrowserPoc(finding.proof_of_concept)) {
        delete finding.proof_of_concept;
      }
    }
    try {
      ensureBasicPocs(findings, { ...context, review_id: id });
    } catch {
      // Basic PoC synthesis is best effort; existing PoCs still run.
    }
    const androidRunnable = (finding) => {
      if (isSyntheticBasicPoc(finding)) return false;
      const poc = finding?.proof_of_concept || {};
      if (poc.type === "adb") {
        return Boolean(String(poc.code || "").trim() || (Array.isArray(poc.request?.commands) && poc.request.commands.length) || (Array.isArray(poc.commands) && poc.commands.length));
      }
      if (poc.type === "manual") {
        const structured = (Array.isArray(poc.request?.commands) && poc.request.commands.length > 0)
          || (Array.isArray(poc.commands) && poc.commands.length > 0);
        if (structured) return true;
        if (/(?:^|\r?\n)\s*(?:adb|apksigner|keytool)\b/i.test(String(poc.code || ""))) return true;
        try { return Boolean(helperSpecFromFinding(finding, context)); } catch { return false; }
      }
      if (poc.type === "browser") return androidBrowserHasAdbPoc(poc);
      if (poc.type === "http") return Boolean(androidScanHttpConfirmation(finding));
      if (poc.type === "frida") return finding.android_scan_validation?.status === "confirmed" || finding.dynamic_validation?.status === "confirmed";
      return false;
    };
    candidates = findings
      .filter((finding) => finding.proof_of_concept && !finding.false_positive)
      // Only queue checks that actually have a runnable on-device PoC (or a
      // confirmed scan result to reuse). Findings with only manual prose,
      // browser DOM stubs, or HTTP curls cannot execute on android:// and used
      // to flood Verification results with skipped rows.
      .filter((finding) => targetSupportsHttp || (Boolean(androidPackage) && androidRunnable(finding)))
      .sort((a, b) => {
        const order = { critical: 0, high: 1, medium: 2, low: 3 };
        return (order[a.severity] ?? 9) - (order[b.severity] ?? 9);
      });
  } catch (error) {
    const message = String(error?.message || error).slice(0, 2000);
    store.update(id, {
      dynamic: {
        status: "failed",
        target: target.href,
        started_at: startedAt,
        completed_at: new Date().toISOString(),
        counts: null,
        results: [],
        error: `Could not load review data: ${message}`,
        cancel_requested: false,
      },
    });
    store.log(id, "error", `Dynamic verification failed to load review data: ${message}`);
    throw error;
  }

  const counts = { total: 0, confirmed: 0, not_reproduced: 0, inconclusive: 0, skipped: 0, failed: 0 };
  const results = [];
  const seenPocs = new Map();
  const evidenceResults = [];
  const totalFindings = candidates.length;
  const candidatePlan = dynamicCandidatePlan(candidates);
  const androidCleanupPackage = androidPackage ? String(context?.apk?.package || "").trim() : "";
  let androidCleanupDone = !androidCleanupPackage;
  const cleanupAndroidApp = async () => {
    if (androidCleanupDone) return;
    androidCleanupDone = true;
    await androidDeviceUninstall(id, androidCleanupPackage).catch(() => null);
  };
  const progressState = (current = null) => ({
    completed: results.length,
    total: totalFindings,
    current,
  });
  const activeFindingsSummary = () => {
    const activeCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const item of Array.isArray(document.findings) ? document.findings : []) {
      if (!item || item.false_positive || item.status === "accepted") continue;
      if (activeCounts[item.severity] != null) activeCounts[item.severity] += 1;
    }
    return {
      counts: activeCounts,
      findings_preview: (Array.isArray(document.findings) ? document.findings : []).slice(0, 12).map((item) => ({
        id: item.id, severity: item.severity, title: item.title, status: item.status,
      })),
    };
  };
  const finalizePartial = async (currentDynamic, { finalStatus, finalError, timedOut, cancelled }) => {
    await cleanupAndroidApp();
    const completedAt = new Date().toISOString();
    const evidence = {
      generated_at: completedAt,
      target: target.href,
      authorization: "The requester confirmed authorization to test this target.",
      allow_state_changing: allowStateChanging,
      cancelled,
      timed_out: timedOut,
      counts,
      results: evidenceResults,
    };
    const evidenceFile = artifactPath(id);
    fs.writeFileSync(evidenceFile, `${JSON.stringify(evidence, null, 2)}\n`, "utf8");
    attachCvssScores(Array.isArray(document.findings) ? document.findings : [], { refresh: true });
    refreshSummary(document);
    fs.writeFileSync(findingsFile, `${JSON.stringify(document, null, 2)}\n`, "utf8");
    try {
      ingestReviewFindings({ review: store.get(id) || review, document });
    } catch {
      // Automatic library learning must not fail the verification result.
    }
    renderHtmlReport({ reviewDir: reviewDir(id), document, context });
    const summary = activeFindingsSummary();
    store.update(id, {
      dynamic: {
        ...(currentDynamic || {}),
        status: finalStatus,
        completed_at: completedAt,
        counts,
        results: results.slice(0, 50),
        progress: progressState(),
        plan: Array.isArray(currentDynamic?.plan) ? currentDynamic.plan : candidatePlan,
        error: finalError,
        cancel_requested: false,
        timed_out: false,
      },
      counts: summary.counts,
      findings_preview: summary.findings_preview,
      report_updated_at: completedAt,
      dynamic_path: path.relative(config.dataDir, evidenceFile),
    });
    store.log(id, timedOut ? "error" : "warn",
      timedOut
        ? `Dynamic verification stopped at its time limit with ${results.length} result(s); partial evidence saved.`
        : `Dynamic verification cancelled with ${results.length} result(s); partial evidence saved.`);
    return { counts, results, evidenceFile };
  };

  store.update(id, {
    dynamic: {
      status: "running",
      target: target.href,
      started_at: startedAt,
      completed_at: null,
      counts: { ...counts },
      results: [],
      progress: progressState(),
      plan: candidatePlan,
      error: null,
      cancel_requested: false,
    },
  });
  store.log(id, "stage", "Dynamic verification started.");
  store.log(id, "info", `Dynamic target: ${target.href}. Read-only probes only${allowStateChanging ? " plus approved state-changing probes" : ""}.`);

  try {
    for (const finding of candidates) {
      const live = store.get(id);
      if (!live || live.dynamic?.cancel_requested) {
        const timedOut = Boolean(live?.dynamic?.timed_out);
        return finalizePartial(live?.dynamic || {}, {
          finalStatus: timedOut ? "failed" : "cancelled",
          finalError: timedOut
            ? (live?.dynamic?.error || "Dynamic verification timed out.")
            : "Verification cancelled.",
          timedOut,
          cancelled: !timedOut,
        });
      }
      if (requestConfig.signal?.aborted) throw abortError();
      if (live?.dynamic?.status === "running") {
        store.update(id, {
          dynamic: {
            ...live.dynamic,
            counts: { ...counts },
            results: results.slice(0, 50),
            progress: progressState({ id: finding.id, title: finding.title }),
          },
        });
      }
      if (counts.total >= maxRequests) {
        finding.dynamic_validation = {
          status: "skipped",
          reason: "Request limit reached.",
          checked_at: new Date().toISOString(),
        };
        results.push({
          id: finding.id,
          severity: finding.severity,
          title: finding.title,
          status: "skipped",
          response_status: null,
          reason: "Request limit reached.",
        });
        counts.skipped += 1;
        counts.total += 1;
        continue;
      }
      const current = store.get(id);
      if (!current || current.dynamic?.cancel_requested) {
        const timedOut = Boolean(current?.dynamic?.timed_out);
        return finalizePartial(current?.dynamic || {}, {
          finalStatus: timedOut ? "failed" : "cancelled",
          finalError: timedOut
            ? (current?.dynamic?.error || "Dynamic verification timed out.")
            : "Verification cancelled.",
          timedOut,
          cancelled: !timedOut,
        });
      }

      const poc = finding.proof_of_concept || {};
      const pocKey = `${poc.type || ""}|${poc.title || finding.title || ""}|${poc.code || ""}`;
      if (poc.code && seenPocs.has(pocKey)) {
        const reason = `Duplicate PoC: the same proof of concept was already verified as ${seenPocs.get(pocKey)}.`;
        finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
        results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason });
        counts.skipped += 1;
        counts.total += 1;
        store.log(id, "info", `Dynamic skip: ${finding.id} — duplicate of ${seenPocs.get(pocKey)}.`);
        continue;
      }
      if (poc.code) seenPocs.set(pocKey, finding.id);
      const requestPath = String(poc.request?.path || "");
      const selfVerifyRequest = /\/api\/reviews\/[^/]+\/verify(?:[?#]|$)/i.test(requestPath)
        && /\b(?:target|authorization|allow_state_changing)\b/i.test(JSON.stringify(poc.request?.body || {}));
      if (selfVerifyRequest) {
        const reason = "This PoC calls the dynamic verification endpoint itself. Running it would start a nested verification (or return 409 'already running') and cannot prove the finding. Supply a PoC that exercises the application's own URL-fetching parameter.";
        finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
        results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason });
        counts.skipped += 1;
        counts.total += 1;
        store.log(id, "info", `Dynamic skip: ${finding.id} — self-referential verification request.`);
        continue;
      }
      const deviceRequest = /\/device\//i.test(requestPath);
      if (deviceRequest && !androidPackage) {
        const reason = "This finding controls an Android device, but the selected review is not an Android package. Run it against the Android review or provide a runnable HTTP PoC for this target.";
        finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
        results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason });
        counts.skipped += 1;
        counts.total += 1;
        store.log(id, "info", `Dynamic skip: ${finding.id} — device route on a non-Android review.`);
        continue;
      }
      if (poc.type === "frida") {
        // Frida chains are executed by the Android scan on the same runner.
        // Reuse a confirmed scan validation instead of discarding that proof
        // just because the standalone verifier has no separate Frida pass.
        const scanValidation = [finding.dynamic_validation, finding.android_scan_validation]
          .find((validation) => validation?.status === "confirmed")
          || finding.dynamic_validation
          || finding.android_scan_validation;
        const confirmed = scanValidation?.status === "confirmed";
        const reason = confirmed
          ? `Confirmed by the Android scan module ${scanValidation.module || "frida"}; the Frida chain was executed by the scan on the same runner.`
          : "This finding uses a Frida PoC. Enable the Android scan module that runs this Frida chain; the standalone verifier does not create a separate Frida session.";
        finding.dynamic_validation = {
          ...(scanValidation || {}),
          status: confirmed ? "confirmed" : "skipped",
          reason,
          checked_at: new Date().toISOString(),
        };
        results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: confirmed ? "confirmed" : "skipped", response_status: null, reason, runner: "android" });
        counts.total += 1;
        if (confirmed) counts.confirmed += 1; else counts.skipped += 1;
        store.log(id, confirmed ? "info" : "warn", `Dynamic ${confirmed ? "confirmed" : "skip"}: ${finding.id} — ${reason}`);
        continue;
      }
      if (androidPackage && poc.type === "http") {
        // Android-scan IDOR/API confirmations already replayed with the app's
        // authenticated session on the device path. Re-running the bare HTTP
        // curl from the API container (no session, android:// placeholder
        // target) falsely marks those findings as failed.
        const scanValidation = androidScanHttpConfirmation(finding);
        if (scanValidation) {
          const reason = `Confirmed by the Android scan module ${scanValidation.module || "runtime"}; the authenticated replay already ran on the device path.`;
          finding.dynamic_validation = {
            ...scanValidation,
            status: "confirmed",
            reason,
            checked_at: new Date().toISOString(),
          };
          results.push({
            id: finding.id,
            severity: finding.severity,
            title: finding.title,
            status: "confirmed",
            response_status: null,
            reason,
            runner: "android",
          });
          counts.total += 1;
          counts.confirmed += 1;
          store.log(id, "info", `Dynamic confirmed: ${finding.id} — ${reason}`);
          continue;
        }
      }
      const androidBrowserAdb = Boolean(androidPackage) && androidBrowserHasAdbPoc(poc);
      if (!targetSupportsHttp && (poc.type === "http" || (poc.type === "browser" && !androidBrowserAdb))) {
        const kindLabel = poc.type === "browser" ? "Browser" : "HTTP";
        const reason = androidPackage
          ? "This browser-tagged PoC contains no runnable on-device WebView/adb commands. It was not executed and does not require a target URL for Android verification."
          : `${kindLabel} PoCs require an explicit HTTP target URL; this target only executes on-device probes.`;
        finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
        results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason, runner: poc.type });
        counts.skipped += 1;
        counts.total += 1;
        store.log(id, "info", `Dynamic skip: ${finding.id} — ${reason}`);
        continue;
      }
      const androidCandidate = poc.type === "adb" || androidBrowserAdb || (androidPackage && poc.type === "manual");
      if (poc.type === "manual" && !androidCandidate) {
        const reason = "Manual-only PoC; dynamic automation is not available for this finding.";
        finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
        results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason });
        counts.skipped += 1;
        counts.total += 1;
        continue;
      }
      let preResult = null;
      if (androidPackage && isAndroidTlsProxyPoc(finding, poc)) {
        preResult = await runAndroidTlsProxyCheck({
          reviewId: id,
          filename: review.filename || "",
          packageName: context?.apk?.package || null,
          allowStateChanging,
          deviceMode: requestConfig.deviceMode || review.android_scan?.device_mode || config.androidDeviceMode,
          apiLevel: requestConfig.apiLevel || review.android_scan?.api_level || config.androidApiLevel,
          useInstalledApp: requestConfig.useInstalledApp ?? review.android_scan?.use_installed_app ?? null,
          signal: requestConfig.signal,
        });
        store.log(id, preResult.status === "confirmed" ? "success" : preResult.status === "failed" ? "error" : "info",
          `Android TLS proxy check for ${finding.id}: ${preResult.status}. ${String(preResult.reason || "").slice(0, 300)}`);
      }
      if (!preResult && poc.type === "manual" && poc.status === "needs_environment_details") {
        const blockers = environmentBlockers(poc);
        if (blockers.length) {
          const reason = `Manual PoC requires environment setup: ${blockers[0]}`;
          finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
          results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason, runner: "android" });
          counts.skipped += 1;
          counts.total += 1;
          store.log(id, "info", `Dynamic skip: ${finding.id} — ${reason}`);
          continue;
        }
      }

      // Update-integrity PoCs can need a harmless benign/modified APK pair.
      // Build it instead of asking the operator to supply the files.
      const benignApkRequired = !preResult && Boolean(androidPackage) && needsBenignApk(finding);
      let preparedApks = null;
      if (benignApkRequired) {
        let prep;
        try {
          prep = await buildBenignApkPair({ finding, context: { ...context, review_id: id }, reviewId: id, signal: requestConfig.signal });
        } catch (prepError) {
          prep = { ok: false, error: String(prepError?.message || prepError) };
        }
        if (prep.ok) {
          preparedApks = prep.artifacts;
          finding.prepared_apks = preparedApks;
          store.log(id, "info", `Prepared test APKs for ${finding.id}: ${preparedApks.map((apk) => `${apk.role} ${apk.package_name} sha256=${String(apk.sha256).slice(0, 16)}…`).join("; ")}.`);
        } else {
          store.log(id, "warn", `Could not build the test APK pair for ${finding.id}: ${prep.error}`);
        }
      }

      let result = preResult;
      let plan = null;
      let helperHandled = Boolean(preResult);
      let attackerPage = null;
      let planFinding = resolveCredentialMarkersDeep(finding, variables);
      if (androidBrowserAdb && planFinding.proof_of_concept?.type === "browser") {
        planFinding = {
          ...planFinding,
          proof_of_concept: { ...planFinding.proof_of_concept, type: "adb" },
        };
      }
      const rawPoc = planFinding.proof_of_concept || {};
      const titleText = `${finding.title || ""} ${finding.impact || ""}`;
      // Only a finding whose title is actually a deep-link/URI claim needs a
      // manifest URI probe. "Exported activity accepts external intents" can be
      // verified with an explicit component launch; its impact text often
      // mentions "deep-link entry point" without requiring a URI test.
      const deepLinkClaim = /deep[- ]?link|external URI/i.test(String(finding.title || ""));
      const gateHints = nativeGateHints({ review: { id }, context });
      const serializedPoc = JSON.stringify({
        code: rawPoc.code || "",
        commands: rawPoc.request?.commands || rawPoc.commands || [],
        steps: rawPoc.steps || [],
      });
      const needsAttackerPage = serializedPoc.includes("<ATTACKER_PAGE_URL>");
      if (androidCandidate && needsAttackerPage) {
        if (!allowStateChanging) {
          const reason = "This PoC requires auto-hosting an attacker page inside the target WebView; enable state-changing verification to run it.";
          finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
          results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason, runner: "android" });
          counts.skipped += 1;
          counts.total += 1;
          store.log(id, "info", `Dynamic skip: ${finding.id} — ${reason}`);
          continue;
        }
        const packageName = String(context?.apk?.package || "").trim();
        const quoted = `${JSON.stringify(document.findings || [])}\n${JSON.stringify(finding)}`;
        const files = [...new Set(
          [...quoted.matchAll(/\/data\/data\/[A-Za-z0-9_.]+\/(?:shared_prefs|databases|files|cache|no_backup)\/[A-Za-z0-9_.$\-]+/g)].map((match) => match[0]),
        )].filter((item) => !packageName || item.startsWith(`/data/data/${packageName}/`)).slice(0, 8);
        const hosted = await androidAttackerHost(id, {
          mission_id: finding.id,
          package_name: packageName,
          files,
        }, {
          mode: requestConfig.deviceMode || review.android_scan?.device_mode || config.androidDeviceMode,
          apiLevel: requestConfig.apiLevel || review.android_scan?.api_level || config.androidApiLevel,
          signal: requestConfig.signal,
        }).catch((error) => ({ error: String(error?.message || error) }));
        if (hosted?.url) {
          attackerPage = hosted;
          const rewriteStrings = (value) => {
            if (typeof value === "string") return value.split("<ATTACKER_PAGE_URL>").join(hosted.url);
            if (Array.isArray(value)) return value.map(rewriteStrings);
            if (value && typeof value === "object") {
              return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, rewriteStrings(item)]));
            }
            return value;
          };
          const pocCopy = rewriteStrings(JSON.parse(JSON.stringify(rawPoc)));
          planFinding = { ...finding, proof_of_concept: pocCopy };
          store.log(id, "info", `Attacker page hosted for ${finding.id}: ${hosted.url}`);
        } else {
          const reason = `Could not host the attacker page for this finding: ${hosted?.error || "runner unavailable"}.`;
          finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
          results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason, runner: "android" });
          counts.skipped += 1;
          counts.total += 1;
          store.log(id, "warn", `Dynamic skip: ${finding.id} — ${reason}`);
          continue;
        }
      }

      let helperSpec = null;
      try { helperSpec = helperSpecFromFinding(planFinding, context); } catch { helperSpec = null; }
      if (androidCandidate && (planFinding.proof_of_concept?.type || poc.type) === "adb") {
        try {
          const commandSpec = helperSpecFromAmStart(planFinding, context, planFinding.proof_of_concept || rawPoc);
          if (commandSpec) helperSpec = commandSpec;
        } catch { /* keep the spec derived from the finding text */ }
      }
      if (helperSpec?.operation === "query_provider") {
        const resolvedUri = discoverProviderUri(helperSpec.data, document);
        if (resolvedUri && resolvedUri !== helperSpec.data) helperSpec = { ...helperSpec, data: resolvedUri };
      }
      const helperMode = preResult || !androidCandidate || !helperSpec ? null : ({
        start_activity: "activity",
        query_provider: "provider-query",
        call_provider: "provider-call",
        probe_service: "service",
        bind_service: "service",
        open_provider_file: "provider-file",
        send_broadcast: "receiver",
        start_service: "service-start",
        permission: "permission",
      }[helperSpec.operation] || null);
      if (helperMode === "activity" && deepLinkClaim && !helperSpec?.data) {
        result = {
          status: "skipped",
          reason: "The manifest deep-link URI contains an unresolved placeholder. Launching the activity explicitly does not test external URI acceptance.",
          runner: "android",
          evidence: { runner: "android", target, commands: [] },
          duration_ms: 0,
        };
        helperHandled = true;
      } else if (helperMode) {
        const probeSpec = {
          ...helperSpec,
          ...(attackerPage && helperSpec.operation === "start_activity" ? { seed_target: true } : {}),
        };
        if (!allowStateChanging) {
          const reason = ["service", "service-start"].includes(helperMode)
            ? "A bindable-service claim requires installing a helper APK that binds to the service; enable state-changing verification to build and run it."
            : ["provider-query", "provider-call", "provider-file"].includes(helperMode)
              ? "Exercising the exported provider from a separate helper app requires installing the helper APK; enable state-changing verification to build and run it."
              : helperMode === "permission"
                ? "Checking the permission from a separate helper app requires installing the helper APK; enable state-changing verification to build and run it."
                : "An exported-activity probe launches the target from a separate helper app; enable state-changing verification to build and run it.";
          finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
          results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason, runner: "android" });
          counts.skipped += 1;
          counts.total += 1;
          store.log(id, "info", `Dynamic skip: ${finding.id} — ${reason}`);
          continue;
        }
        store.log(id, "info", `Helper APK: building ${probeSpec.operation} probe for ${finding.id}.`);
        let built;
        try {
          built = await buildHelperApk(probeSpec, { reviewId: id, signal: requestConfig.signal });
        } catch (buildError) {
          built = { ok: false, error: String(buildError?.message || buildError) };
        }
        if (built.ok) {
          result = await runHelperProbe(built.helper, {
            reviewId: id,
            allowStateChanging,
            filename: review.filename || "",
            packageName: context?.apk?.package || null,
            gateHints,
            attackerPageToken: attackerPage?.token || null,
            keepTargetInstalled: true,
            signal: requestConfig.signal,
          });
          result.evidence = {
            ...(result.evidence || {}),
            helper: built.helper,
            helper_spec: probeSpec,
          };
          if (result.status === "confirmed") {
            const exfilSuffix = helperCallbackSuffix(result);
            if (helperMode === "activity") {
              if (result.evidence?.effect?.type === "ui_output") {
                // Keep the runner's UI-output reason: the helper launched the
                // exported activity and the simulated victim tap produced
                // concrete proof (for example uid=/gid= output).
                result.reason = appendHelperCallback(result.reason, result);
              } else if (!attackerPage) {
                const launchReason = deepLinkClaim && probeSpec.data
                  ? "The helper APK (different package) launched the exported activity with the manifest URI. This confirms cross-app URI delivery, not handler impact."
                  : "The helper APK (different package) launched the exported activity with an explicit intent. This confirms cross-app reachability, not handler impact.";
                result.reason = `${launchReason}${exfilSuffix}`;
              }
            } else if (helperMode === "service") {
              result.reason = `The helper APK (different package) bound to and invoked the exported service.${exfilSuffix}`;
            } else if (helperMode === "provider-query") {
              const probe = Array.isArray(result.evidence?.observations) ? result.evidence.observations[0] : null;
              const rows = Number(probe?.rows) || 0;
              result.reason = `The helper APK (different package) queried the exported provider and received ${rows} row${rows === 1 ? "" : "s"}.${exfilSuffix}`;
            } else if (helperMode === "provider-call") {
              result.reason = `The helper APK (different package) invoked the exported provider method with the caller-supplied extras.${exfilSuffix}`;
            }
          }
          helperHandled = true;
        } else {
          result = {
            status: "skipped",
            reason: `Helper APK build failed: ${built.error}`,
            runner: "android",
            evidence: { runner: "android", target, commands: [] },
            duration_ms: 0,
          };
          helperHandled = true;
        }
      }
      if (!helperHandled && androidCandidate) {
        plan = buildAndroidPoC(planFinding, { context, allowStateChanging, variables });
        if (plan.skip) {
          const fallbackSpec = /helper APK|package-manager/i.test(plan.skip)
            ? helperSpecFromFinding(planFinding, context)
            : null;
          if (fallbackSpec && allowStateChanging) {
            store.log(id, "info", `Helper APK: building ${fallbackSpec.operation} probe for ${finding.id}.`);
            let built;
            try {
              built = await buildHelperApk(fallbackSpec, { reviewId: id, signal: requestConfig.signal });
            } catch (buildError) {
              built = { ok: false, error: String(buildError?.message || buildError) };
            }
            if (built.ok) {
              result = await runHelperProbe(built.helper, {
                reviewId: id,
                allowStateChanging,
                filename: review.filename || "",
                packageName: context?.apk?.package || null,
                gateHints,
                attackerPageToken: attackerPage?.token || null,
                keepTargetInstalled: true,
                signal: requestConfig.signal,
              });
              result.evidence = {
                ...(result.evidence || {}),
                helper: built.helper,
                helper_spec: fallbackSpec,
              };
            } else {
              result = {
                status: "skipped",
                reason: `Helper APK build failed: ${built.error}`,
                runner: "android",
                evidence: { runner: "android", target, commands: [] },
                duration_ms: 0,
              };
            }
          } else {
            const reason = fallbackSpec
              ? "This PoC requires installing a helper APK. Enable state-changing testing explicitly to run it."
              : plan.skip;
            const missing = Array.isArray(plan.missing) ? plan.missing : [];
            finding.dynamic_validation = {
              status: "skipped",
              reason,
              ...(missing.length ? { missing_placeholders: missing } : {}),
              checked_at: new Date().toISOString(),
            };
            results.push({
              id: finding.id,
              severity: finding.severity,
              title: finding.title,
              status: "skipped",
              response_status: null,
              reason,
              runner: "android",
              ...(missing.length ? { missing_placeholders: missing } : {}),
            });
            counts.skipped += 1;
            counts.total += 1;
            store.log(id, "info", `Dynamic skip: ${finding.id} — ${reason}`);
            continue;
          }
        } else {
          result = await runAndroidPoC(plan, {
            reviewId: id,
            target: target.href,
            filename: review.filename || "",
            packageName: context?.apk?.package || null,
            allowStateChanging,
            deviceMode: requestConfig.deviceMode || review.android_scan?.device_mode || config.androidDeviceMode,
            apiLevel: requestConfig.apiLevel || review.android_scan?.api_level || config.androidApiLevel,
            useInstalledApp: requestConfig.useInstalledApp ?? review.android_scan?.use_installed_app ?? null,
            gateHints,
            signal: requestConfig.signal,
          });
        }
      } else if (!helperHandled && poc.type === "browser") {
        plan = buildBrowserPoC(finding, { target, variables });
        if (plan.skip) {
          const reason = plan.skip;
          finding.dynamic_validation = { status: "skipped", reason, checked_at: new Date().toISOString() };
          results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason, runner: "browser" });
          counts.skipped += 1;
          counts.total += 1;
          store.log(id, "info", `Dynamic skip: ${finding.id} — ${reason}`);
          continue;
        }
        result = await runBrowserPoC(plan, { reviewId: id, target, signal: requestConfig.signal });
      } else if (!helperHandled && isSsrfFinding(finding)) {
        // Target-side SSRF: the internal URL must be delivered through the
        // target's own vulnerable parameter/body. Build the finding's real
        // request and let the target execute the fetch; never fetch the probe
        // from the verifier.
        const ssrfPlan = buildHttpPoC(finding, { target, variables, headers: defaultHeaders });
        result = await runSsrfProbes({
          target,
          plan: ssrfPlan.skip ? null : ssrfPlan,
          variables,
          signal: requestConfig.signal,
          onStep: (step) => {
            const outcome = step.canary_hit
              ? "target called back (canary hit)"
              : step.response_status != null
                ? `target responded ${step.response_status}`
                : step.error || "no target-side proof";
            store.log(id, "command", `$ ${step.method || "GET"} ${step.target} via target ${step.path || ""} -> ${outcome}`);
          },
        });
        if (ssrfPlan.skip) {
          result.reason = `Target-side SSRF could not be tested: ${ssrfPlan.skip}`;
        }
        plan = {
          steps: (result.evidence?.steps || []).map((step) => ({ method: step.method, path: step.target })),
        };
      } else if (!helperHandled) {
        plan = buildHttpPoC(finding, { target, variables, headers: defaultHeaders });
        if (plan.skip) {
          const reason = plan.skip;
          finding.dynamic_validation = {
            status: "skipped",
            reason,
            missing_placeholders: plan.missing || [],
            checked_at: new Date().toISOString(),
          };
          results.push({ id: finding.id, severity: finding.severity, title: finding.title, status: "skipped", response_status: null, reason });
          counts.skipped += 1;
          counts.total += 1;
          store.log(id, "info", `Dynamic skip: ${finding.id} — ${reason}`);
          continue;
        }
        result = await runHttpPoC(plan, {
          target,
          allowStateChanging,
          signal: requestConfig.signal,
          onStep: (step) => {
            store.log(id, "command", `$ ${step.method} ${step.path} -> HTTP ${step.response_status ?? "error"}`);
          },
        });
      }

      if (attackerPage?.token && result && result.status !== "skipped") {
        result = await applyAttackerPageResult({
          reviewId: id,
          result,
          attackerPage,
          signal: requestConfig.signal,
        });
      }
      downgradeUnprovenAndroidClaim(finding, result);
      if (result?.status === "confirmed"
        && /(?:sensitive data.*logs?|written to (?:application )?logs|insecure logging|logs? (?:contain|expose|leak).*(?:credential|token|sensitive|session))/i.test(`${finding.title || ""} ${finding.impact || ""}`)) {
        const loggingCommands = Array.isArray(result.evidence?.commands) ? result.evidence.commands : [];
        const logcatOutput = loggingCommands
          .filter((command) => /\blogcat\b/i.test((command.argv || []).join(" ")) && /\s-d\b/.test((command.argv || []).join(" ")))
          .map((command) => String(command.stdout || ""))
          .join("\n");
        const expectedMarkers = Array.isArray(plan?.expect?.stdout_contains)
          ? plan.expect.stdout_contains
          : Array.isArray(finding.proof_of_concept?.request?.expect?.stdout_contains)
            ? finding.proof_of_concept.request.expect.stdout_contains
            : [];
        const markerPresent = expectedMarkers.some((marker) => marker && logcatOutput.includes(marker));
        const logCandidates = Array.isArray(result.evidence?.logcat_candidates) ? result.evidence.logcat_candidates : [];
        if (!markerPresent && !logCandidates.length) {
          result.status = "inconclusive";
          result.reason = "Logcat did not contain the expected sensitive application log marker. Command exit code 0 alone is not proof of sensitive logging.";
        }
      }
      if (helperMode === "service" && result?.status === "confirmed"
        && /read|retrieve|key|preference|credential|secret|steal|exfil/i.test(titleText)) {
        const probe = Array.isArray(result.evidence?.observations) ? result.evidence.observations[0] : null;
        const dataReturned = binderProbeReturnedData(probe);
        if (!dataReturned) {
          result.status = "inconclusive";
          result.reason = "The helper APK bound to the exported service, but no Binder transaction returned target data. Binding reachability alone does not confirm that app data can be read.";
        }
      }
      // A UI PoC generated with coordinates from one device can miss on a
      // different display. If the Android scan module already confirmed this
      // finding with real output, keep that proof instead of downgrading it.
      const scanUiProof = (Array.isArray(finding.evidence) ? finding.evidence : [])
        .some((item) => item?.runtime === true && /^android-scan\/(?:injection|components?|webview)$/.test(String(item.path || "")));
      if (result.status !== "confirmed"
        && finding.android_scan_validation?.status === "confirmed"
        && finding.android_scan_validation?.scope === "direct"
        && finding.android_scan_validation?.module) {
        const module = String(finding.android_scan_validation.module);
        const evidencePaths = (Array.isArray(finding.evidence) ? finding.evidence : [])
          .map((item) => String(item?.path || ""));
        const pathMatches = evidencePaths.some((item) => item === `android-scan/${module}` || item.startsWith(`android-scan/${module}/`))
          || scanUiProof;
        const titleHint = `${finding.title || ""} ${finding.impact || ""}`;
        const classMatches = !module
          || new RegExp(module.replace(/[_-]/g, "[-_]?"), "i").test(titleHint)
          || /injection|component|webview|storage|bypass|pinning/i.test(`${module} ${titleHint}`);
        if (pathMatches && classMatches) {
          result.status = "confirmed";
          result.reason = `Confirmed by the Android scan module ${module} with captured output; the standalone UI PoC did not reproduce on this display.`;
          result.scanFallback = true;
          result.module = module;
        }
      }
      const resultSteps = Array.isArray(result.evidence?.steps) ? result.evidence.steps : [];
      const nestedVerification = resultSteps.some((step) => (
        step.response_status === 409
        && /dynamic verification is already running/i.test(String(step.response_excerpt || step.error || ""))
      ));
      if (nestedVerification) {
        result.status = "skipped";
        result.reason = "The target returned 409 'Dynamic verification is already running' because the PoC calls the verifier's own /verify endpoint. That response is not evidence of the finding and was discarded.";
        result.evidence = { ...(result.evidence || {}), steps: [] };
      }

      const sensitiveEntries = Array.isArray(result.evidence?.sensitive) ? result.evidence.sensitive : [];
      let runtimeIndex = null;
      if (sensitiveEntries.length) {
        try {
          const captured = captureRuntimeSecrets({ review: store.get(id) || review, entries: sensitiveEntries });
          const added = captured.stored;
          runtimeIndex = mergeSecretEntries(id, captured.entries);
          if (added) {
            const currentReview = store.get(id) || review;
            store.update(id, { vault_secret_count: (Number(currentReview.vault_secret_count) || 0) + added });
            store.log(id, "info", `Vault: stored ${added} runtime secret(s) encrypted at rest.`);
          }
        } catch (vaultError) {
          store.log(id, "warn", `Vault capture failed for runtime output: ${String(vaultError?.message || vaultError).slice(0, 500)}`);
        }
      }
      if (runtimeIndex) {
        const captureRuntime = (hit) => captureSecretHit({ review: store.get(id) || review, hit, source: "runtime" });
        result.evidence = scrubDocument(result.evidence, runtimeIndex, { source: "runtime", capture: captureRuntime });
        result.reason = scrubDocument(result.reason, runtimeIndex, { source: "runtime", capture: captureRuntime });
      }
      if (credentialSecretIndex) {
        result.evidence = scrubDocument(result.evidence, credentialSecretIndex, { source: "runtime" });
        result.reason = scrubDocument(result.reason, credentialSecretIndex, { source: "runtime" });
      }
      if (helperMode === "activity" && result?.status === "confirmed" && !attackerPage) {
        const titleTextNow = `${finding.title || ""} ${finding.impact || ""}`;
        const probeComponent = String(result.evidence?.helper_spec?.target_component || helperSpec?.target_component || "");
        const shortProbe = probeComponent.split("/").pop()?.split(".").pop() || "";
        const findingComponent = String(finding.component?.name || "");
        const componentMismatch = findingComponent && shortProbe
          && !findingComponent.endsWith(shortProbe) && !shortProbe.endsWith(findingComponent.split(".").pop());
        const reachabilityClaim = /exported|reachable|without permission|deep[- ]?link|external intent|component/i.test(titleTextNow);
        if (!reachabilityClaim || componentMismatch) {
          result.status = "inconclusive";
          result.reason = `The helper launched ${shortProbe || "an exported component"}, but that does not verify this finding (${findingComponent && componentMismatch ? `expected ${findingComponent}` : "no matching exported-component claim"}).`;
        }
      }
      if (result.effect && typeof result.effect === "object" && result.effect.excerpt) {
        result.effect = { ...result.effect, excerpt: sanitizeUiText(result.effect.excerpt) };
      }
      if (result.evidence?.effect && typeof result.evidence.effect === "object" && result.evidence.effect.excerpt) {
        result.evidence.effect = { ...result.evidence.effect, excerpt: sanitizeUiText(result.evidence.effect.excerpt) };
      }
      result.reason = sanitizeUiText(result.reason);
      const uiSummary = result.evidence?.effect?.excerpt || result.effect?.excerpt || "";
      if (uiSummary && /Captured UI/i.test(result.reason)) {
        result.reason = result.reason.replace(/Captured UI:?[\s\S]*$/i, uiSummary);
      }
      const browserMode = result.runner === "browser";
      const steps = !browserMode && Array.isArray(result.evidence?.steps) ? result.evidence.steps : [];
      const commands = Array.isArray(result.evidence?.commands) ? result.evidence.commands : [];
      for (const command of commands) command.stdout = condenseAndroidUiOutput(command.stdout);
      if (result.scanFallback) {
        const scanEvidence = (Array.isArray(finding.evidence) ? finding.evidence : [])
          .find((item) => item?.runtime === true && /^android-scan\//.test(String(item.path || "")));
        const scanOutput = condenseAndroidUiOutput(scanEvidence?.excerpt || "");
        if (/Relevant output/.test(scanOutput)) {
          commands.push({
            id: "android-scan-evidence",
            kind: "evidence",
            argv: ["android-scan", "injection"],
            exit_code: 0,
            stdout: scanOutput,
            stderr: "",
            timed_out: false,
            duration_ms: 0,
          });
        }
      }
      if (/(?:command injection|os command|shell command|command execution|user-controlled input)/i.test(`${finding.title || ""} ${finding.impact || ""}`)
        && commands.some((command) => /uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(String(command.stdout || "")))) {
        const helperPackage = result.evidence?.helper?.package_name
          || result.evidence?.helper_spec?.package_name
          || result.evidence?.helper?.spec?.package_name;
        result.reason = helperPackage
          ? `The helper APK (${helperPackage}, different package) launched the exported activity with the crafted extra; after a simulated victim tap the app executed the injected command and displayed a shell identity (uid/gid), matching the expected command execution effect.${helperCallbackSuffix(result)}`
          : "The injected payload produced a shell identity (uid/gid) in the application output, matching the expected command execution effect.";
      }
      const cleanup = Array.isArray(result.evidence?.cleanup) ? result.evidence.cleanup : [];
      const browserSteps = browserMode && Array.isArray(result.evidence?.steps) ? result.evidence.steps : [];
      const orderedSteps = [
        ...steps.filter((step) => step.kind === "impact"),
        ...steps.filter((step) => step.kind !== "impact"),
      ];
      const hasImpact = orderedSteps.some((step) => step.kind === "impact");
      const displaySteps = hasImpact
        ? orderedSteps.filter((step) => step.kind !== "canary")
        : orderedSteps;
      const lastHttp = [...steps].reverse().find((step) => step.response_status != null) || null;
      const lastCommand = commands[commands.length - 1] || null;
      const evidence = {
        id: finding.id,
        severity: finding.severity,
        title: finding.title,
        status: result.status,
        reason: result.reason,
        runner: result.runner,
        target: target.href,
        method: plan ? plan.steps?.map((step) => `${step.method} ${step.path}`).join(" -> ") : null,
        path: lastHttp?.path || null,
        request_headers: lastHttp?.request_headers || null,
        request_body: lastHttp?.request_body || null,
        response_status: lastHttp?.response_status ?? null,
        response_headers: lastHttp?.response_headers || null,
        response_excerpt: lastHttp?.response_excerpt || null,
        steps: displaySteps.slice(0, 20),
        browser_steps: browserSteps.slice(0, 15),
        cleanup: cleanup.slice(0, 10),
        commands: commands.slice(0, 20),
        observations: Array.isArray(result.evidence?.observations) ? result.evidence.observations.slice(0, 10) : [],
        helper: result.evidence?.helper || null,
        helper_spec: result.evidence?.helper_spec || null,
        helper_exfil: result.evidence?.helper_exfil || null,
        capture_kind: result.evidence?.capture_kind || null,
        captured_app_data: Boolean(result.evidence?.captured_app_data),
        effect: result.evidence?.effect || null,
        attacker_page: result.evidence?.attacker_page || null,
        exfil: result.evidence?.exfil || null,
        exit_code: lastCommand?.exit_code ?? null,
        screenshot_path: result.evidence?.screenshot_path || null,
        final_url: result.evidence?.final_url || null,
        console: Array.isArray(result.evidence?.console) ? result.evidence.console.slice(0, 30) : [],
        logcat_excerpt: result.evidence?.logcat_excerpt || null,
        logcat_scope: result.evidence?.logcat_scope || null,
        logcat_candidates: Array.isArray(result.evidence?.logcat_candidates) ? result.evidence.logcat_candidates.slice(0, 5) : [],
        device: result.evidence?.device || null,
        api_level: result.evidence?.api_level || null,
        duration_ms: result.duration_ms,
        checked_at: new Date().toISOString(),
        ...(result.missing?.length ? { missing_placeholders: result.missing } : {}),
        ...(result.scanFallback ? { scanFallback: true, scope: "direct", module: result.module || finding.android_scan_validation?.module || null } : {}),
      };
      finding.dynamic_validation = evidence;
      if (result.status === "confirmed"
        && finding.claim_verdict !== "unsupported"
        && !(Array.isArray(finding.unsupported_claims) && finding.unsupported_claims.length)) {
        finding.status = "confirmed";
        finding.requires_validation = false;
        if (!finding.claim_verdict) finding.claim_verdict = "supported";
      }
      if (result.status === "confirmed") {
        applyRuntimeConfirmation(finding, evidence);
        evidence.severity = finding.severity;
      }
      evidenceResults.push(evidence);
      results.push({
        id: finding.id,
        severity: finding.severity,
        title: finding.title,
        status: result.status,
        runner: result.runner,
        response_status: evidence.response_status,
        reason: result.reason,
        missing_placeholders: result.missing || [],
        helper: evidence.helper || null,
        helper_spec: evidence.helper_spec || null,
        helper_exfil: evidence.helper_exfil || null,
        capture_kind: evidence.capture_kind || null,
        captured_app_data: Boolean(evidence.captured_app_data),
        effect: evidence.effect || null,
        attacker_page: evidence.attacker_page || null,
        exfil: evidence.exfil || null,
        observations: Array.isArray(evidence.observations) ? evidence.observations.slice(0, 5) : [],
        commands: commands.filter((command) => !/^warmup-/i.test(String(command.id || ""))).slice(0, 12).map((command) => ({
          kind: command.kind || "adb",
          argv: command.argv,
          exit_code: command.exit_code,
          stdout: String(command.stdout || "").slice(0, 6000),
          stderr: String(command.stderr || "").slice(0, 4000),
          file_exists: command.file_exists ?? null,
          file_bytes: command.file_bytes ?? null,
        })),
        steps: displaySteps.slice(0, 10),
        browser_steps: browserSteps.slice(0, 5),
        screenshot_path: evidence.screenshot_path,
        logcat_excerpt: String(evidence.logcat_excerpt || "").slice(0, 6000),
        logcat_scope: evidence.logcat_scope,
        logcat_candidates: evidence.logcat_candidates,
      });
      counts.total += 1;
      counts[result.status] = (counts[result.status] || 0) + 1;
      const level = result.status === "confirmed" ? "success" : result.status === "not_reproduced" ? "info" : result.status === "failed" ? "error" : "warn";
      const where = lastHttp?.path || result.evidence?.final_url || (lastCommand ? `adb ${lastCommand.argv?.join(" ") || ""}` : "runner");
      store.log(id, level, `Dynamic ${result.status}: ${finding.id} [${result.runner}] ${where} — ${result.duration_ms}ms. ${result.reason}`);

      if (counts.total < maxRequests) await abortableSleep(config.dynamicRateMs, requestConfig.signal);
    }

    await cleanupAndroidApp();
    const completedAt = new Date().toISOString();
    const evidence = {
      generated_at: completedAt,
      target: target.href,
      authorization: "The requester confirmed authorization to test this target.",
      allow_state_changing: allowStateChanging,
      counts,
      results: evidenceResults,
    };
    const evidenceFile = artifactPath(id);
    fs.writeFileSync(evidenceFile, `${JSON.stringify(evidence, null, 2)}\n`, "utf8");
    attachCvssScores(Array.isArray(document.findings) ? document.findings : [], { refresh: true });
    refreshSummary(document);
    fs.writeFileSync(findingsFile, `${JSON.stringify(document, null, 2)}\n`, "utf8");
    try {
      ingestReviewFindings({ review: store.get(id) || review, document });
    } catch {
      // Automatic library learning must not fail the verification result.
    }
    renderHtmlReport({ reviewDir: reviewDir(id), document, context });
    const summary = activeFindingsSummary();

    store.update(id, {
      dynamic: {
        status: "completed",
        target: target.href,
        started_at: startedAt,
        completed_at: completedAt,
        counts,
        results: results.slice(0, 50),
        progress: progressState(),
        plan: candidatePlan,
        error: null,
        cancel_requested: false,
      },
      counts: summary.counts,
      findings_preview: summary.findings_preview,
      report_updated_at: completedAt,
      dynamic_path: path.relative(config.dataDir, evidenceFile),
    });
    store.log(
      id,
      "success",
      `Dynamic verification complete: ${counts.confirmed} confirmed, ${counts.not_reproduced} not reproduced, ${counts.inconclusive} inconclusive, ${counts.skipped} skipped, ${counts.failed} failed.`,
    );
    return { counts, results, evidenceFile };
  } catch (error) {
    await cleanupAndroidApp();
    const live = store.get(id)?.dynamic || {};
    const aborted = Boolean(requestConfig.signal?.aborted) || error?.name === "AbortError";
    if (aborted) {
      const timedOut = Boolean(live.timed_out) || /exceeded the .*time limit|timed out/i.test(String(live.error || ""));
      return finalizePartial(live, {
        finalStatus: timedOut ? "failed" : "cancelled",
        finalError: timedOut ? (live.error || "Dynamic verification timed out.") : "Verification cancelled.",
        timedOut,
        cancelled: !timedOut,
      });
    }
    const message = String(error?.message || error).slice(0, 2000);
    store.update(id, {
      dynamic: {
        ...live,
        status: "failed",
        completed_at: new Date().toISOString(),
        counts,
        results,
        progress: progressState(),
        error: message,
        cancel_requested: false,
      },
    });
    store.log(id, "error", `Dynamic verification failed: ${message}`);
    throw error;
  }
}
