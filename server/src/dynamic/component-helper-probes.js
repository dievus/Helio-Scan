import crypto from "node:crypto";
import {
  buildHelperApk,
  helperSpecFromFinding,
  helperSpecFromAmStart,
  normalizeHelperSpec,
  runHelperProbe,
} from "./helper-apk.js";
import { androidAttackerHost, androidAttackerResult } from "./android-runner.js";
import { abortableSleep } from "./http-runner.js";
import { isReachableExportedComponent } from "./component-scope.js";
import { binderProbeDescriptor, binderProbeReturnedData, binderRejectedTransactions, binderReplyReturnedData, isAndroidAutoBinderProbe } from "./binder-reply.js";

const MAX_HELPER_PROBES = 6;

function fullClassName(context, name) {
  const packageName = String(context?.apk?.package || "").trim();
  const raw = String(name || "").trim();
  if (!raw) return "";
  if (raw.startsWith(".")) return `${packageName}${raw}`;
  if (!raw.includes(".")) return `${packageName}.${raw}`;
  return raw;
}

function classFromTarget(target) {
  const [packageName, rawClass] = String(target || "").split("/");
  if (!packageName || !rawClass) return "";
  if (rawClass.startsWith(".")) return `${packageName}${rawClass}`;
  if (!rawClass.includes(".")) return `${packageName}.${rawClass}`;
  return rawClass;
}

function shortName(name) {
  return String(name || "").split(/[./]/).pop() || "Component";
}

function isLauncherActivity(component) {
  return component.kind === "activity" && (component.intent_filters || []).some((filter) => (
    (filter?.actions || []).includes("android.intent.action.MAIN")
    && (filter?.categories || []).includes("android.intent.category.LAUNCHER")
  ));
}

function exportedComponents(context) {
  const apk = context?.apk || {};
  const packageName = String(apk.package || "");
  if (!packageName) return [];
  const list = [];
  for (const [key, kind] of [["activities", "activity"], ["services", "service"], ["receivers", "receiver"], ["providers", "provider"]]) {
    for (const component of Array.isArray(apk.components?.[key]) ? apk.components[key] : []) {
      if (!component?.exported) continue;
      const fullName = fullClassName(context, component.name);
      if (!isReachableExportedComponent(context?.apk, { ...component, kind, name: fullName })
        || isLauncherActivity({ ...component, kind })) continue;
      list.push({
        ...component,
        kind,
        fullName,
        targetComponent: `${packageName}/${fullName}`,
      });
    }
  }
  return list;
}

function componentFromAmStartPoc(finding, context) {
  const poc = finding?.proof_of_concept || {};
  const texts = [
    String(poc.code || ""),
    ...(Array.isArray(poc.request?.commands) ? poc.request.commands : []).map((command) => (
      Array.isArray(command?.argv) ? command.argv.join(" ") : String(command?.command || "")
    )),
  ];
  for (const text of texts) {
    const match = text.match(/(?:^|\s)-n\s+([A-Za-z0-9_.]+)\/([A-Za-z0-9_.$]+)/);
    if (!match) continue;
    const [, packageName, rawClass] = match;
    if (packageName !== context?.apk?.package) continue;
    return rawClass.startsWith(".") ? `${packageName}${rawClass}` : rawClass;
  }
  return "";
}

function candidateTargetComponent(candidate, context) {
  if (candidate.spec?.target_component) return classFromTarget(candidate.spec.target_component);
  if (candidate.finding?.component?.name) return fullClassName(context, candidate.finding.component.name);
  return componentFromAmStartPoc(candidate.finding, context);
}

function scoreCandidate(candidate) {
  const spec = candidate.spec || {};
  let score = 0;
  const severityBonus = { critical: 8, high: 5, medium: 2, low: 0 }[candidate.finding?.severity] || 0;
  if (candidate.needsAttackerPage) score += 100;
  if (spec.operation === "call_provider") score += 96;
  else if (spec.operation === "open_provider_file") score += 88;
  else if (spec.operation === "probe_service") score += 88 + (spec.extras?.probe_key ? 6 : 0);
  else if (spec.operation === "bind_service") score += 35;
  else if (spec.operation === "query_provider") {
    const authority = String(spec.data || "").match(/^content:\/\/([^/]+)/i)?.[1] || "";
    const hasPath = authority && String(spec.data || "").length > `content://${authority}`.length;
    score += 70 + (hasPath ? 30 : 0) + (spec.extras?.selection ? 12 : 0);
  } else if (spec.operation === "start_activity") {
    if (spec.observe_tap) score += 82;
    else if (spec.extras && Object.keys(spec.extras).length) score += 74;
    else if (spec.data) score += 48;
    else score += 15;
  } else if (spec.operation === "send_broadcast") score += 24;
  else if (spec.operation === "permission") score += 18;
  return score + severityBonus;
}

function candidateKey(component, spec) {
  return `${component?.targetComponent || component?.fullName || "component"}|${spec?.operation || "probe"}`;
}

function genericPackageName(context, component, operation) {
  const seed = `${context?.apk?.package || "app"}:${component.fullName}:${operation}`;
  const digest = crypto.createHash("sha1").update(seed).digest("hex").slice(0, 10);
  return `com.helioscan.probe.p${digest}`;
}

function providerUriFromCommands(component, moduleResult) {
  const authority = (Array.isArray(component.authorities) ? component.authorities : [])[0] || "";
  if (!authority) return "";
  const prefix = `content://${authority}`;
  const candidates = [];
  for (const command of Array.isArray(moduleResult?.commands) ? moduleResult.commands : []) {
    const argvText = Array.isArray(command?.argv) ? command.argv.join(" ") : "";
    const uri = String(command?.provider_uri || "");
    let candidate = uri.startsWith(prefix) ? uri : "";
    if (!candidate) {
      const match = argvText.match(new RegExp(`${prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[^\\s"']*`));
      if (match) candidate = match[0];
    }
    if (!candidate) continue;
    const hasPath = candidate.length > prefix.length + 1;
    const hasRows = /(?:^|\n)\s*Row:|_id=/i.test(`${command.stdout || ""}\n${command.stderr || ""}`);
    candidates.push({ uri: candidate, hasPath, hasRows });
  }
  return candidates
    .sort((left, right) => (
      (right.hasRows ? 1 : 0) - (left.hasRows ? 1 : 0)
      || (right.hasPath ? 1 : 0) - (left.hasPath ? 1 : 0)
    ))[0]?.uri || "";
}

function genericCandidate(context, component, moduleResult) {
  const packageName = String(context?.apk?.package || "");
  const targetSdk = Number(context?.apk?.target_sdk) || 34;
  if (component.kind === "service") {
    const operation = "probe_service";
    let spec;
    try {
      spec = normalizeHelperSpec({
        package_name: genericPackageName(context, component, operation),
        label: "HelioScan scan service probe",
        operation,
        target_package: packageName,
        target_component: component.targetComponent,
        mission_id: `scan:service:${shortName(component.fullName)}`.slice(0, 120),
        target_sdk: targetSdk,
      });
    } catch {
      return null;
    }
    return { component, spec, finding: null, needsAttackerPage: false, score: 18 };
  }
  if (component.kind === "provider") {
    const data = providerUriFromCommands(component, moduleResult);
    if (!data) return null;
    const operation = "query_provider";
    let spec;
    try {
      spec = normalizeHelperSpec({
        package_name: genericPackageName(context, component, operation),
        label: "HelioScan scan provider probe",
        operation,
        target_package: packageName,
        target_component: component.targetComponent,
        data,
        mission_id: `scan:provider:${shortName(component.fullName)}`.slice(0, 120),
        target_sdk: targetSdk,
      });
    } catch {
      return null;
    }
    return { component, spec, finding: null, needsAttackerPage: false, score: 20 };
  }
  return null;
}

/**
 * Selects the highest-impact helper-APK probes for exported components. Specs
 * already derived from review findings/PoCs are preferred; generic exported
 * services/providers are probed only when review findings do not cover them.
 */
export function planComponentHelperProbes({ context, document = {}, moduleResult = {}, maxProbes = MAX_HELPER_PROBES } = {}) {
  const components = exportedComponents(context);
  if (!components.length) return [];
  const byTarget = new Map(components.map((component) => [component.targetComponent, component]));
  const grouped = new Map();
  const findingSpecs = [];

  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    if (!finding || finding.false_positive || !finding.proof_of_concept) continue;
    const poc = finding.proof_of_concept;
    const rawPocText = JSON.stringify(poc);
    const needsAttackerPage = rawPocText.includes("<ATTACKER_PAGE_URL>");
    let spec = null;
    try {
      const amSpec = poc.type === "adb"
        ? helperSpecFromAmStart(finding, context, poc, { allowUnhosted: needsAttackerPage })
        : null;
      const baseSpec = helperSpecFromFinding(finding, context);
      spec = amSpec || baseSpec;
    } catch {
      spec = null;
    }
    if (!spec) continue;
    if (needsAttackerPage && spec.operation !== "start_activity") continue;
    const targetClass = candidateTargetComponent({ spec, finding }, context);
    const component = byTarget.get(`${context?.apk?.package || ""}/${targetClass}`);
    if (!component) continue;
    const candidate = { component, spec, finding, needsAttackerPage, score: 0 };
    candidate.score = scoreCandidate(candidate);
    findingSpecs.push(candidate);
  }

  for (const candidate of findingSpecs) {
    const key = candidateKey(candidate.component, candidate.spec);
    const existing = grouped.get(key);
    if (!existing || candidate.score > existing.score) grouped.set(key, candidate);
  }

  const covered = new Set([...grouped.values()].map((candidate) => candidate.component.targetComponent));
  for (const component of components) {
    if (covered.has(component.targetComponent)) continue;
    if (!["service", "provider"].includes(component.kind)) continue;
    // Permission-protected SDK internals are inventoried by the component
    // matrix; only directly reachable services/providers get generic probes.
    if (component.permission) continue;
    const candidate = genericCandidate(context, component, moduleResult);
    if (!candidate) continue;
    grouped.set(candidateKey(candidate.component, candidate.spec), candidate);
  }

  return [...grouped.values()]
    .sort((left, right) => right.score - left.score || left.component.fullName.localeCompare(right.component.fullName))
    .slice(0, Math.max(1, Math.min(MAX_HELPER_PROBES, Number(maxProbes) || MAX_HELPER_PROBES)));
}

function discoverFiles(context, document, finding) {
  const packageName = String(context?.apk?.package || "").trim();
  const text = `${JSON.stringify(document?.findings || [])}\n${JSON.stringify(finding || {})}`;
  return [...new Set(
    [...text.matchAll(/\/data\/data\/[A-Za-z0-9_.]+\/(?:shared_prefs|databases|files|cache|no_backup)\/[A-Za-z0-9_.$\-]+/g)].map((match) => match[0]),
  )].filter((item) => !packageName || item.startsWith(`/data/data/${packageName}/`)).slice(0, 8);
}

function rewriteStrings(value, url) {
  if (typeof value === "string") return value.split("<ATTACKER_PAGE_URL>").join(url);
  if (Array.isArray(value)) return value.map((item) => rewriteStrings(item, url));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, rewriteStrings(item, url)]));
  }
  return value;
}

async function waitForAttackerPageResult(reviewId, token, { mode, apiLevel, signal } = {}) {
  const deadline = Date.now() + 25000;
  while (Date.now() < deadline) {
    if (signal?.aborted) return null;
    try {
      const payload = await androidAttackerResult(reviewId, token, { mode, apiLevel, signal });
      if (payload?.received) return payload;
    } catch { /* keep polling until the page posts or the wait expires */ }
    try { await abortableSleep(500, signal); } catch { return null; }
  }
  return null;
}

async function applyAttackerPageResult({ reviewId, result, attackerPage, mode, apiLevel, signal }) {
  if (!attackerPage?.token || !result) return result;
  const collected = await waitForAttackerPageResult(reviewId, attackerPage.token, { mode, apiLevel, signal });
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
    if (data?.bridge_present === true && (readable.length > 0 || tokenValue.length > 0)) {
      result.status = "confirmed";
      result.reason = `The helper APK (different package) launched the exported activity with the hosted URL; the attacker page loaded in its WebView and executed DocumentBridge: getToken()${tokenValue ? " returned a stored token" : " executed (returned empty)"}${readable.length ? `; readFile() returned ${readable.length} app-private file(s)` : ""}. The page result was exfiltrated to HelioScan.`;
    } else if (data?.bridge_present === true && data?.token_called === true) {
      result.status = "inconclusive";
      result.reason = "The helper APK launched the exported activity and the attacker page called DocumentBridge, but the bridge returned no stored token or readable private file.";
    } else {
      result.status = "inconclusive";
      result.reason = "The helper APK launched the exported activity, but the attacker page loaded without reaching the exported DocumentBridge interface.";
    }
    const priorExfil = result.evidence?.exfil || null;
    result.evidence = {
      ...(result.evidence || {}),
      ...(priorExfil ? { helper_exfil: priorExfil } : {}),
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
    result.reason = "The helper APK launched the exported activity, but no attacker-page result reached HelioScan; URL loading and JavaScript bridge execution were not confirmed.";
  }
  return result;
}

function publicHelper(helper = {}) {
  return {
    helper_id: helper.helper_id || null,
    package_name: helper.package_name || null,
    label: helper.label || null,
    operation: helper.operation || null,
    sha256: helper.sha256 || null,
    certificate_sha256: helper.certificate_sha256 || null,
  };
}

function readableBinderReply(raw) {
  const text = String(raw || "");
  const compact = text.replace(/\./g, "").trim();
  return compact.length >= 3 && /^[\x20-\x7E]+$/.test(compact) ? compact : text;
}

export function helperObservationProof(observation = {}) {
  const helperPackage = observation.helper?.package_name || "helper APK";
  const operation = observation.operation || "probe";
  const component = observation.component?.name || "exported component";
  const componentKind = observation.component?.kind || "component";
  const lines = [];
  const page = observation.attacker_page?.result;
  if (page) {
    if (Array.isArray(page.methods) && page.methods.length) lines.push(`DocumentBridge methods: ${page.methods.join(", ")}`);
    if (page.token) lines.push(`DocumentBridge.getToken(): ${page.token}`);
    for (const file of Array.isArray(page.files) ? page.files : []) {
      if (file?.content) lines.push(`${file.path}:\n${String(file.content).slice(0, 2200)}`);
      else if (file?.error) lines.push(`${file.path}: ${file.error}`);
    }
  }
  const probe = observation.probe && typeof observation.probe === "object" ? observation.probe : {};
  if ((operation === "mission" || probe.operation === "mission") && Array.isArray(probe.steps)) {
    for (const step of probe.steps) {
      const result = step?.result && typeof step.result === "object" ? step.result : {};
      const op = String(step?.operation || "probe");
      if (op === "query_provider") {
        lines.push(`step ${step.index || "?"} query_provider rows=${Number(result.rows) || 0}${result.excerpt ? `: ${String(result.excerpt).replace(/\s+/g, " ").slice(0, 500)}` : ""}`);
      } else if (op === "call_provider") {
        lines.push(`step ${step.index || "?"} call_provider ${result.method || "call"} ok=${result.ok !== false}${result.excerpt ? `: ${String(result.excerpt).slice(0, 400)}` : ""}`);
      } else if (op === "probe_service" || op === "bind_service") {
        const returned = (Array.isArray(result.transactions) ? result.transactions : []).filter(binderReplyReturnedData);
        const rejected = binderRejectedTransactions(result).length;
        lines.push(`step ${step.index || "?"} ${op} bound=${result.bound === true}${returned.length ? ` data=${returned.map((item) => readableBinderReply(item.reply_excerpt)).join(", ").slice(0, 300)}` : rejected ? ` rejected_transactions=${rejected} no_app_data=true` : ""}`);
      } else if (op === "open_provider_file") {
        lines.push(`step ${step.index || "?"} open_provider_file read=${result.read === true}${result.excerpt ? `: ${String(result.excerpt).slice(0, 300)}` : ""}`);
      } else if (op === "start_activity") {
        lines.push(`step ${step.index || "?"} start_activity started=${result.started === true}${result.error ? ` (${String(result.error).slice(0, 200)})` : ""}`);
      } else if (op === "permission") {
        lines.push(`step ${step.index || "?"} permission ${result.permission || ""} granted=${result.granted === true}`);
      } else {
        lines.push(`step ${step.index || "?"} ${op}${result.error ? ` error=${String(result.error).slice(0, 200)}` : ""}`);
      }
    }
  } else if (operation === "query_provider") {
    const rows = Number(probe.rows) || 0;
    const columns = Array.isArray(probe.columns) && probe.columns.length ? ` columns=${probe.columns.join(",")}` : "";
    lines.push(`rows=${rows}${columns}`);
    if (probe.excerpt) lines.push(String(probe.excerpt).slice(0, 2200));
  } else if (operation === "call_provider") {
    if (probe.method) lines.push(`call(${probe.method}) ok=${probe.ok ?? true}`);
    if (probe.result) lines.push(`result: ${JSON.stringify(probe.result)}`);
    else if (probe.excerpt) lines.push(String(probe.excerpt).slice(0, 2200));
  } else if (operation === "probe_service" || operation === "bind_service") {
    const returned = (Array.isArray(probe.transactions) ? probe.transactions : []).filter(binderReplyReturnedData);
    const rejected = binderRejectedTransactions(probe).length;
    const descriptor = binderProbeDescriptor(probe);
    if (returned.length) {
      for (const item of returned.slice(0, 3)) {
        lines.push(`Binder transaction code=${item.code} reply_size=${item.reply_size}: ${readableBinderReply(item.reply_excerpt)}`);
      }
    } else if (probe.bound !== undefined) {
      lines.push(`bound=${probe.bound}${descriptor ? ` descriptor=${descriptor}` : ""}${rejected ? ` rejected_transactions=${rejected} no_app_data=true` : " no_app_data=true"}`);
      if (isAndroidAutoBinderProbe(probe)) lines.push("Standard Android Auto Car App Binder reachable; malformed transactions were rejected without returning application data.");
    }
  } else if (observation.effect?.type === "ui_output") {
    lines.push(String(observation.effect.excerpt || "").slice(0, 1800));
  } else if (operation === "start_activity" && probe) {
    lines.push(`resolved=${probe.resolved_component || probe.component || component}`);
  }
  if (!lines.length && observation.exfil?.body) {
    lines.push(JSON.stringify(observation.exfil.body).slice(0, 2600));
  }
  if (!lines.length && observation.effect) {
    lines.push(JSON.stringify(observation.effect).slice(0, 1600));
  }
  if (!lines.length) lines.push(String(observation.reason || ""));
  if (observation.status && observation.status !== "confirmed") {
    lines.unshift(`status=${observation.status}${observation.reason ? `\n${observation.reason}` : ""}`);
  }
  return {
    label: `Helper APK ${operation} — ${component}`,
    command: `helper app ${helperPackage} (separate UID) → ${operation} → ${componentKind} ${component}`,
    output: lines.join("\n").slice(0, 4000),
  };
}

function helperObservationType(operation, effect) {
  if (operation === "probe_service" || operation === "bind_service") return "component.helper_service";
  if (operation === "query_provider" || operation === "open_provider_file") return "component.helper_provider";
  if (operation === "call_provider") return "component.helper_provider_call";
  if (operation === "start_activity") return effect?.type === "ui_output" ? "component.helper_activity_ui" : "component.helper_activity";
  if (operation === "send_broadcast") return "component.helper_receiver";
  return "component.helper";
}

/**
 * Runs helper-APK probes for exported components during an Android scan and
 * folds the observations/commands into the components module result.
 */
export async function runComponentHelperProbes({
  review,
  context,
  document = {},
  moduleResult = {},
  deviceMode = null,
  apiLevel = null,
  allowStateChanging = false,
  signal = null,
  maxProbes = MAX_HELPER_PROBES,
} = {}) {
  if (!allowStateChanging || !review?.id || !context?.apk?.package) {
    return { moduleResult, count: 0, confirmed: 0 };
  }
  const helperContext = context && !context.review_id ? { ...context, review_id: review.id } : context;
  const plans = planComponentHelperProbes({ context: helperContext, document, moduleResult, maxProbes });
  if (!plans.length) return { moduleResult, count: 0, confirmed: 0 };
  const commands = [...(Array.isArray(moduleResult.commands) ? moduleResult.commands : [])];
  const observations = [...(Array.isArray(moduleResult.observations) ? moduleResult.observations : [])];
  let index = 0;
  let confirmed = 0;

  for (const plan of plans) {
    if (signal?.aborted) break;
    let spec = plan.spec;
    let finding = plan.finding;
    let attackerPage = null;
    if (plan.needsAttackerPage && finding) {
      try {
        const hosted = await androidAttackerHost(review.id, {
          mission_id: finding.id || plan.component.fullName,
          package_name: context.apk.package,
          files: discoverFiles(context, document, finding),
        }, { mode: deviceMode, apiLevel, signal });
        if (!hosted?.url) continue;
        const rewritten = rewriteStrings(JSON.parse(JSON.stringify(finding)), hosted.url);
        const rewrittenSpec = helperSpecFromAmStart(rewritten, helperContext, rewritten.proof_of_concept);
        if (!rewrittenSpec) continue;
        spec = { ...rewrittenSpec, seed_target: true };
        finding = rewritten;
        attackerPage = hosted;
      } catch {
        continue;
      }
    }
    let built;
    try {
      built = await buildHelperApk(spec, { reviewId: review.id, signal });
    } catch (buildError) {
      built = { ok: false, error: String(buildError?.message || buildError) };
    }
    if (!built?.ok || !built.helper?.helper_id) continue;
    let result;
    try {
      result = await runHelperProbe(built.helper, {
        reviewId: review.id,
        allowStateChanging: true,
        filename: review.filename || "",
        packageName: context.apk.package,
        deviceMode,
        apiLevel,
        attackerPageToken: attackerPage?.token || null,
        installTarget: false,
        signal,
      });
    } catch {
      continue;
    }
    result.evidence = {
      ...(result.evidence || {}),
      helper: built.helper,
      helper_spec: spec,
    };
    if (attackerPage?.token) {
      result = await applyAttackerPageResult({
        reviewId: review.id,
        result,
        attackerPage,
        mode: deviceMode,
        apiLevel,
        signal,
      });
    }
    const effect = result.effect || result.evidence?.effect || null;
    const probe = Array.isArray(result.evidence?.observations) ? result.evidence.observations[0] : null;
    const commandId = `component-helper:${index}:probe`;
    const observation = {
      type: helperObservationType(spec.operation, effect),
      kind: "helper_apk",
      status: result.status,
      reason: result.reason,
      component: {
        kind: plan.component.kind,
        name: plan.component.name,
        full_name: plan.component.fullName,
      },
      finding_id: plan.finding?.id || null,
      operation: spec.operation,
      helper: publicHelper(result.evidence?.helper || built.helper),
      helper_spec: {
        target_component: spec.target_component || null,
        target_package: spec.target_package || null,
        action: spec.action || null,
        data: spec.data || null,
        extras: spec.extras || {},
        observe_tap: Boolean(spec.observe_tap),
      },
      probe,
      effect,
      exfil: result.evidence?.exfil || null,
      helper_exfil: result.evidence?.helper_exfil || null,
      attacker_page: result.evidence?.attacker_page || null,
      command_id: commandId,
      command_ids: [commandId],
    };
    const proof = helperObservationProof(observation);
    observation.proof_command = proof.command;
    observation.output = proof.output;
    commands.push({
      id: commandId,
      kind: "helper",
      command: proof.command,
      label: proof.label,
      exit_code: result.status === "confirmed" ? 0 : 1,
      stdout: proof.output,
      stderr: "",
      timed_out: false,
      duration_ms: result.duration_ms || 0,
      phase: "helper",
      helper_id: built.helper.helper_id,
      helper_package: built.helper.package_name,
    });
    observations.push(observation);
    if (result.status === "confirmed") confirmed += 1;
    index += 1;
  }

  if (!index) return { moduleResult, count: 0, confirmed: 0 };
  const baseReason = String(moduleResult.reason || "").replace(/[.\s]+$/, "");
  return {
    moduleResult: {
      ...moduleResult,
      commands,
      observations,
      reason: `${baseReason ? `${baseReason}. ` : ""}Helper APK probes: ${index} run, ${confirmed} confirmed.`,
    },
    count: index,
    confirmed,
  };
}
