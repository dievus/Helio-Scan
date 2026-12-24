import fs from "node:fs";
import nodePath from "node:path";
import { config, reviewDir } from "../config.js";
import { assertLlmTargetSafe, llmRequestHeaders, resolveLlmConfig } from "../llm.js";
import { runOpenCodeJsonPrompt } from "./opencode.js";
import { androidDeviceExec, androidDeviceFridaChain, androidAttackerHost, androidAttackerResult } from "../dynamic/android-runner.js";
import { buildHelperApk, normalizeHelperSpec, runHelperProbe, HELPER_STEP_OPERATIONS, MAX_HELPER_STEPS } from "../dynamic/helper-apk.js";
import { helperObservationProof } from "../dynamic/component-helper-probes.js";
import { abortableSleep } from "../dynamic/http-runner.js";
import { helperAttackPaths } from "./attack-path-helper.js";
import { runBrowserPoC } from "../dynamic/browser-runner.js";
import { CREDENTIAL_VALUES, redactCredentialValues, redactCredentialValuesDeep, resolveCredentialMarkersDeep } from "../dynamic/credential-markers.js";
import { templatePaths } from "./attack-path-templates.js";
import { applyCredentialBinding, composeAttackLeads, composedSupersedes, publicUrl } from "./attack-path-compose.js";

export { composeAttackLeads, harvestStepProduces, proposeExpandedPaths, applyCredentialBinding } from "./attack-path-compose.js";

const STEP_KINDS = new Set(["http", "adb", "frida", "browser", "provider", "deeplink", "api-replay", "helper", "manual"]);
const SAFETY = new Set(["read_only", "state_changing", "destructive"]);
const MAX_AI_PATHS = 6;
const MAX_TOTAL_PATHS = 24;

function clean(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}

function endpointId(value) {
  return `endpoint:${clean(value, 500)}`;
}

function addNode(nodes, id, type, label, data = {}) {
  if (!id || nodes.has(id)) return;
  nodes.set(id, { id, type, label: clean(label, 300), ...data });
}

function addEdge(edges, from, to, type, data = {}) {
  if (!from || !to) return;
  if (edges.some((edge) => edge.from === from && edge.to === to && edge.type === type)) return;
  edges.push({ from, to, type, ...data });
}

function urlValue(value) {
  if (!value) return "";
  if (typeof value === "string") return value;
  if (value.scheme && value.host) {
    const path = String(value.path || "/");
    return `${value.scheme}://${value.host}${path.startsWith("/") ? path : `/${path}`}`;
  }
  return String(value.url || value.uri || value.href || "");
}

export function buildAttackFactGraph({ review, context = {}, document = null, dynamic = null } = {}) {
  const nodes = new Map();
  const edges = [];
  const apk = context?.apk || review?.partial?.apk || {};
  const packageName = clean(apk.package || review?.partial?.apk?.package, 200);
  const packageId = packageName ? `package:${packageName}` : null;
  if (packageId) addNode(nodes, packageId, "package", packageName, { package: packageName, format: apk.format || null });

  const componentId = (kind, name) => `component:${kind}:${clean(name, 300)}`;
  for (const [kind, items] of Object.entries(apk.components || {})) {
    for (const item of Array.isArray(items) ? items : []) {
      if (!item?.name) continue;
      const id = componentId(kind, item.name);
      const singular = { activities: "activity", services: "service", receivers: "receiver", providers: "provider" };
      addNode(nodes, id, singular[kind] || kind.replace(/s$/, ""), item.name, {
        exported: Boolean(item.exported),
        permission: item.permission || null,
        authorities: item.authorities || [],
      });
      if (packageId) addEdge(edges, packageId, id, "exposes");
      for (const filter of item.intent_filters || []) {
        for (const data of filter.data || []) {
          if (!data?.scheme) continue;
          const uri = `${data.scheme}://${data.host || ""}${data.path || data.pathPrefix || "/"}`;
          const id = `deeplink:${uri}`;
          addNode(nodes, id, "deep_link", uri, { scheme: data.scheme, host: data.host || null, path: data.path || data.pathPrefix || null });
          addEdge(edges, id, componentId(kind, item.name), "reaches");
        }
      }
    }
  }

  const urls = Array.isArray(apk.dex?.urls) ? apk.dex.urls : [];
  for (const raw of urls.slice(0, 80)) {
    const url = urlValue(raw);
    if (!url || !/^https?:\/\//i.test(url)) continue;
    const id = endpointId(url);
    addNode(nodes, id, "endpoint", url, { scheme: url.split(":")[0].toLowerCase() });
    if (packageId) addEdge(edges, packageId, id, "references");
  }

  const ios = context?.ios || review?.partial?.ios || {};
  for (const raw of Array.isArray(ios.urls) ? ios.urls.slice(0, 80) : []) {
    const scheme = String(raw?.scheme || "").toLowerCase();
    if (!["http", "https"].includes(scheme) || !raw?.host) continue;
    const pathPart = String(raw.path || "/");
    const url = `${scheme}://${raw.host}${pathPart.startsWith("/") ? pathPart : `/${pathPart}`}`;
    addNode(nodes, endpointId(url), "endpoint", url, { scheme, platform: "ios" });
  }
  for (const rawScheme of Array.isArray(ios.app?.url_schemes) ? ios.app.url_schemes.slice(0, 20) : []) {
    const scheme = String(rawScheme || "").replace(/:.*$/, "");
    if (!scheme) continue;
    addNode(nodes, `deeplink:ios:${scheme}`, "deep_link", `${scheme}://`, { scheme, platform: "ios" });
  }

  for (const route of context?.route_controls?.routes || []) {
    if (!route?.path) continue;
    const id = `route:${clean(route.method || "GET", 20).toUpperCase()} ${clean(route.path, 300)}`;
    addNode(nodes, id, "route", `${String(route.method || "GET").toUpperCase()} ${route.path}`, {
      middleware: route.middleware || [],
      file: route.file || null,
    });
    if (packageId) addEdge(edges, packageId, id, "exposes");
  }

  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    if (!finding?.id) continue;
    const id = `finding:${finding.id}`;
    addNode(nodes, id, "finding", `${finding.id} ${finding.title || ""}`, {
      severity: finding.severity || null,
      category: finding.category || null,
      source: finding.source || null,
      false_positive: Boolean(finding.false_positive),
    });
    for (const evidence of Array.isArray(finding.evidence) ? finding.evidence : []) {
      const path = clean(evidence?.path, 500);
      if (/^https?:\/\//i.test(path)) {
        addNode(nodes, endpointId(path), "endpoint", path, { scheme: path.split(":")[0].toLowerCase() });
        addEdge(edges, id, endpointId(path), "evidence");
      }
    }
    if (packageId) addEdge(edges, id, packageId, "concerns");
  }

  const dynamicModules = [
    ...(Array.isArray(review?.android_scan?.modules) ? review.android_scan.modules : []),
    ...(Array.isArray(review?.web_scan?.modules) ? review.web_scan.modules : []),
    ...(Array.isArray(dynamic?.modules) ? dynamic.modules : []),
  ];
  for (const module of dynamicModules) {
    if (!module?.id) continue;
    const id = `module:${module.id}`;
    addNode(nodes, id, "dynamic_module", module.label || module.id, {
      status: module.status || null,
      safety: module.safety || null,
    });
    if (packageId) addEdge(edges, packageId, id, "tested_by");
    for (const observation of Array.isArray(module.observations) ? module.observations : []) {
      if (!observation?.type) continue;
      const observationId = `observation:${module.id}:${observation.type}:${observation.url || observation.key || observation.activity || ""}`;
      addNode(nodes, observationId, "observation", observation.type, {
        module: module.id,
        url: /^https?:\/\//i.test(String(observation.url || "")) ? (publicUrl(observation.url) || null) : (observation.url || null),
        method: observation.method || null,
        sensitive: Boolean(observation.sensitive),
      });
      addEdge(edges, id, observationId, "observed");
      const observedUrl = publicUrl(observation.url);
      if (observedUrl) {
        addNode(nodes, endpointId(observedUrl), "endpoint", observedUrl, {
          scheme: observedUrl.split(":")[0].toLowerCase(),
          observed: true,
        });
        addEdge(edges, observationId, endpointId(observedUrl), "references");
      }
      const tamperedUrl = publicUrl(observation.tampered_url);
      if (tamperedUrl) {
        addNode(nodes, endpointId(tamperedUrl), "endpoint", tamperedUrl, {
          scheme: tamperedUrl.split(":")[0].toLowerCase(),
          observed: true,
          tampered: true,
        });
        addEdge(edges, observationId, endpointId(tamperedUrl), "tampers");
      }
    }
  }

  for (const entry of Array.isArray(context?.vault_entries) ? context.vault_entries : []) {
    const entryId = entry?.id || entry?.vaultId;
    if (!entryId) continue;
    const id = `credential:${entryId}`;
    addNode(nodes, id, "credential", entry.label || entry.kind || entry.source || "credential", {
      kind: entry.kind || null,
      source: entry.source || null,
      path: entry.path || entry.metadata?.path || null,
    });
    if (packageId) addEdge(edges, packageId, id, "captured");
  }

  const secondaryAccount = clean(review?.android_scan?.secondary_account_id, 120);
  if (secondaryAccount) {
    addNode(nodes, `account:${secondaryAccount}`, "account", `secondary ${secondaryAccount}`, { role: "secondary" });
  }

  for (const attackPath of Array.isArray(review?.attack_paths) ? review.attack_paths : []) {
    if (!attackPath?.id) continue;
    const pathNodeId = `attack_path:${attackPath.id}`;
    addNode(nodes, pathNodeId, "attack_path", attackPath.title || attackPath.id, {
      status: attackPath.status || "proposed",
      confidence: attackPath.confidence || null,
    });
    for (const fact of attackPath.required_facts || []) addEdge(edges, pathNodeId, fact, "uses");
    const lastRun = attackPath.last_run;
    if (!lastRun) continue;
    for (const [index, resultStep] of (lastRun.steps || []).entries()) {
      if (!resultStep?.status || resultStep.status === "queued") continue;
      const resultId = `path_result:${attackPath.id}:${index}`;
      addNode(nodes, resultId, "path_result", `${attackPath.id} step ${index + 1} ${resultStep.status}`, {
        status: resultStep.status,
        kind: resultStep.kind || null,
        excerpt: String(resultStep.excerpt || resultStep.output || resultStep.error || "").slice(0, 300),
      });
      addEdge(edges, pathNodeId, resultId, "produced");
    }
  }

  const byType = {};
  for (const node of nodes.values()) byType[node.type] = (byType[node.type] || 0) + 1;
  return {
    nodes: [...nodes.values()],
    edges,
    nodeIds: new Set(nodes.keys()),
    summary: { nodes: nodes.size, edges: edges.length, by_type: byType, package: packageName || null },
  };
}

function step(kind, target, action, safety = "read_only", expected = "", stop = "", extra = {}) {
  return {
    kind: STEP_KINDS.has(kind) ? kind : "manual",
    target: clean(target, 600),
    action: clean(action, 600),
    safety: SAFETY.has(safety) ? safety : "state_changing",
    expected_evidence: clean(expected, 400),
    stop_condition: clean(stop, 300),
    ...extra,
  };
}

function path({ id, title, goal, impact = "", confidence = "medium", severity = "high", preconditions = [], requiredFacts = [], steps = [], successCriteria = "", why = "", origin = "deterministic" }) {
  return {
    id,
    title: clean(title, 240),
    goal: clean(goal, 600),
    confidence: ["low", "medium", "high"].includes(confidence) ? confidence : "medium",
    severity_if_successful: ["critical", "high", "medium", "low"].includes(severity) ? severity : "high",
    preconditions: preconditions.map((item) => clean(item, 300)).filter(Boolean).slice(0, 8),
    required_facts: requiredFacts.map((item) => clean(item, 300)).filter(Boolean).slice(0, 20),
    steps: steps.slice(0, 12).map((item, index) => ({
      ...item,
      depends_on: Array.isArray(item.depends_on) ? item.depends_on : (index === 0 ? [] : [index]),
      consumes: item.consumes || (index === 0 ? "initial facts" : `result of step ${index}`),
    })),
    linear: true,
    impact: clean(impact, 400) || clean(successCriteria, 400),
    success_criteria: clean(successCriteria, 500),
    why_this_path: clean(why, 1000),
    origin,
    status: "proposed",
  };
}

function containsText(value, pattern) {
  return pattern.test(String(value || ""));
}

function commandStep(command, { packageName, consumes, produces, evidence }) {
  const adb = adbCommandFromArgv(command?.argv);
  if (!adb) return null;
  return step("adb", packageName || "package", adb, "read_only", evidence, "", {
    consumes,
    produces,
  });
}

function firstCommand(commands, pattern) {
  return (Array.isArray(commands) ? commands : []).find((command) => pattern.test(String(command?.id || "")) && Array.isArray(command?.argv));
}

function httpTargetFromFindings(findings, fallback = "") {
  const text = (Array.isArray(findings) ? findings : [])
    .map((finding) => `${finding?.impact || ""} ${(finding?.evidence || []).map((item) => `${item?.path || ""} ${item?.excerpt || ""}`).join(" ")}`)
    .join(" ");
  const match = text.match(/https?:\/\/[^\s"']+\/api\/notes[^\s"']*/i);
  return match ? match[0] : fallback;
}

function verifiedChains({ findings = [], packageName = "", graph = null, context = null, review = null } = {}) {
  const chains = [];
  const push = (value) => {
    if (value && Array.isArray(value.steps) && value.steps.length >= 2) chains.push(value);
  };
  const find = (pattern) => findings.find((finding) => containsText(`${finding?.id || ""} ${finding?.title || ""} ${finding?.impact || ""}`, pattern));

  const sql = find(/\bsql injection\b|\bsqli\b|provider sql/i);
  if (sql) {
    const validation = sql.dynamic_validation || {};
    const commands = Array.isArray(validation.commands) ? validation.commands : [];
    const dumps = (Array.isArray(sql.data_dumps) ? sql.data_dumps : validation.data_dumps || [])
      .filter((dump) => dump?.command);
    const steps = [];
    const baseline = firstCommand(commands, /:static-baseline$|:baseline$/i);
    const union = firstCommand(commands, /:static-union$|:sqli-union/i);
    if (baseline) {
      steps.push(commandStep(baseline, {
        packageName,
        consumes: "provider authority and path from the finding",
        produces: "baseline rows and cursor column names",
        evidence: "The provider returns its normal application rows.",
      }));
    }
    if (union) {
      steps.push(commandStep(union, {
        packageName,
        consumes: "provider query shape and column count from the baseline",
        produces: "confirmed SQL injection and injected-column mapping",
        evidence: "The injected UNION returns a sentinel row.",
      }));
    }
    for (const dump of dumps.slice(0, 2)) {
      const rows = Number(dump.row_count) || 0;
      const columns = Array.isArray(dump.sensitive_columns) && dump.sensitive_columns.length
        ? `, including ${dump.sensitive_columns.join(", ")}`
        : "";
      steps.push(step("adb", packageName || "package", dump.command, "read_only", `${rows} row${rows === 1 ? "" : "s"} from ${dump.database || "database"}/${dump.table || "table"}.`, "", {
        consumes: `table ${dump.table || "from the schema"} and columns recovered from the injection`,
        produces: `${rows} extracted row${rows === 1 ? "" : "s"}${columns}`,
      }));
    }
    if (steps.length >= 2) {
      const tables = [...new Set(dumps.map((dump) => `${dump.database || "database"}/${dump.table || "table"}`))];
      const sensitive = [...new Set(dumps.flatMap((dump) => dump.sensitive_columns || []))];
      const columns = [...new Set(dumps.flatMap((dump) => dump.columns || []))];
      const totalRows = dumps.reduce((total, dump) => total + (Number(dump.row_count) || 0), 0);
      push(path({
        id: `AP-C${String(chains.length + 1).padStart(2, "0")}`,
        title: `Provider SQL injection to full ${tables.join(", ") || "application data"} disclosure`,
        goal: "Confirm the provider injection, recover the result-column mapping, and dump every reachable application row rather than stopping at a syntax error.",
        impact: totalRows
          ? `Full disclosure of ${tables.join(", ") || "the application tables"} (${totalRows} row${totalRows === 1 ? "" : "s"})${columns.length ? ` with columns ${columns.join(", ")}` : ""}${sensitive.length ? `, including ${sensitive.join(", ")}` : ""}. Every stored note body, owner identifier, and embedded secret is exposed and can be reused against the app.`
          : sql.impact || "An attacker can read data outside the intended provider query.",
        confidence: "high",
        severity: "critical",
        requiredFacts: [`finding:${sql.id}`, graph?.summary?.package ? `package:${graph.summary.package}` : null].filter(Boolean),
        preconditions: ["The package is installed on the authorized emulator and the exported provider is reachable."],
        steps,
        successCriteria: `The provider returns the schema and the full row set${sensitive.length ? ` including ${sensitive.join(", ")}` : ""}.`,
        why: `Finding ${sql.id} already confirmed injection, and the dynamic scan already extracted rows from this provider.`,
        origin: "verified",
      }));
    }
  }

  const debug = find(/debuggable|private storage|shared preferences|auth state/i);
  if (debug) {
    const validation = debug.dynamic_validation || {};
    const commands = Array.isArray(validation.commands) ? validation.commands : [];
    const runAsId = firstCommand(commands, /run-as.*\bid\b/i) || commands.find((command) => /run-as/.test(String(command?.argv?.join(" ") || "")) && /\bid\b/.test(String(command?.argv?.join(" ") || "")));
    const runAsLs = commands.find((command) => /run-as/.test(String(command?.argv?.join(" ") || "")) && /\bls\b/.test(String(command?.argv?.join(" ") || "")));
    const steps = [];
    steps.push(step("adb", packageName || "package", `adb shell 'run-as ${packageName} id'`, "read_only", "The shell can read the app-private directory.", "", {
      consumes: "debuggable=true from the static finding",
      produces: "run-as shell access to the app sandbox",
    }));
    if (runAsId) {
      const command = adbCommandFromArgv(runAsId.argv);
      if (command) steps[0] = step("adb", packageName || "package", command, "read_only", "The shell can read the app-private directory.", "", {
        consumes: "debuggable=true from the static finding",
        produces: "run-as shell access to the app sandbox",
      });
    }
    const lsCommand = runAsLs ? adbCommandFromArgv(runAsLs.argv) : `adb shell 'run-as ${packageName} ls -l /data/data/${packageName}/shared_prefs'`;
    if (lsCommand) {
      steps.push(step("adb", packageName || "package", lsCommand, "read_only", "The shared-preferences file is listed.", "", {
        consumes: "run-as access from step 1",
        produces: "the exact shared-preferences path",
      }));
    }
    steps.push(step("adb", packageName || "package", `adb shell 'run-as ${packageName} cat /data/data/${packageName}/shared_prefs/*.xml'`, "read_only", "Persisted token, API key, or session secret.", "", {
      consumes: "the shared-preferences path from step 2",
      produces: "persisted credentials and authentication state",
    }));
    push(path({
      id: `AP-C${String(chains.length + 1).padStart(2, "0")}`,
      title: "Debuggable build exposes app-private storage",
      goal: "Use the debuggable build's run-as access to inspect private storage and determine whether credentials or session state are present.",
      impact: "Read app-private files if run-as succeeds. A token or session secret is only exposed if one is actually present in the read files.",
      confidence: "high",
      severity: "high",
      requiredFacts: [`finding:${debug.id}`, graph?.summary?.package ? `package:${graph.summary.package}` : null].filter(Boolean),
      preconditions: ["The package is installed on the authorized emulator and the build is debuggable."],
      steps,
      successCriteria: "run-as access is confirmed and the private files are readable. Credential exposure is only confirmed if a token, key, or session secret is actually present.",
      why: `Finding ${debug.id} confirms a debuggable build. run-as access is provable; credential exposure is not assumed.`,
      origin: "verified",
    }));
  }

  const xssCandidates = findings.filter((finding) => containsText(`${finding?.title || ""} ${finding?.impact || ""}`, /\bxss\b|javascript execution|webview/i));
  const xss = xssCandidates.find((finding) => {
    const commands = Array.isArray(finding?.dynamic_validation?.commands) ? finding.dynamic_validation.commands : [];
    return Boolean(finding?.proof_of_concept?.code)
      || commands.some((command) => /am start|input text/i.test(String(command?.argv?.join(" ") || "")));
  }) || xssCandidates[0];
  if (xss) {
    const validation = xss.dynamic_validation || {};
    const commands = Array.isArray(validation.commands) ? validation.commands : [];
    const payload = commands.find((command) => /:xss|:payload$/i.test(String(command?.id || "")) && /am start|input/.test(String(command?.argv?.join(" ") || "")))
      || commands.find((command) => /am start|input/.test(String(command?.argv?.join(" ") || "")));
    const observe = commands.find((command) => /:observe$|logcat|uiautomator/i.test(String(command?.id || "")) && command !== payload);
    const steps = [];
    if (payload) {
      steps.push(commandStep(payload, {
        packageName,
        consumes: "the exported component and attacker-controlled input from the finding",
        produces: "attacker JavaScript or payload execution in the app",
        evidence: "The payload reaches the WebView or UI sink.",
      }));
    }
    if (observe) {
      steps.push(commandStep(observe, {
        packageName,
        consumes: "the launched payload from step 1",
        produces: "logcat or UI evidence that JavaScript executed",
        evidence: "A marker such as HELIOSCAN_XSS appears in logcat or the UI dump.",
      }));
    }
    if (steps.length >= 2) {
      push(path({
        id: `AP-C${String(chains.length + 1).padStart(2, "0")}`,
        title: "Exported WebView entry point to JavaScript execution",
        goal: "Deliver a JavaScript payload through the exported component and prove execution in the app WebView.",
        impact: "Execute attacker-controlled JavaScript in the app WebView. This proves script execution; reading cookies, session storage, or rendered data requires an additional proven step.",
        confidence: "high",
        severity: "high",
        requiredFacts: [`finding:${xss.id}`, graph?.summary?.package ? `package:${graph.summary.package}` : null].filter(Boolean),
        preconditions: ["The exported activity is reachable on the authorized emulator."],
        steps,
        successCriteria: "The JavaScript marker executes in the app WebView and is visible in the observation step.",
        why: `Finding ${xss.id} confirms JavaScript execution through the exported component.`,
        origin: "verified",
      }));
    }
  }

  const xssFallback = xss;
  if (xssFallback && !chains.some((chain) => /javascript execution/i.test(chain.title))) {
    const code = String(xssFallback.proof_of_concept?.code || "");
    const payloadLine = code.split(/\r?\n/).map((line) => line.trim()).find((line) => /am start|input text/i.test(line));
    if (payloadLine) {
      push(path({
        id: `AP-C${String(chains.length + 1).padStart(2, "0")}`,
        title: "Exported WebView entry point to JavaScript execution",
        goal: "Deliver the confirmed JavaScript payload through the exported component and observe execution in the app.",
        impact: "Execute attacker-controlled JavaScript in the app WebView. Script execution alone does not prove cookie, session, or data theft.",
        confidence: "high",
        severity: "high",
        requiredFacts: [`finding:${xssFallback.id}`, graph?.summary?.package ? `package:${graph.summary.package}` : null].filter(Boolean),
        preconditions: ["The exported activity is reachable on the authorized emulator."],
        steps: [
          step("adb", packageName || "package", payloadLine, "read_only", "The JavaScript payload reaches the WebView.", "", {
            consumes: "the exported component and URL parameter from the finding",
            produces: "attacker JavaScript execution in the app",
          }),
          step("adb", packageName || "package", "adb shell logcat -d -t 500", "read_only", "The JavaScript marker appears in logcat.", "", {
            consumes: "the payload execution from step 1",
            produces: "runtime proof that the payload executed",
          }),
        ],
        successCriteria: "The JavaScript marker or a changed WebView state proves execution.",
        why: `Finding ${xssFallback.id} confirms JavaScript execution through the exported component.`,
        origin: "verified",
      }));
    }
  }

  const exported = find(/exported activities|exported components|admin activity|admin surface/i);
  const componentContext = context?.apk?.components || review?.partial?.apk?.components || {};
  const adminActivity = (componentContext.activities || []).find((item) => (
    item?.exported && /admin/i.test(`${item.name || ""} ${item.label || ""}`)
  ));
  if (exported && adminActivity) {
    const commands = Array.isArray(exported.dynamic_validation?.commands) ? exported.dynamic_validation.commands : [];
    const adminClass = componentClass(packageName, adminActivity.name);
    const launchCommand = commands.find((command) => {
      const argv = String(command?.argv?.join(" ") || "");
      return /am\s+start(?!-foreground-service)/i.test(argv) && argv.includes(adminClass);
    });
    const launch = launchCommand
      ? adbCommandFromArgv(launchCommand.argv)
      : `adb shell am start -W -n ${packageName}/${adminClass}`;
    const provider = (componentContext.providers || []).find((item) => (
      item?.exported
      && Array.isArray(item.authorities) && item.authorities.length
      && !/fileprovider|firebaseinitprovider|initializationprovider|facebookinitprovider/i.test(item.name || "")
    ));
    const steps = [
      step("adb", packageName || "package", launch, "read_only", "The admin activity opens without a permission prompt.", "", {
        consumes: "the exported admin component from the finding",
        produces: "the admin surface running as the target app",
      }),
      step("adb", packageName || "package", 'adb shell "uiautomator dump /sdcard/admin_ui.xml >/dev/null && cat /sdcard/admin_ui.xml"', "read_only", "The admin UI hierarchy and any owner identifiers.", "", {
        consumes: "the admin activity launched in step 1",
        produces: "admin screen content and exposed account identifiers",
      }),
    ];
    if (provider) {
      steps.push(step("adb", packageName || "package", `adb shell content query --uri content://${provider.authorities[0]}/notes --where "owner='admin'"`, "read_only", "Admin-owned provider records.", "", {
        consumes: "the admin owner identifier observed in step 2",
        produces: "admin-owned application records",
      }));
    }
    push(path({
      id: `AP-C${String(chains.length + 1).padStart(2, "0")}`,
      title: "Exported admin activity to admin data disclosure",
      goal: provider
        ? "Open the exported admin surface, capture the UI state, and use the exposed admin identifier to read admin-owned data."
        : "Open the exported admin surface without authentication and capture admin-only UI content.",
      impact: provider
        ? "An unprivileged caller can open the admin surface without authentication and pivot to admin-owned application records."
        : "An unprivileged caller can open the admin surface without authentication and view admin-only content.",
      confidence: "high",
      severity: "high",
      requiredFacts: [`finding:${exported.id}`, graph?.summary?.package ? `package:${graph.summary.package}` : null].filter(Boolean),
      preconditions: [provider
        ? "The exported activity and provider are reachable on the authorized emulator."
        : "The exported admin activity is reachable on the authorized emulator."],
      steps,
      successCriteria: provider
        ? "The admin activity opens, the UI dump is captured, and the provider returns admin-owned data."
        : "The admin activity opens without a permission prompt and the UI dump shows admin-only content.",
      why: `Finding ${exported.id} confirms an exported admin surface with no permission guard.`,
      origin: "verified",
    }));
  }

  return chains;
}

export function deterministicPaths(graph, { review, context, document } = {}) {
  const paths = [];
  const apk = context?.apk || review?.partial?.apk || {};
  const packageName = apk.package || review?.partial?.apk?.package || "";
  const packageId = packageName ? `package:${packageName}` : null;
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  const composed = composeAttackLeads({ document, context, review, graph });
  let helperCoveredFacts = new Set();
  const push = (value) => {
    if (paths.length >= MAX_TOTAL_PATHS) return;
    if (composedSupersedes(composed, value)) return;
    if (value?.origin !== "helper"
      && (value?.required_facts || []).some((fact) => helperCoveredFacts.has(fact) && /^(?:finding|component|deeplink):/.test(String(fact)))) return;
    paths.push(value);
  };

  // Helper-APK paths demonstrate the attack from a separate installed app UID
  // and supersede generic shell/template reachability paths over the same
  // finding or component.
  const helperChains = helperAttackPaths({ graph, review, context, document });
  helperCoveredFacts = new Set(helperChains.flatMap((item) => item.required_facts || []));
  for (const chain of helperChains) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    paths.push(chain);
  }

  for (const chain of composed) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    push(chain);
  }

  for (const chain of verifiedChains({ findings, packageName, graph, context, review })) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    push(chain);
  }

  // Reusable templates cover common reachability and transport chains that do
  // not need a model call. They are appended after verified chains and before
  // the one-off single-step probes below.
  for (const chain of templatePaths({ graph, review, context, document })) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    push(chain);
  }

  const ios = context?.ios || review?.partial?.ios || {};
  for (const raw of Array.isArray(ios.urls) ? ios.urls.slice(0, 5) : []) {
    const scheme = String(raw?.scheme || "").toLowerCase();
    if (!["http", "https"].includes(scheme) || !raw?.host) continue;
    const pathPart = String(raw.path || "/");
    const url = `${scheme}://${raw.host}${pathPart.startsWith("/") ? pathPart : `/${pathPart}`}`;
    push(path({
      id: `AP-IOS${String(paths.length + 1).padStart(2, "0")}`,
      title: `Probe iOS endpoint ${raw.host}${pathPart}`,
      goal: "Replay a statically referenced iOS endpoint and inspect the response for data exposure or input handling.",
      confidence: "medium",
      severity: "medium",
      preconditions: ["The endpoint is reachable from the authorized test environment."],
      requiredFacts: [endpointId(url)],
      steps: [
        step("http", url, "Request the endpoint and inspect status, headers, body, and redirects.", "read_only", "A response or a clear rejection."),
      ],
      successCriteria: "The endpoint is reachable and returns data or accepts input that the app relies on.",
      why: "The iOS binary references this endpoint.",
    }));
  }

  for (const finding of findings.slice(0, 12)) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    if (finding.false_positive) continue;
    const evidence = Array.isArray(finding.evidence) ? finding.evidence[0] : null;
    const url = evidence && /^https?:\/\//i.test(evidence.path || "") ? evidence.path : null;
    const poc = finding.proof_of_concept || null;
    const exploit = poc?.injection_point || null;
    const dynamicCommands = (Array.isArray(finding.dynamic_validation?.commands) ? finding.dynamic_validation.commands : [])
      .filter((command) => Array.isArray(command.argv) && command.argv.length && command.kind !== "tool")
      .slice(0, 4);
    const steps = [];
    if (poc?.code && poc.type === "adb") {
      for (const line of String(poc.code).split(/\r?\n/)) {
        const command = line.trim();
        if (!replayableAdbCommand(command)) continue;
        steps.push(step(
          "adb",
          packageName || "package",
          command,
          "read_only",
          poc.expected_vulnerable || "The captured payload produces the reported result.",
        ));
        if (steps.length >= 4) break;
      }
    } else if (poc?.code && poc.type === "http") {
      const requestUrl = poc.request?.url || url || "";
      if (requestUrl) {
        steps.push(step(
          "http",
          requestUrl,
          poc.title || "Replay the captured proof of concept and compare the response with the baseline.",
          "read_only",
          poc.expected_vulnerable || "The captured payload produces the reported result.",
        ));
      }
    }
    if (!steps.length && dynamicCommands.length) {
      for (const command of dynamicCommands) {
        const adb = adbCommandFromArgv(command.argv);
        if (!replayableAdbCommand(adb)) continue;
        steps.push(step("adb", packageName || "package", adb, "read_only", "The dynamic scan already produced this command and result."));
      }
    }
    if (!steps.length && url) {
      steps.push(step(
        "http",
        url,
        "Replay the evidence request and compare the response to the reported claim.",
        "read_only",
        "Response, logcat, or artifact that confirms the claim.",
      ));
    }
    if (!steps.length) continue;
    const commandInjection = containsText(
      `${finding.title || ""} ${finding.impact || ""} ${poc?.expected_vulnerable || ""}`,
      /command injection|shell command|os command|;\s*id\b|\|\s*id\b/i,
    );
    if (commandInjection) {
      // `am start` returning 0 only proves the intent was dispatched. The
      // injected command's output appears in either the app UI or logcat, so
      // require an explicit observation step instead of treating the launch
      // as the impact.
      if (steps[0]) steps[0].expected_evidence = "The intent was dispatched to the exported component.";
      const observe = steps.find((item) => /uiautomator|logcat/i.test(item.action || ""));
      const expected = "Shell identity output such as uid=... gid=..., proving the injected command ran.";
      if (observe) {
        observe.expected_evidence = expected;
        if (/uiautomator/i.test(observe.action || "") && !/logcat/i.test(observe.action || "")) {
          observe.action = "adb shell 'uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml; logcat -d -t 500'";
        }
      } else {
        steps.push(step(
          "adb",
          packageName || "package",
          "adb shell 'uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml; logcat -d -t 500'",
          "read_only",
          expected,
        ));
      }
    }
    push(path({
      id: `AP-D${String(paths.length + 1).padStart(2, "0")}`,
      title: `Validate ${finding.id}: ${finding.title}`,
      goal: `Confirm or refute the ${String(finding.severity || "reported").toLowerCase()} finding with the exact captured payload and then extend it to schema and data extraction.`,
      confidence: finding.confidence || "medium",
      severity: finding.severity || "high",
      requiredFacts: [`finding:${finding.id}`, packageId].filter(Boolean),
      preconditions: ["The target or package is reachable in the authorized test environment."],
      steps,
      successCriteria: "The exact payload reproduces the reported result, and schema or non-projected data is reachable.",
      why: `Finding ${finding.id} is active and has an executable proof of concept.`,
    }));
  }

  const idor = findings.filter((finding) => /idor|object-level authorization/i.test(`${finding.title || ""} ${finding.impact || ""}`));
  for (const finding of idor.slice(0, 3)) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    const evidenceUrl = (finding.evidence || []).map((item) => item?.path).find((value) => /^https?:\/\//i.test(String(value || "")));
    if (!evidenceUrl) continue;
    push(path({
      id: `AP-D${String(paths.length + 1).padStart(2, "0")}`,
      title: `Replay object identifiers for ${finding.id}`,
      goal: "Determine whether changing an object identifier returns another user's data.",
      confidence: "medium",
      severity: "high",
      requiredFacts: [`finding:${finding.id}`, packageId].filter(Boolean),
      steps: [
        step("http", evidenceUrl, "Replay the captured request with the object identifier incremented or replaced.", "read_only", "A different object, a 401/403/404, or no change."),
      ],
      successCriteria: "The tampered request returns different object data.",
      why: "The finding identifies an object-level authorization risk.",
    }));
  }

  // Paths already proven by dynamic scans and verification do not require the
  // operator to supply anything. Replay the exact commands the runner used.
  const androidModules = Array.isArray(review?.android_scan?.modules) ? review.android_scan.modules : [];
  for (const module of androidModules.filter((item) => item?.status === "confirmed" && Array.isArray(item.data_dumps) && item.data_dumps.length).slice(0, 3)) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    const steps = module.data_dumps
      .filter((dump) => dump?.command)
      .slice(0, 4)
      .map((dump) => step("adb", packageName || "package", dump.command, "read_only", `Rows from ${dump.database || "database"}/${dump.table || "table"}.`));
    if (!steps.length) continue;
    push(path({
      id: `AP-D${String(paths.length + 1).padStart(2, "0")}`,
      title: `Replay verified data extraction from ${module.label || module.id}`,
      goal: "Re-run the exact database extraction commands the Android scan already confirmed.",
      confidence: "high",
      severity: "high",
      requiredFacts: [`module:${module.id}`, packageId].filter(Boolean),
      steps,
      successCriteria: "The same rows are returned by the replayed commands.",
      why: `The ${module.id} module already extracted structured rows in this review.`,
    }));
  }
  const verificationResults = Array.isArray(review?.dynamic?.results) ? review.dynamic.results : [];
  for (const result of verificationResults.filter((item) => item?.status === "confirmed").slice(0, 3)) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    const steps = [];
    for (const command of (Array.isArray(result.commands) ? result.commands : []).slice(0, 3)) {
      if (command?.kind === "tool" || !Array.isArray(command?.argv) || !command.argv.length) continue;
      const adb = adbCommandFromArgv(command.argv);
      if (adb) steps.push(step("adb", packageName || "package", adb, "read_only", "The verification run already confirmed this command."));
    }
    if (!steps.length) {
      for (const httpStep of (Array.isArray(result.steps) ? result.steps : []).slice(0, 3)) {
        const method = String(httpStep.method || "GET").toUpperCase();
        if (!["GET", "HEAD", "OPTIONS"].includes(method) || !httpStep.target) continue;
        steps.push(step("http", httpStep.target, `Replay the confirmed ${method} request and compare the response.`, "read_only", "The verification run already confirmed this request."));
      }
    }
    if (!steps.length) continue;
    push(path({
      id: `AP-D${String(paths.length + 1).padStart(2, "0")}`,
      title: `Replay verified ${result.id}: ${result.title || "finding"}`,
      goal: "Re-run the exact request or command that the verification run already reproduced.",
      confidence: "high",
      severity: result.status === "confirmed" ? "high" : "medium",
      requiredFacts: [`finding:${result.id}`, packageId].filter(Boolean),
      steps,
      successCriteria: "The same command or request reproduces the confirmed result.",
      why: `Verification result ${result.id} is confirmed in this review.`,
    }));
  }

  const cleartext = graph.nodes.filter((node) => node.type === "endpoint" && node.scheme === "http");
  const cleartextFinding = findings.find((finding) => /cleartext|HTTP traffic/i.test(String(finding.title || "")));
  for (const node of cleartext.slice(0, 2)) {
    if (paths.length >= MAX_TOTAL_PATHS) break;
    push(path({
      id: `AP-D${String(paths.length + 1).padStart(2, "0")}`,
      title: cleartextFinding
        ? `Validate ${cleartextFinding.id}: cleartext endpoint ${node.label}`
        : `Inspect cleartext endpoint ${node.label}`,
      goal: "Capture or replay the cleartext request and determine what data is exposed.",
      confidence: "high",
      severity: "medium",
      requiredFacts: [node.id, cleartextFinding ? `finding:${cleartextFinding.id}` : null, packageId].filter(Boolean),
      steps: [
        step("http", node.label, "Request the cleartext endpoint and inspect headers, body, and redirects.", "read_only", "Request and response evidence."),
      ],
      successCriteria: "The endpoint is reachable over HTTP and returns or accepts sensitive data.",
      why: cleartextFinding
        ? `Finding ${cleartextFinding.id} confirms cleartext traffic, and the APK references this HTTP endpoint.`
        : "The APK references a cleartext HTTP endpoint.",
    }));
  }

  return paths;
}

export function graphPrompt({ graph, review, context, document, covered = [], allowSecrets = false, credentialBlock = "" }) {
  const findings = (Array.isArray(document?.findings) ? document.findings : []).slice(0, 12).map((finding) => ({
    id: finding.id,
    title: finding.title,
    severity: finding.severity,
    source: finding.source,
    status: finding.status,
    impact: String(finding.impact || "").slice(0, 300),
    evidence: (finding.evidence || []).slice(0, 2).map((item) => ({ path: item.path, claim: item.claim })),
  }));
  return `You are an authorized mobile and web attack-path planner. Build attack paths ONLY from the supplied facts.

FACTS:
${JSON.stringify({
    package: graph.summary.package,
    stack: context?.stack || review?.stack || null,
    filename: review?.filename || null,
    nodes: graph.nodes.slice(0, 60),
    edges: graph.edges.slice(0, 80),
    findings,
    already_covered: covered.slice(0, 12),
  }, null, 2)}
${credentialBlock ? `
${credentialBlock}
` : ""}
Return exactly one JSON object:
{
  "paths": [
    {
      "title": "short path name",
      "goal": "what the path tries to prove",
      "impact": "the concrete business or technical impact if the chain succeeds",
      "confidence": "low|medium|high",
      "severity_if_successful": "critical|high|medium|low",
      "preconditions": ["..."],
      "required_facts": ["node IDs from FACTS"],
      "steps": [
        {
          "kind": "http|adb|frida|browser|provider|deeplink|api-replay",
          "target": "URL, component, package, or fact ID",
          "action": "one concrete action that uses the previous step result",
          "safety": "read_only|state_changing|destructive",
          "depends_on": [1],
          "consumes": "the exact value or access obtained from the previous step",
          "produces": "the value, credential, session, or access this step yields",
          "expected_evidence": "what proves success or failure",
          "stop_condition": "when to stop"
        }
      ],
      "success_criteria": "what would confirm the path",
      "why_this_path": "the exact facts that justify it"
    }
  ]
}

Rules:
- Every path must be executable start-to-finish by the built-in runner. Never emit manual steps, operator tasks, tester-owned infrastructure, or values the operator must supply.
- Never use placeholders such as <apk>, <package>, <token>, <url>, <host>, <file>, or tester-created resources. Derive every value from FACTS or from a previous step's output.
- Prefer paths that dynamic scanning or verification already confirmed. Reuse their exact commands, requests, endpoints, tokens, and data.
- If a path needs a credential, session, file, or value that is not already present in FACTS or obtainable from a previous step, omit the path entirely.
- Every path is an impact-driven lateral-movement chain. Step N must consume something produced by step N-1. Never list independent probes or a checklist.
- Structure each path as: initial foothold or access → credential, token, session, or data access → lateral movement or privilege step → concrete impact.
- State one explicit impact per path and make the final step prove it.
- Write titles as tests or hypotheses, never as achieved outcomes. Do not use "exposes", "recovers", "recovered", "dumps", "dumped", or "succeeds" in a title. Use "Test whether..." or "Assess...".
- The first step must establish a prerequisite: a credential, token, session, file, provider cursor, component access, or runtime observation.
- Later steps must explicitly use that result. For example: obtain a token, replay an authenticated request with it, then use the returned object ID to reach the next object.
- Set depends_on to the previous step's 1-based index. The first step has depends_on [].
- If a step cannot succeed without the previous step, it belongs in the same path. If it does not depend on the previous step, move it to a separate path.
- Use only node IDs and values that appear in FACTS.
- Do not invent hosts, components, credentials, or endpoints.
- When a step consumes a token or session from shared preferences, verify it is a live bearer/session token before treating it as authentication. Static API keys and admin labels are not session tokens; if the app logs in through an endpoint, add the login step and consume the token returned by that step.
- When a path reads persisted authentication state, account for a freshly installed or reset device: launch the app and perform the login step before reading the preference file.
- Every target must be concrete. Never emit placeholders such as <tester-page>, <tester-provider>, <benign-item>, content://*/, or https:///.
- For provider steps, use a real content://<authority>/ value from a provider node.
- For deep links, use a real scheme, host, and path from a deep_link node. Custom schemes are valid with an empty host.
- If a step needs infrastructure outside the target (a tester-owned provider, a hosted file, a proxy, or a signed-in account), use kind manual and put the exact setup and command in action.
- Every manual step must include at least one exact adb shell or curl command in action, the package or provider it targets, and the evidence to record.
- Prefer read_only steps. Mark state-changing steps honestly.
- Authorized lateral movement and privilege escalation inside the target app and its APIs are in scope. Step N must hand a credential, object id, URL, cursor, or component access to step N+1 through consumes and produces.
- Do not propose destructive host actions, wiping data, persistence outside the target app, or activity against anything other than the authorized target.
- When FACTS contain at least two finding, credential, endpoint, observation, or component IDs, every path must list at least two of those IDs in required_facts.
${allowSecrets
    ? "- Use review credentials only through their credential:<id> or Vault marker references in steps. Never copy raw secret values into titles or stored paths. Execution resolves the reference separately."
    : "- Credential node IDs are references only. Never place secret values in the path. Execution binds vault and runtime credentials separately."}
- Return at most 6 paths. Prefer paths that add a distinct chain over restating a finding already covered by the deterministic paths.
- Do not duplicate any title in already_covered.
- Keep each path to at most 8 steps.`;
}

async function callPlanner({ graph, review, context, document, covered = [], onEvent, llm: providedLlm = undefined, allowSecrets = false, credentialBlock = "", secretIndex = null }) {
  const llm = providedLlm === undefined ? resolveLlmConfig() : providedLlm;
  if (!llm) return { error: "AI planning is not configured." };
  const prompt = graphPrompt({ graph, review, context, document, covered, allowSecrets, credentialBlock });
  if (llm.provider === "opencode") {
    const openCodeHome = "/home/node";
    const result = await runOpenCodeJsonPrompt({
      repo: reviewDir(review.id),
      prompt,
      title: `Attack paths: ${review.app_name || review.filename || review.id}`,
      timeoutMs: Math.min(config.opencodeTimeoutMs || 120000, 120000),
      maxSteps: config.opencodeAttackPathMaxSteps,
      onEvent,
      allowRawPrompt: Boolean(allowSecrets),
      ...(secretIndex ? { secretIndex, logSecretIndex: secretIndex } : {}),
      env: {
        HOME: openCodeHome,
        XDG_DATA_HOME: `${openCodeHome}/.local/share`,
        XDG_STATE_HOME: `${openCodeHome}/.local/state`,
        XDG_CACHE_HOME: `${openCodeHome}/.cache`,
        XDG_CONFIG_HOME: `${openCodeHome}/.config`,
      },
    });
    return { document: result.document, model: `OpenCode ${result.model || llm.model || ""}`.trim() };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 90000);
  try {
    await assertLlmTargetSafe(llm);
    if (llm.provider === "ollama") {
      const response = await fetch(`${llm.baseUrl}/api/chat`, {
        method: "POST",
        headers: llmRequestHeaders(llm),
        signal: controller.signal,
        redirect: "manual",
        body: JSON.stringify({
          model: llm.model,
          stream: false,
          format: "json",
          options: { temperature: 0.1 },
          messages: [
            { role: "system", content: "You are an authorized attack-path planner. Return only JSON." },
            { role: "user", content: prompt },
          ],
        }),
      });
      if (response.status >= 300 && response.status < 400) throw new Error("Ollama base URL redirected; redirects are blocked.");
      if (!response.ok) throw new Error(`Ollama returned ${response.status}.`);
      const data = await response.json();
      return { document: JSON.parse(data?.message?.content || "{}"), model: `Ollama ${llm.model}` };
    }
    const response = await fetch(`${llm.baseUrl}/chat/completions`, {
      method: "POST",
      headers: llmRequestHeaders(llm),
      signal: controller.signal,
      redirect: "manual",
      body: JSON.stringify({
        model: llm.model,
        temperature: 0.1,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: "You are an authorized attack-path planner. Return only JSON." },
          { role: "user", content: prompt },
        ],
      }),
    });
    if (response.status >= 300 && response.status < 400) throw new Error("LLM provider redirected; redirects are blocked.");
    if (!response.ok) throw new Error(`LLM provider returned ${response.status}.`);
    const data = await response.json();
    const content = data?.choices?.[0]?.message?.content || "{}";
    return { document: JSON.parse(content), model: `${llm.label} ${llm.model}` };
  } finally {
    clearTimeout(timeout);
  }
}

function normalizeAiPath(raw, graph, index) {
  if (!raw || typeof raw !== "object") return null;
  const steps = (Array.isArray(raw.steps) ? raw.steps : []).slice(0, 8).map((item) => {
    if (!item || typeof item !== "object") return null;
    return step(
      item.kind,
      item.target,
      item.action,
      item.safety || "state_changing",
      item.expected_evidence,
      item.stop_condition,
      {
        depends_on: Array.isArray(item.depends_on) ? item.depends_on : undefined,
        consumes: item.consumes,
        produces: item.produces,
      },
    );
  }).filter(Boolean);
  if (steps.length < 2) return null;
  const handoff = (Array.isArray(raw.steps) ? raw.steps : []).slice(0, 8);
  const handoffOk = handoff.length >= 2 && handoff.every((item, index) => {
    if (!item || typeof item !== "object") return false;
    if (index === 0) return String(item.produces || "").trim().length > 0;
    return String(item.consumes || "").trim().length > 0 && String(item.produces || "").trim().length > 0;
  });
  if (!handoffOk) return null;
  const title = clean(raw.title, 240);
  const goal = clean(raw.goal, 600);
  if (!title || !goal) return null;
  const required = (Array.isArray(raw.required_facts) ? raw.required_facts : [])
    .map((item) => clean(item, 300))
    .filter((item) => graph.nodeIds.has(item))
    .slice(0, 20);
  const factTypes = new Set(["finding", "credential", "endpoint", "observation", "activity", "service", "receiver", "provider", "deep_link", "route", "account"]);
  const availableFacts = (graph.nodes || []).filter((node) => factTypes.has(node.type)).length;
  if (availableFacts >= 2 && required.length < 2) return null;
  return path({
    id: `AP-A${String(index + 1).padStart(2, "0")}`,
    title,
    goal,
    confidence: raw.confidence,
    severity: raw.severity_if_successful,
    preconditions: Array.isArray(raw.preconditions) ? raw.preconditions : [],
    requiredFacts: required,
    steps,
    impact: raw.impact,
    successCriteria: raw.success_criteria,
    why: raw.why_this_path,
    origin: "ai",
  });
}

export function shouldPlanAttackPaths(mode, deterministic = []) {
  const normalized = ["fast", "auto", "ai"].includes(mode) ? mode : "auto";
  const compositionReady = deterministic.some((item) => item?.origin === "composed");
  return normalized === "ai" || (normalized === "auto" && (deterministic.length < 3 || compositionReady));
}

export async function generateAttackPaths({ review, context, document, dynamic, graph, planner = "auto", onEvent = null, llm = undefined, allowSecrets = false, credentialBlock = "", secretIndex = null } = {}) {
  const deterministic = deterministicPaths(graph, { review, context, document });
  let aiPaths = [];
  let warning = null;
  let model = null;
  const mode = ["fast", "auto", "ai"].includes(planner) ? planner : "auto";
  const shouldPlan = shouldPlanAttackPaths(mode, deterministic);
  if (shouldPlan) {
    try {
      const planned = await callPlanner({
        graph,
        review,
        context,
        document,
        covered: deterministic.map((item) => item.title),
        onEvent,
        llm,
        allowSecrets,
        credentialBlock,
        secretIndex,
      });
      if (planned.error) {
        warning = planned.error;
      } else {
        model = planned.model || null;
        const raw = Array.isArray(planned.document?.paths) ? planned.document.paths : [];
        aiPaths = raw.slice(0, MAX_AI_PATHS).map((item, index) => normalizeAiPath(item, graph, index)).filter(Boolean);
      }
    } catch (error) {
      warning = String(error?.message || error).slice(0, 500);
    }
  }
  const seen = new Set();
  const paths = [];
  for (const item of [...aiPaths, ...deterministic]) {
    if (!pathIsFullyExecutable(item, { review, context, graph, document })) continue;
    const key = `${item.title}`.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    paths.push(item);
    if (paths.length >= MAX_TOTAL_PATHS) break;
  }
  // Confidence means the chain was actually executed and produced its
  // expected evidence. Until then a path is a proposal, not a high-confidence
  // result the operator can trust.
  for (const item of paths) {
    if (item.last_run?.status === "succeeded" && item.status === "succeeded") continue;
    if (item.confidence === "high") item.confidence = "medium";
  }
  return {
    paths,
    model,
    warning,
    graph: graph.summary,
    generated_at: new Date().toISOString(),
  };
}


function componentClass(packageName, name) {
  const text = String(name || "");
  return packageName && text.startsWith(`${packageName}.`) ? text.slice(packageName.length) : text;
}

// A step is already inside `adb shell`; a nested `adb shell` would run on the
// device, where the adb binary does not exist.
function stripNestedAdbShell(value) {
  return String(value || "")
    .replace(/\s*&&\s*adb\s+shell\s+/gi, " && ")
    .replace(/\s*;\s*adb\s+shell\s+/gi, "; ")
    .replace(/\s*\|\|\s*adb\s+shell\s+/gi, " || ")
    .replace(/^\s*adb\s+shell\s+/i, "");
}

function replayableAdbCommand(command) {
  const text = String(command || "").trim();
  if (!text || text.startsWith("#")) return false;
  if (/<[^>\n]+>/.test(text)) return false;
  if (/\binput\s+(?:keyevent|keycombination|tap|swipe|text)\b/i.test(text)) return false;
  if (/\bmonkey\b/i.test(text)) return false;
  if (/\buiautomator\s+dump\b/i.test(text)) return false;
  if (/\bam\s+force-stop\b/i.test(text) && !/\bam\s+start\b/i.test(text)) return false;
  if (/^adb\s+root$/i.test(text)) return false;
  if (/\bsed\s+-i\b/i.test(text)) return false;
  return true;
}

function adbCommandFromArgv(argv) {
  const parts = Array.isArray(argv) ? argv.map((item) => String(item)) : [];
  if (!parts.length) return "";
  if (parts[0] === "shell") return `adb shell ${stripNestedAdbShell(parts.slice(1).join(" "))}`;
  return `adb ${parts.join(" ")}`;
}

const EXECUTABLE_PATH_KINDS = new Set(["http", "adb", "frida", "browser", "provider", "deeplink", "api-replay", "helper"]);

function validHelperPathStep(step) {
  if (!Array.isArray(step?.helper_steps) || !step.helper_steps.length || step.helper_steps.length > MAX_HELPER_STEPS) return false;
  return step.helper_steps.every((item) => (
    item
    && HELPER_STEP_OPERATIONS.has(String(item.operation || ""))
    && typeof item.target_package === "string"
    && /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/.test(item.target_package)
  ));
}

export function pathIsFullyExecutable(item, env = {}) {
  const helperOrigin = item?.origin === "helper" || item?.helper_path === true;
  if (!["ai", "verified", "deterministic", "composed", "expanded", "helper"].includes(item?.origin) && !helperOrigin) return false;
  const steps = Array.isArray(item?.steps) ? item.steps : [];
  if (steps.length < 2 && !(steps.length === 1 && steps[0]?.kind === "helper")) return false;
  return steps.every((step) => {
    if (!EXECUTABLE_PATH_KINDS.has(step.kind)) return false;
    if (step.kind === "helper" && !validHelperPathStep(step)) return false;
    const text = `${step.target || ""} ${step.action || ""}`;
    if (firstPlaceholder(text)) return false;
    if (/\btester(?:-owned|-controlled)?\b|\battacker(?:-owned)?\b|\bprovide (?:a|the|your)\b|\bpaste\b|\benter (?:a|the|your)\b|\bopen the app\b|\bsign in\b|\blog in\b/i.test(text)) return false;
    if (step.kind === "frida" && !fridaScriptsForStep(step).length) return false;
    if (["adb", "provider", "deeplink"].includes(step.kind)) {
      const command = stepCommand(step, env.review, env.graph, env.document, env.context);
      if (!command) return false;
    }
    if (["http", "api-replay"].includes(step.kind)) {
      const url = resolveUrlTarget(step, env.graph, env.document);
      if (!url) return false;
    }
    return true;
  });
}

function findingText(document, raw) {
  const idMatch = String(raw || "").match(/\b([A-Z]{2}-\d{2})\b/);
  if (!idMatch) return "";
  const list = Array.isArray(document?.findings) ? document.findings : Array.isArray(document) ? document : [];
  const finding = list.find((item) => item.id === idMatch[1]);
  if (!finding) return "";
  return [
    finding.title,
    finding.description,
    ...(finding.evidence || []).map((item) => `${item.excerpt || ""} ${item.claim || ""} ${item.path || ""}`),
  ].join("\n");
}

function extractContentUri(text) {
  const match = String(text || "").match(/content:\/\/[^\s'"<>)]*/i);
  return match ? match[0] : "";
}

function resolveProviderUri(step, graph, document, context) {
  const target = String(step.target || "").trim();
  const action = String(step.action || "").trim();
  const direct = extractContentUri(target) || extractContentUri(action);
  if (direct) {
    const authority = direct.replace(/^content:\/\//i, "").split("/")[0];
    if (authority && authority !== "*" && !authority.includes("<")) return direct;
  }
  const text = `${target}\n${action}\n${findingText(document, target)}`;
  if (/tester(?:-owned)?|attacker(?:-owned)?|<tester/i.test(text) && !/OpenApiProvider/i.test(text)) return "";
  const providers = (graph?.nodes || []).filter((item) => item.type === "provider");
  const match = providers.find((item) => text.includes(item.label))
    || providers.find((item) => (item.authorities || []).some((authority) => text.includes(authority)));
  if (match?.authorities?.[0]) return `content://${match.authorities[0]}/`;
  const contextProviders = context?.apk?.components?.providers || context?.components?.providers || [];
  const contextMatch = contextProviders.find((item) => text.includes(item.name));
  if (contextMatch?.authorities?.[0]) return `content://${contextMatch.authorities[0]}/`;
  return "";
}

function contentArgument(action, name) {
  const pattern = new RegExp(`--${name}\\s+(?:"([^"]*)"|'([^']*)'|(\\S+))`, "i");
  const match = String(action || "").match(pattern);
  if (!match) return "";
  return String(match[1] ?? match[2] ?? match[3] ?? "").trim();
}

function providerReadsFile(step) {
  return /content\s+read|retrieve|download|read the (?:raw )?(?:database|file)|raw (?:database|file) bytes|copy the (?:database|file)/i
    .test(`${step.action || ""} ${step.produces || ""}`);
}

function providerWantsSchema(step) {
  return /dump the schema|sqlite_master|create statements|schema|table identifiers|column identifiers|broken injection|sql(?:ite)? error/i
    .test(`${step.action || ""} ${step.expected_evidence || ""}`);
}

// A device-wide logcat is full of other processes. Only lines that name the
// app under test are evidence that the app handled the step.
export function relevantAndroidLog(output, packageName) {
  const pkg = String(packageName || "").trim();
  if (!pkg) return [];
  return String(output || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.includes(pkg))
    .slice(0, 12);
}

function observationPackage(step, review, graph, context) {
  const target = String(step?.target || "").trim();
  if (/^[A-Za-z]\w*(?:\.[A-Za-z]\w*){2,}$/.test(target)) return target;
  return review?.partial?.apk?.package || graph?.summary?.package || context?.apk?.package || "";
}

function briefEvidence(value) {
  const line = String(value || "").split(/\r?\n/).map((item) => item.trim()).find(Boolean) || "";
  if (!line) return "";
  return line.length > 180 ? `${line.slice(0, 180)}…` : line;
}

export function evaluateAndroidEvidence(step, output) {
  const text = String(output || "");
  const expectedRaw = String(step?.expected_evidence || "");
  const expected = expectedRaw.toLowerCase();
  const action = String(step?.action || "").toLowerCase();
  const rows = /^\s*Row:\s*\d+/m.test(text);
  const sql = /SQLiteException|SQL syntax|unrecognized token|no such (?:column|table)|sqlite_master|CREATE TABLE|syntax error/i.test(text);
  const file = /SQLite format 3|root:x:0:0|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|<\?xml|<resources|\bPK\x03\x04|53 51 4c 69 74 65/i.test(text);
  const denied = /Permission Denial|SecurityException|requires .*permission/i.test(text);
  const baseline = /baseline/.test(`${action} ${expected}`) && /row|cursor/.test(expected);
  const commandOutput = /uid=\d+\([^)]*\)\s+gid=/i.test(expected)
    || /shell identity output|command output|command injection/i.test(expected);
  if (commandOutput) {
    const match = text.match(/uid=\d+\([^)]*\)\s+gid=\d+\([^)]*\)[^\n<]{0,240}/i);
    return match
      ? {
        status: "succeeded",
        reason: "The injected command produced shell identity output.",
        matched: String(match[0]).replace(/&#10;/g, " ").trim().slice(0, 400),
      }
      : { status: "failed", reason: "No shell identity output (uid=... gid=...) was observed, so command execution was not proven." };
  }
  const marker = expectedRaw.match(/\bHELIOSCAN_[A-Z0-9_]+\b/i);
  if (marker) {
    return text.toLowerCase().includes(marker[0].toLowerCase())
      ? { status: "succeeded", reason: `The expected marker ${marker[0]} appeared in the output.` }
      : { status: "failed", reason: `The expected marker ${marker[0]} did not appear in the output, so execution was not proven.` };
  }
  if (denied) {
    return { status: "failed", reason: "The provider denied access, so this step did not establish the claimed access." };
  }
  const contentQuery = /\bcontent\s+query\b/i.test(action);
  // A boolean differential deliberately runs a false condition that must
  // return zero rows. That is the expected result, not a failed data query.
  // Commands are stored in copy-safe shell quoting (`1'\''='\''2`), so strip
  // escapes and quotes before looking for the 1=2 condition.
  const normalizedAction = String(action).replace(/\\+/g, "").replace(/["'`]/g, "").replace(/\s+/g, "").toLowerCase();
  const falseCondition = normalizedAction.includes("1=2")
    || /falsecondition|negativecontrol/.test(normalizedAction);
  if (contentQuery && falseCondition) {
    if (rows) return { status: "failed", reason: "The false condition returned rows, so the boolean differential is not established." };
    return {
      status: "succeeded",
      reason: "The false condition returned no rows, as expected for the boolean differential.",
      matched: "No result found (false condition)",
    };
  }
  const wantsSqlError = /sql(?:ite)? error|error text|sql statement|database error|schema|create statements|table identifiers|column identifiers|broken injection/i.test(expected);
  const expectsRows = !wantsSqlError && /row|record|data|account|note|credential|admin-owned/i.test(expected);
  if (contentQuery && /No result found\.?/i.test(text)) {
    return { status: "failed", reason: "The provider query returned no rows, so this step did not establish the claimed data access." };
  }
  if (contentQuery && expectsRows && !rows) {
    return { status: "failed", reason: "The provider query did not return the expected rows." };
  }
  if (providerReadsFile(step)) {
    if (file) return { status: "succeeded", reason: "The step returned file content matching the expected evidence." };
    return { status: "failed", reason: "The step did not return file content, so the claimed file read was not proven." };
  }
  if (baseline && rows) {
    return { status: "succeeded", reason: "The baseline provider query returned rows and column names." };
  }
  if (providerWantsSchema(step)) {
    const wantsError = /sql(?:ite)? error|error text|database error|broken injection/.test(`${action} ${expected}`);
    if (rows && !wantsError) return { status: "succeeded", reason: "The provider returned an injected row from the supplied payload." };
    if (sql) return { status: "succeeded", reason: "The provider returned the expected SQL error or schema evidence." };
    return { status: "failed", reason: "The step did not produce SQL error or schema evidence." };
  }
  if (/error text|sql statement|database error/.test(expected) && sql) {
    return { status: "succeeded", reason: "The provider returned the expected SQL error." };
  }
  return null;
}

function unwrapShellCommand(value) {
  let text = String(value || "").trim();
  // The copy-safe form `'...'\''...'` represents one literal single quote.
  // Decode it after removing the outer quotes so SQL payloads are not sent
  // with a stray backslash.
  text = text.split("'\\''").join("'");
  if (text.length >= 2 && text.startsWith("'") && text.endsWith("'")) text = text.slice(1, -1).trim();
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) text = text.slice(1, -1).trim();
  return text;
}

function extractAdbShellCommand(action) {
  const text = String(action || "");
  // Prefer complete inline-code or fenced commands. This prevents trailing
  // prose and Markdown backticks from being sent to the device shell.
  for (const command of manualCommands({ action: text })) {
    const match = command.match(/^adb\s+shell\s+([\s\S]+)$/i);
    if (match) return unwrapShellCommand(stripNestedAdbShell(match[1]));
  }
  const inline = text.match(/^\s*`([^`\n]*adb\s+shell\s+[^`\n]+)`/i);
  if (inline) return unwrapShellCommand(stripNestedAdbShell(inline[1].replace(/^adb\s+shell\s+/i, "")));
  return "";
}

function normalizeRootCommand(value) {
  return String(value || "").replace(/^su\s+(?:(?:root|0)\s+)?-c\s+/i, "su 0 sh -c ");
}

function stepCommandRaw(step, review, graph = null, document = null, context = null, testContentUri = null) {
  const target = String(step.target || "").trim();
  const action = String(step.action || "").trim();
  const node = graph?.nodes?.find((item) => item.id === target) || null;
  const packageName = review?.partial?.apk?.package || graph?.summary?.package || context?.apk?.package || "";
  const quote = (value) => `'${String(value).replace(/'/g, `'\\''`)}'`;
  const withTestContent = (value) => {
    if (!testContentUri) return value;
    return String(value)
      .replace(/content:\/\/<tester-provider>\/<benign-(?:item|image)>/gi, testContentUri)
      .replace(/content:\/\/<tester-provider>/gi, testContentUri)
      .replace(/<benign-(?:item|image)>/gi, testContentUri);
  };
  if (step.kind === "provider") {
    const testerStep = /tester|benign/i.test(`${target} ${action}`);
    const uri = resolveProviderUri(step, graph, document, context) || (testContentUri && testerStep ? testContentUri : "");
    if (!uri) return "";
    if (providerReadsFile(step)) {
      // A directory URI cannot be read as a file. Leave the step skipped
      // rather than reporting a provider row query as a database copy.
      if (/\/$/.test(uri)) return "";
      return `content read --uri ${quote(uri)} > /data/local/tmp/helio-scan-read.bin; wc -c < /data/local/tmp/helio-scan-read.bin; od -An -tx1 -N16 /data/local/tmp/helio-scan-read.bin`;
    }
    const args = [];
    const projection = contentArgument(action, "projection");
    if (projection) args.push(`--projection ${quote(projection)}`);
    const selection = contentArgument(action, "where");
    if (selection) args.push(`--where ${quote(selection)}`);
    const sort = contentArgument(action, "sort");
    if (sort) args.push(`--sort ${quote(sort)}`);
    return `content query --uri ${quote(uri)}${args.length ? ` ${args.join(" ")}` : ""}`;
  }
  if (step.kind === "deeplink") {
    const uri = resolveDeeplinkUri(target.startsWith("deeplink:") ? target.slice("deeplink:".length) : target, graph);
    if (uri.startsWith("component:")) {
      const component = uri.match(/^component:(?:activities|activity):([^:]+)$/i);
      if (component && packageName) {
        const cls = component[1];
        const resolved = cls.includes("/") ? cls : `${packageName}/${cls}`;
        return `am start -n ${quote(resolved)}`;
      }
    }
    const resolved = isValidDeeplink(uri) ? uri : (node?.label || "");
    if (isValidDeeplink(resolved)) return `am start -a android.intent.action.VIEW -d ${quote(resolved)}`;
  }
  if (step.kind === "adb") {
    const component = target.match(/^component:(?:activities|activity):([^:]+)$/i);
    const shellAction = extractAdbShellCommand(action);
    if (target.startsWith("deeplink:")) {
      const uri = resolveDeeplinkUri(target.slice("deeplink:".length), graph);
      if (isValidDeeplink(uri)) return `am start -a android.intent.action.VIEW -d ${quote(uri)}`;
    }
    if (shellAction) {
      let command = withTestContent(shellAction);
      if (component && packageName && /\bam\s+start\b/i.test(command)) {
        const cls = component[1];
        const resolved = cls.includes("/") ? cls : `${packageName}/${cls}`;
        if (/\s-n\s+\S+/.test(command)) command = command.replace(/\s-n\s+\S+/, ` -n ${quote(resolved)}`);
        else command = `${command} -n ${quote(resolved)}`;
      }
      return command;
    }
    if (component && packageName) {
      const cls = component[1];
      const resolved = cls.includes("/") ? cls : `${packageName}/${cls}`;
      return `am start -n ${quote(resolved)}`;
    }
    if (/^[A-Z]{2}-\d{2}\b/.test(target)) {
      if (/logcat/i.test(action)) return "logcat -d -t 300";
      if (/dumpsys/i.test(action) && packageName) return `dumpsys package ${packageName}`;
      if (/content|provider/i.test(action)) {
        const uri = resolveProviderUri(step, graph, document, context);
        if (uri) {
          const projection = contentArgument(action, "projection");
          return `content query --uri ${quote(uri)}${projection ? ` --projection ${quote(projection)}` : ""}`;
        }
      }
    }
  }
  const direct = /^(am|content|dumpsys|pm|run-as|cmd|settings|getprop|logcat)\s+/i.test(target)
    ? target
    : "";
  if (direct) return direct;
  return "";
}

export function stepCommand(step, review, graph = null, document = null, context = null, testContentUri = null) {
  return normalizeRootCommand(stepCommandRaw(step, review, graph, document, context, testContentUri));
}

function parseCurlHeaders(action) {
  const headers = {};
  for (const match of String(action || "").matchAll(/(?:-H|--header)\s+(?:'([^']*)'|"([^"]*)"|(\S+))/gi)) {
    const raw = String(match[1] ?? match[2] ?? match[3] ?? "").trim();
    const index = raw.indexOf(":");
    if (index <= 0) continue;
    const name = raw.slice(0, index).trim();
    const value = raw.slice(index + 1).trim();
    if (name) headers[name] = value;
  }
  return headers;
}

function extractCredentialCandidates(previousSteps = []) {
  const values = [];
  const add = (value) => {
    const text = String(value || "").trim();
    if (!text || text.length < 6 || text.length > 500) return;
    if (/[\s<>]/.test(text)) return;
    if (!values.includes(text)) values.push(text);
  };
  for (const step of previousSteps) {
    const output = `${step?.output || ""}\n${step?.excerpt || ""}\n${step?.error || ""}`;
    for (const match of output.matchAll(/<string\s+name="([^"]+)"[^>]*>([^<]+)<\/string>/gi)) {
      if (/(?:token|secret|key|auth|session|credential|password|pin)/i.test(match[1])) add(match[2]);
    }
    for (const match of output.matchAll(/["']?([A-Za-z0-9_.-]*(?:token|secret|api[_-]?key|auth|session|credential|password)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']?([^\s"',}]+)/gi)) {
      add(match[2]);
    }
    for (const match of output.matchAll(/Authorization:\s*Bearer\s+([A-Za-z0-9._~+/=-]+)/gi)) add(match[1]);
    for (const match of output.matchAll(/\b(?:eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[A-Za-z0-9_-]{32,})\b/g)) add(match[1]);
  }
  return values.slice(0, 12);
}

function authorizationVariants(headers, candidates, session) {
  const base = { ...(headers || {}) };
  if (!Object.keys(base).some((name) => /^user-agent$/i.test(name))) {
    base["User-Agent"] = "HelioScan-AttackPath/1.0";
  }
  const key = Object.keys(base).find((name) => /^authorization$/i.test(name)) || "Authorization";
  const existing = String(base[key] || "");
  const variants = [];
  const push = (value) => {
    const text = String(value || "").trim();
    if (!text || variants.some((variant) => variant[key] === text)) return;
    variants.push({ ...base, [key]: text });
  };
  if (session?.authorization) push(session.authorization);
  for (const credential of session?.credentials || []) {
    if (!credential) continue;
    push(/^Bearer\s/i.test(credential) ? credential : `Bearer ${credential}`);
    push(credential);
  }
  if (existing && !/\$\(|value from step|<[^>]+>|\{\{|\bTOKEN\b/i.test(existing)) {
    push(existing);
  } else if (existing) {
    for (const candidate of candidates) {
      push(existing
        .replace(/\$\([^)]*\)/gi, candidate)
        .replace(/\{\{[^}]+\}\}/g, candidate)
        .replace(/<[^>]+>/g, candidate)
        .replace(/\bTOKEN\b/g, candidate));
    }
  }
  for (const candidate of candidates) push(`Bearer ${candidate}`);
  if (!variants.length) variants.push(base);
  return variants;
}

function displayRequestBody(body, headers = {}) {
  let value = String(body || "");
  const contentType = Object.entries(headers || {})
    .find(([name]) => /^content-type$/i.test(name))?.[1] || "";
  const formLike = /x-www-form-urlencoded/i.test(contentType)
    || /^[^<>\s]+=[^&]*(?:&[^<>\s]+=[^&]*)+$/.test(value);
  if (formLike) {
    try {
      value = decodeURIComponent(value.replace(/\+/g, " "));
    } catch {
      // Leave the encoded body intact if it is not valid percent-encoding.
    }
  }
  value = value
    .replace(/(^|&)(password|passwd|pwd|secret|token)=([^&]*)/gi, "$1$2=<redacted>")
    .replace(/("(?:password|passwd|pwd|secret|token)"\s*:\s*)"[^"]*"/gi, "$1\"<redacted>\"");
  return value.length > 800 ? `${value.slice(0, 800)}…` : value;
}

function decodeJwtPayload(token) {
  const parts = String(token || "").replace(/^Bearer\s+/i, "").split(".");
  if (parts.length < 2) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

async function loginPasswordFor(review, username) {
  const reviewId = String(review?.id || "");
  if (!reviewId) return "";
  try {
    const { databaseEnabled } = await import("../db/index.js");
    if (!databaseEnabled()) return "";
    const { listVaultEntries, revealVaultEntry } = await import("../vault.js");
    const entries = listVaultEntries([reviewId]).filter((entry) => /password/i.test(`${entry.kind || ""} ${entry.label || ""}`));
    const ranked = entries.sort((left, right) => {
      const leftMatch = String(left.metadata?.username || "") === username ? 1 : 0;
      const rightMatch = String(right.metadata?.username || "") === username ? 1 : 0;
      return rightMatch - leftMatch;
    });
    for (const entry of ranked) {
      const revealed = revealVaultEntry(entry.id);
      if (revealed?.value) return String(revealed.value);
    }
  } catch {
    return "";
  }
  return "";
}

// A captured bearer often expires before the operator replays it. Sign in to
// the same origin with the stored account and replay the new session. The
// unauthenticated control never comes through here.
export async function replaceExpiredBearer(url, session, credentials = null) {
  const raw = String(session?.authorization || "").replace(/^Bearer\s+/i, "");
  const payload = decodeJwtPayload(raw);
  const expiresAt = Number(payload?.exp || 0) * 1000;
  if (!payload || !expiresAt || expiresAt > Date.now()) return false;
  const username = credentials?.username || payload.username || payload.sub || "";
  const password = credentials?.password || "";
  if (!username || !password) return false;
  let loginUrl;
  try {
    loginUrl = new URL("/api/login", url);
  } catch {
    return false;
  }
  const response = await fetch(loginUrl, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "HelioScan-AttackPath/1.0" },
    body: JSON.stringify({ username: String(username), password: String(password) }),
    signal: AbortSignal.timeout(15000),
  });
  const body = await response.json().catch(() => null);
  if (!response.ok || !body?.token) return false;
  session.authorization = `Bearer ${body.token}`;
  session.credentials = [String(body.token)];
  return true;
}

async function fetchWithCredentialRetry(url, { method, headers, body, previousSteps = [], session = null, signal = null } = {}) {
  const candidates = extractCredentialCandidates(previousSteps);
  const variants = authorizationVariants(headers, candidates, session);
  let last = null;
  for (const variant of variants) {
    const response = await fetch(url, {
      method,
      redirect: "manual",
      signal: signal || AbortSignal.timeout(20000),
      headers: variant,
      ...(body != null && !["GET", "HEAD"].includes(method) ? { body } : {}),
    });
    const text = await response.text();
    last = { response, text, headers: variant };
    if (response.status !== 401 && response.status !== 403) return last;
  }
  return last;
}

export async function executeHttpStep(step, { onEvent, signal, previousSteps = [], session = null, review = null, context = null, graph = null, variables = null } = {}) {
  const started = Date.now();
  if (variables) step = resolveCredentialMarkersDeep(step, variables);
  const redactLog = (value) => variables ? redactCredentialValues(value, variables) : String(value ?? "");
  let url;
  try {
    url = new URL(safePlaceholderUrl(String(step.target || "").replace(/^(?:endpoint|deeplink):/i, "")));
  } catch {
    return { status: "skipped", reason: "Step target is not a valid URL." };
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    return { status: "skipped", reason: "Only HTTP and HTTPS steps are executable." };
  }
  const method = String(step.method || "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method) && step.safety !== "state_changing") {
    return { status: "blocked", reason: "Non-read-only HTTP method requires a state-changing step." };
  }
  const headers = {
    ...(step.headers && typeof step.headers === "object" ? step.headers : {}),
    ...parseCurlHeaders(step.action),
  };
  const body = step.body != null ? String(step.body) : null;
  if (body && !["GET", "HEAD"].includes(method) && !Object.keys(headers).some((name) => /^content-type$/i.test(name))) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
  }
  const recovered = extractCredentialCandidates(previousSteps);
  const expectsCredential = /authorization|bearer|token|credential|session|cookie/i.test(`${step.action || ""} ${step.consumes || ""} ${step.expected_evidence || ""}`);
  // The control step says "without the captured credential". That still matches
  // the credential words, and the last run attached the vault token to both
  // requests. An unauthenticated step must go out with no credential.
  const omitCredential = step.omit_credential === true
    || /\bwithout\b[^.]{0,160}\b(?:credential|authorization|bearer|token)\b/i.test(`${step.action || ""} ${step.expected_evidence || ""}`);
  let binding = null;
  if (!omitCredential && expectsCredential && !recovered.length && !session?.authorization && !session?.credentials?.length) {
    binding = await applyCredentialBinding({ step, context, review, session, graph });
    const bound = Boolean(binding?.applied) || Boolean(session?.authorization) || Boolean(session?.credentials?.length);
    if (!bound) {
      return {
        status: "skipped",
        reason: binding?.reason || "No vault or runtime credential matches this step.",
        credential_binding: null,
        duration_ms: Date.now() - started,
      };
    }
  }
  let refreshed = false;
  if (!omitCredential && session?.authorization) {
    const payload = decodeJwtPayload(session.authorization);
    const password = await loginPasswordFor(review, payload?.username || "");
    if (password) refreshed = await replaceExpiredBearer(url, session, { username: payload?.username, password });
  }
  const replayHeaders = { ...headers };
  if (omitCredential) {
    for (const name of Object.keys(replayHeaders)) {
      if (/^(authorization|cookie|x-api-key)$/i.test(name)) delete replayHeaders[name];
    }
  }
  const credentialAttached = !omitCredential && Boolean(session?.authorization || (session?.credentials || []).length || Object.keys(replayHeaders).some((name) => /^(authorization|cookie|x-api-key)$/i.test(name)));
  const loggedBody = body ? redactLog(displayRequestBody(body, headers)) : "";
  onEvent?.({
    level: "command",
    message: redactLog(`$ ${method} ${url.toString()}${body ? ` · ${body.length} byte body` : ""}${omitCredential ? " · no credential" : refreshed ? " · expired session replaced with a new login" : credentialAttached ? " · captured credential attached" : ""}${!omitCredential && recovered.length ? ` · ${recovered.length} recovered credential candidate${recovered.length === 1 ? "" : "s"}` : ""}${loggedBody ? `\nBody: ${loggedBody}` : ""}`),
  });
  try {
    const result = await fetchWithCredentialRetry(url.toString(), {
      method,
      headers: replayHeaders,
      body,
      previousSteps: omitCredential ? [] : previousSteps,
      session: omitCredential ? null : session,
      signal,
    });
    if (!result) return { status: "failed", error: "The request did not complete.", duration_ms: Date.now() - started };
    const { response, text } = result;
    const authorization = result.headers?.Authorization || result.headers?.authorization || null;
    if (authorization && session && response.ok) session.authorization = authorization;
    const excerpt = redactLog(text).slice(0, 4000);
    const responseHeaders = [];
    const locationHeader = response.headers.get("location");
    if (locationHeader) responseHeaders.push(`Location: ${locationHeader}`);
    const contentTypeHeader = response.headers.get("content-type");
    if (contentTypeHeader) responseHeaders.push(`Content-Type: ${contentTypeHeader}`);
    if (response.headers.get("set-cookie")) responseHeaders.push("Set-Cookie: <present>");
    const acceptedStatuses = Array.isArray(step.accept_statuses) ? step.accept_statuses.map(Number) : null;
    const recordedAnyStatus = step.accept_any_status === true;
    // A baseline may record whatever came back, but an error is not a passed
    // step. Calling HTTP 404 "succeeded" painted a failed replay green.
    const errorStatus = response.status >= 400;
    const statusAccepted = recordedAnyStatus
      ? !errorStatus
      : acceptedStatuses
        ? acceptedStatuses.includes(response.status)
        : response.ok;
    onEvent?.({
      level: statusAccepted ? "info" : "warn",
      message: redactLog(`HTTP ${response.status} ${response.statusText} · ${text.length} bytes${responseHeaders.length ? `\n${responseHeaders.join("\n")}` : ""}${excerpt ? `\n${excerpt.slice(0, 1200)}` : ""}`),
    });
    const expectedMarkers = Array.isArray(step.expect_body)
      ? step.expect_body.map(String).filter(Boolean)
      : step.expect_body
        ? [String(step.expect_body)]
        : [];
    const markerMatched = !expectedMarkers.length || expectedMarkers.some((marker) => text.includes(marker));
    const exactBody = String(step.expect_body_exact || "").trim();
    const exactMatched = !exactBody || text.trim() === exactBody;
    const expectedLocation = String(step.expect_location || "");
    const actualLocation = response.headers.get("location") || "";
    let locationMatched = true;
    if (expectedLocation) {
      try {
        locationMatched = new URL(actualLocation, url).pathname === new URL(expectedLocation, url).pathname;
      } catch {
        locationMatched = actualLocation === expectedLocation;
      }
    }
    const noLocationRequired = step.expect_no_location === true;
    const locationAbsent = !noLocationRequired || !actualLocation;
    const succeeded = statusAccepted && markerMatched && exactMatched && locationMatched && locationAbsent;
    const matchedEvidence = expectedMarkers.length && markerMatched
      ? expectedMarkers.find((marker) => text.includes(marker))
      : exactBody && exactMatched
        ? exactBody
        : noLocationRequired && locationAbsent
          ? `HTTP ${response.status}, no redirect`
          : `HTTP ${response.status}${actualLocation ? ` Location: ${actualLocation}` : ""}`;
    return {
      status: succeeded ? "succeeded" : "failed",
      http_status: response.status,
      location: actualLocation || undefined,
      output: `HTTP ${response.status} ${response.statusText}`,
      excerpt,
      matched: markerMatched && expectedMarkers.length ? expectedMarkers.find((marker) => text.includes(marker)) : undefined,
      credential_binding: binding?.ref || null,
      matched_evidence: succeeded ? matchedEvidence : undefined,
      reason: succeeded
        ? undefined
        : !statusAccepted
          ? `The response status ${response.status} did not match the expected response.${response.status === 401 || response.status === 403 ? " The request was rejected by the target." : recordedAnyStatus && errorStatus ? " An error response is not a successful step." : ""}`
          : !locationMatched
            ? `The redirect target ${actualLocation || "(none)"} did not match the expected authenticated location ${expectedLocation}.`
            : !locationAbsent
              ? `The control request unexpectedly redirected to ${actualLocation}.`
              : !exactMatched
                ? `The response body did not exactly match the expected evidence ${JSON.stringify(exactBody)}.`
                : `The response did not contain the expected evidence marker ${expectedMarkers.map((marker) => `"${marker}"`).join(" or ")}.`,
      duration_ms: Date.now() - started,
    };
  } catch (error) {
    return {
      status: "failed",
      error: String(error?.message || error).slice(0, 500),
      duration_ms: Date.now() - started,
    };
  }
}

const NON_PLACEHOLDER_TAGS = new Set([
  "a", "body", "br", "button", "div", "form", "h1", "h2", "h3", "head", "html", "iframe",
  "img", "input", "link", "meta", "p", "script", "span", "style", "svg", "table", "td", "th",
  "title", "tr", "video", "audio", "source", "template", "textarea", "select", "option",
]);

const PLACEHOLDER_NAMES = new Set([
  "apk", "package", "package_name", "file", "file_path", "path", "url", "host", "token",
  "username", "password", "value", "id", "uri", "provider", "component", "activity",
  "service", "receiver", "authority", "domain", "email", "secret", "key", "column",
  "table", "database", "pin", "session", "user", "account", "payload", "target",
]);

function firstPlaceholder(text) {
  for (const match of String(text || "").matchAll(/<([A-Za-z][A-Za-z0-9_-]*)>/g)) {
    const name = match[1];
    const lower = name.toLowerCase();
    if (NON_PLACEHOLDER_TAGS.has(lower)) continue;
    if (/^[A-Z][A-Z0-9_]*$/.test(name)) return `<${name}>`;
    if (/^(?:tester|benign)-/i.test(name)) return `<${name}>`;
    if (PLACEHOLDER_NAMES.has(lower)) return `<${name}>`;
  }
  return "";
}

const ANDROID_FAILURE_RE = /(?:Error type \d|Error: Activity not started|Unable to find package|Could not find provider|Error while accessing provider|Permission Denial|SecurityException|java\.lang\.(?:Illegal|Runtime)|Exception:)/i;

async function executeAndroidStep(step, { review, graph = null, document = null, context = null, testContentUri = null, deviceMode = null, onEvent, signal } = {}) {
  const started = Date.now();
  const fileUri = extractContentUri(step.target) || extractContentUri(step.action);
  if (step.kind === "provider" && providerReadsFile(step) && fileUri && /\/$/.test(fileUri)) {
    return {
      status: "skipped",
      reason: "This step needs a concrete database or file name, but the target is a directory. Resolve the file name from the previous step or scan context, then run the read manually.",
      duration_ms: Date.now() - started,
    };
  }
  const rawCommand = stepCommand(step, review, graph, document, context, testContentUri);
  const command = normalizeRootCommand(substituteTestValues(rawCommand));
  if (!command) {
    const missing = firstPlaceholder(`${step.target || ""} ${step.action || ""}`);
    return {
      status: "skipped",
      reason: missing
        ? `This step needs a value for ${missing}. Add a tester-owned provider, URL, or file in the scan context, then run again.`
        : "This Android step needs a tester-controlled value before it can run.",
    };
  }
  const placeholder = firstPlaceholder(command);
  if (placeholder) {
    return {
      status: "skipped",
      reason: `This step needs a value for ${placeholder}. Add a tester-owned provider, URL, or file in the scan context, then run again.`,
    };
  }
  if (command.length > 1000) {
    return { status: "skipped", reason: "The generated command exceeds the runner limit." };
  }
  onEvent?.({ level: "command", message: `$ adb shell ${command}` });
  try {
    const shellCommand = `adb shell "${String(command).replace(/"/g, '\\"')}"`;
    const result = await androidDeviceExec(review.id, shellCommand, { mode: deviceMode });
    const rawOutput = `${result?.stdout || ""}\n${result?.stderr || ""}`.trim();
    const logcat = /\blogcat\b/i.test(command);
    const appLines = logcat ? relevantAndroidLog(rawOutput, observationPackage(step, review, graph, context)) : [];
    const output = logcat ? appLines.join("\n") : rawOutput;
    const exitCode = Number(result?.exit_code);
    const informational = /\b(?:logcat|dumpsys)\b/i.test(command) || /\|\s*(?:grep|egrep|fgrep|head|tail|sed|awk)\b/i.test(command);
    const grepInvocationError = /(?:su:\s|invalid uid|not found|No such file|Permission denied|syntax error|usage:)/i.test(output);
    const grepNoMatch = /\b(?:grep|egrep|fgrep)\b/.test(command) && exitCode === 1 && !grepInvocationError;
    const hardFailure = /(?:Unable to find package|Could not find provider|Error while accessing provider|Permission Denial|Error: Activity not started|Error type \d|su:\s|invalid uid)/i.test(output);
    const softFailure = !informational && ANDROID_FAILURE_RE.test(output);
    const failed = !grepNoMatch && (hardFailure || softFailure || (!informational && exitCode !== 0));
    const evidence = evaluateAndroidEvidence(step, output);
    let status = evidence?.status || (failed ? "failed" : "succeeded");
    let reason = evidence?.reason || (failed ? "The device reported an Android error." : undefined);
    if (logcat && !appLines.length && status === "succeeded") {
      status = "failed";
      reason = "Logcat did not show the app. The captured lines are other processes on the device, so this step does not show what the deep link opened.";
    }
    const expectsConcrete = /(?:line|value|identifier|token|row|record|file|key|entry)/i.test(step.expected_evidence || "")
      && /(?:grep|find|cat|ls|read)/i.test(command);
    if (status === "succeeded" && expectsConcrete && !output.trim()) {
      status = "failed";
      reason = "The command returned no data for the expected evidence.";
    }
    const matched = evidence?.matched ? `\nMatched evidence: ${evidence.matched}` : "";
    onEvent?.({
      level: status === "succeeded" ? "info" : "warn",
      message: `exit ${Number.isFinite(exitCode) ? exitCode : "—"}${reason ? ` · ${reason}` : ""}${matched}\n${output.slice(0, 1600)}`,
    });
    return {
      status,
      exit_code: Number.isFinite(exitCode) ? exitCode : null,
      matched_evidence: evidence?.matched || null,
      output: output.slice(0, 4000),
      excerpt: output.slice(0, 2000),
      reason,
      duration_ms: Date.now() - started,
    };
  } catch (error) {
    return {
      status: "failed",
      error: String(error?.message || error).slice(0, 500),
      duration_ms: Date.now() - started,
    };
  }
}


const FRIDA_SCRIPT_MAP = [
  [/webview|javascript.?bridge/i, ["webview.js"]],
  [/logging|logcat|log\s/i, ["logging.js"]],
  [/crypto|cipher|hash|random/i, ["crypto.js"]],
  [/bypass|root|emulator|debugger|tamper.?detect/i, ["bypass.js"]],
  [/native|jni|dlopen/i, ["native.js"]],
  [/pinning|ssl|tls|certificate|trust.?manager|hostname.?verifier/i, ["ssl-unpinning.js", "native-ssl-unpinning.js"]],
  [/auth|token|session/i, ["auth_token.js"]],
  [/api|okhttp|http/i, ["api_calls.js"]],
  [/pending.?intent/i, ["pending_intents.js"]],
  [/storage|shared.?pref|database/i, ["storage.js"]],
  [/clipboard/i, ["clipboard.js"]],
  [/screenshot|flag.?secure/i, ["screenshot.js"]],
  [/tapjack|obscured/i, ["tapjacking.js"]],
  [/deserial/i, ["deserialization.js"]],
  [/intent.?redirect/i, ["intent_redirection.js"]],
  [/library|loadLibrary|DexClassLoader/i, ["library_load.js"]],
  [/telephony|imei|meid/i, ["telephony.js"]],
  [/tamper|license|pin.?bypass/i, ["method_tamper.js"]],
];

function fridaScriptsForStep(step) {
  if (Array.isArray(step.scripts) && step.scripts.length) return step.scripts.map(String).filter(Boolean).slice(0, 6);
  const text = `${step.target || ""} ${step.action || ""} ${step.produces || ""} ${step.expected_evidence || ""}`;
  const scripts = [];
  for (const [pattern, matches] of FRIDA_SCRIPT_MAP) {
    if (!pattern.test(text)) continue;
    for (const script of matches) if (!scripts.includes(script)) scripts.push(script);
  }
  return scripts.slice(0, 6);
}

function fridaLogFile(logPath) {
  if (!logPath) return null;
  return nodePath.join(config.dataDir, "frida-logs", nodePath.basename(String(logPath)));
}

async function waitForFridaLog(logPath, durationMs = 0) {
  const file = fridaLogFile(logPath);
  if (!file) return "";
  const timeout = Math.min(Math.max(Number(durationMs) || 0, 6000), 20000);
  const deadline = Date.now() + timeout;
  let text = "";
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 1500));
    try { text = fs.readFileSync(file, "utf8"); } catch { text = ""; }
    if (text && /"type"\s*:\s*"(?:auth\.token|api\.request|api\.replay_candidate|telephony\.(?!ready))/.test(text)) break;
  }
  return text;
}

export function parseFridaLog(text) {
  const credentials = [];
  const cookies = [];
  const requests = [];
  const telephony = [];
  const add = (list, value) => {
    const cleanValue = String(value || "").trim();
    if (!cleanValue || cleanValue.length < 4 || cleanValue.length > 5000) return;
    if (!list.includes(cleanValue)) list.push(cleanValue);
  };
  for (const line of String(text || "").split(/\r?\n/)) {
    const start = line.indexOf("{");
    if (start < 0) continue;
    let event;
    try { event = JSON.parse(line.slice(start)); } catch { continue; }
    if (!event || typeof event !== "object") continue;
    if (event.type === "auth.token" && event.value) add(credentials, String(event.value).replace(/^Bearer\s+/i, ""));
    if (event.type === "api.request" || event.type === "api.replay_candidate") {
      if (event.url) add(requests, JSON.stringify({ method: event.method || "GET", url: event.url }));
      const headers = event.headers && typeof event.headers === "object" ? event.headers : {};
      for (const [name, value] of Object.entries(headers)) {
        if (/^authorization$/i.test(name)) add(credentials, String(value).replace(/^Bearer\s+/i, ""));
        else if (/^cookie$/i.test(name)) add(cookies, value);
      }
    }
    if (/^telephony\./.test(String(event.type || "")) && event.value) {
      add(telephony, JSON.stringify({ type: event.type, value: String(event.value) }));
    }
  }
  for (const match of String(text || "").matchAll(/Authorization:\s*Bearer\s+([A-Za-z0-9._~+/=-]{12,})/gi)) add(credentials, match[1]);
  for (const match of String(text || "").matchAll(/\b(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/g)) add(credentials, match[1]);
  return {
    credentials: credentials.slice(0, 12),
    cookies: cookies.slice(0, 12),
    requests: requests.map((value) => { try { return JSON.parse(value); } catch { return null; } }).filter(Boolean).slice(0, 20),
    telephony: telephony.map((value) => { try { return JSON.parse(value); } catch { return null; } }).filter(Boolean).slice(0, 20),
  };
}

export function redactFridaLog(text, captures = {}) {
  let output = String(text || "");
  for (const value of [...(captures.credentials || []), ...(captures.cookies || [])]) {
    if (value) output = output.split(value).join("<REDACTED>");
  }
  for (const item of captures.telephony || []) {
    if (item?.value) output = output.split(item.value).join("<REDACTED_DEVICE_ID>");
  }
  return output
    .replace(/(Authorization:\s*Bearer\s+)[^\s"',}]+/gi, "$1<REDACTED>")
    .replace(/("value"\s*:\s*")[^"]{12,}(")/g, "$1<REDACTED>$2")
    .slice(0, 12000);
}

async function executeFridaStep(step, { review, graph, deviceMode = null, onEvent }) {
  const packageName = String(step.package || review?.partial?.apk?.package || graph?.summary?.package || "").trim();
  if (!packageName) return { status: "skipped", reason: "No package name is available for a Frida step." };
  const scripts = fridaScriptsForStep(step);
  if (!scripts.length) return { status: "skipped", reason: "No built-in Frida script matches this step." };
  const duration = Math.min(120, Math.max(15, Number(step.duration) || 30));
  const captureText = `${step.target || ""} ${step.action || ""} ${step.produces || ""} ${step.expected_evidence || ""}`;
  const expectsToken = /authorization|bearer|token|credential|session material/i.test(captureText);
  const expectsTelephony = /imei|meid|device id|subscriber|sim serial|android.?id|telephony/i.test(captureText);
  const expectsApi = /https?:\/\/|api request|api traffic|outbound request|endpoint/i.test(captureText);
  onEvent?.({ level: "command", message: `$ frida chain ${scripts.join(", ")} on ${packageName}` });
  try {
    const result = await androidDeviceFridaChain(review.id, { packageName, scripts, duration, mode: deviceMode });
    const logText = await waitForFridaLog(result?.log, duration);
    const captures = parseFridaLog(logText);
    const safeLog = redactFridaLog(logText || String(result?.log || result?.reason || ""), captures);
    let status = result?.ok === false ? "failed" : "succeeded";
    let reason;
    if (expectsToken && !captures.credentials.length) {
      status = "failed";
      reason = "No Authorization header or bearer token was captured in the Frida log.";
    } else if (expectsTelephony && !captures.telephony.length) {
      status = "failed";
      reason = "No device identifier was captured in the Frida log.";
    } else if (expectsApi && !captures.requests.length) {
      status = "failed";
      reason = "No API request was captured in the Frida log.";
    }
    const captureSummary = [
      captures.requests.length ? `${captures.requests.length} API request${captures.requests.length === 1 ? "" : "s"}` : null,
      captures.credentials.length ? `${captures.credentials.length} credential${captures.credentials.length === 1 ? "" : "s"}` : null,
      captures.telephony.length ? `${captures.telephony.length} device identifier${captures.telephony.length === 1 ? "" : "s"}` : null,
    ].filter(Boolean).join(", ");
    onEvent?.({
      level: status === "succeeded" ? "info" : "warn",
      message: `${captureSummary || "Frida chain completed"}${reason ? ` · ${reason}` : ""}\n${safeLog.slice(0, 1400)}`,
    });
    return {
      status,
      output: safeLog.slice(0, 4000),
      excerpt: safeLog.slice(0, 2000),
      scripts,
      log: result?.log || null,
      reason,
      // Raw credentials are returned only for the in-memory replay session.
      // executeAttackPath strips them before persisting the step.
      credentials: captures.credentials,
      cookies: captures.cookies,
      requests: captures.requests,
      telephony_captured: captures.telephony.length,
    };
  } catch (error) {
    return { status: "failed", error: String(error?.message || error).slice(0, 500) };
  }
}

function safePlaceholderUrl(value) {
  return String(value || "")
    .replace(/https?:\/\/<tester-benign-page>/gi, "https://example.com/")
    .replace(/https?:\/\/<[^>]*(?:page|host|url|target|site)[^>]*>/gi, "https://example.com/");
}

function substituteTestValues(value) {
  return safePlaceholderUrl(value)
    .replace(/<benign-test>/gi, "benign-test.docx")
    .replace(/<tester-dummy>/gi, "test-code");
}

function isValidDeeplink(uri) {
  if (!/^[a-z][a-z0-9+.{}-]*:\/\//i.test(String(uri || ""))) return false;
  if (/^https?:\/\//i.test(uri)) return /^https?:\/\/[^\s/]+/i.test(uri);
  return true;
}

function resolveDeeplinkUri(value, graph = null) {
  const uri = String(value || "");
  if (!/\{client-id\}/i.test(uri)) return uri;
  const real = (graph?.nodes || [])
    .map((node) => String(node.label || ""))
    .find((label) => /^msal[0-9a-f-]{36}:\/\//i.test(label));
  return real || uri;
}

function resolveUrlTarget(step, graph, document) {
  const raw = String(step.target || "").trim();
  const withoutPrefix = safePlaceholderUrl(raw.replace(/^(?:endpoint|deeplink):/i, ""));
  if (/^https?:\/\/[^\s/]+/i.test(withoutPrefix)) return withoutPrefix;
  const actionUrl = safePlaceholderUrl(String(step.action || "")).match(/https?:\/\/[^\s'"<>)]+/i);
  if (actionUrl) return actionUrl[0];
  const node = graph?.nodes?.find((item) => item.id === raw);
  if (node && /^https?:\/\//i.test(String(node.label || ""))) return node.label;
  const findingId = raw.replace(/^finding:/, "");
  const finding = (Array.isArray(document?.findings) ? document.findings : []).find((item) => item.id === findingId);
  if (finding) {
    const evidenceText = (finding.evidence || [])
      .map((evidence) => `${evidence.path || ""} ${evidence.excerpt || ""} ${evidence.claim || ""}`)
      .join(" ");
    const evidenceUrl = evidenceText.match(/https?:\/\/[^\s'"<>)]+/i);
    if (evidenceUrl) return evidenceUrl[0];
    for (const command of finding.dynamic_validation?.commands || []) {
      const argv = Array.isArray(command.argv) ? command.argv.join(" ") : "";
      const match = argv.match(/https?:\/\/[^\s'"]+/);
      if (match) return match[0];
    }
  }
  return null;
}

async function executeBrowserStep(step, { review, graph, document, context, deviceMode = null, onEvent, signal }) {
  const url = resolveUrlTarget(step, graph, document);
  if (!url) return { status: "skipped", reason: "This browser step has no resolvable URL." };
  let target;
  try {
    target = new URL(url);
  } catch {
    return { status: "skipped", reason: "The browser target is not a valid URL." };
  }
  const isAndroid = Boolean(review?.partial?.apk?.package || context?.apk?.package)
    || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review?.filename || ""));
  if (isAndroid) {
    const command = `am start -a android.intent.action.VIEW -d '${url.replace(/'/g, `'\\''`)}'`;
    onEvent?.({ level: "command", message: `$ adb shell ${command}` });
    try {
      const result = await androidDeviceExec(review.id, `adb shell "${command.replace(/"/g, '\\"')}"`, { mode: deviceMode });
      const output = `${result?.stdout || ""}\n${result?.stderr || ""}`.trim();
      const failed = Number(result?.exit_code) !== 0 || ANDROID_FAILURE_RE.test(output);
      onEvent?.({ level: failed ? "warn" : "info", message: output.slice(0, 1600) || "Intent delivered to the device." });
      return {
        status: failed ? "failed" : "succeeded",
        output: output.slice(0, 4000),
        excerpt: output.slice(0, 2000),
        reason: failed ? "The device reported an Android error." : undefined,
        evidence: { runner: "android-device", url },
      };
    } catch (error) {
      return { status: "failed", error: String(error?.message || error).slice(0, 500) };
    }
  }
  const rawSteps = Array.isArray(step.actions) && step.actions.length
    ? step.actions
    : Array.isArray(step.browser_steps) && step.browser_steps.length
      ? step.browser_steps
      : [{ action: "goto", path: "/" }, { action: "wait", ms: 1000 }, { action: "screenshot" }];
  const steps = rawSteps.slice(0, 12).map((item, index) => {
    const action = item.action === "navigate" ? "goto" : item.action;
    return {
      ...item,
      id: item.id || `step-${index + 1}`,
      action,
      path: item.path || item.url || "/",
    };
  });
  onEvent?.({ level: "command", message: `$ browser ${target.toString()} · ${steps.length} step(s)` });
  const result = await runBrowserPoC({ steps, expect: step.expect || {} }, {
    reviewId: review.id,
    target,
    signal,
  });
  const output = `${result?.reason || ""}\n${(result?.evidence?.steps || []).map((item) => `${item.action}: ${item.url || item.selector || item.status || item.error || "ok"}`).join("\n")}`.trim();
  onEvent?.({ level: result?.status === "failed" ? "warn" : "info", message: output.slice(0, 1600) || "Browser step completed." });
  return {
    status: result?.status === "failed" ? "failed" : result?.status === "skipped" ? "skipped" : "succeeded",
    output,
    excerpt: output.slice(0, 2000),
    reason: result?.reason || null,
    evidence: result?.evidence || null,
  };
}

export async function executeApiReplayStep(step, { review, graph, document, context = null, allowStateChanging, onEvent, signal, previousSteps = [], session = null, variables = null }) {
  if (variables) step = resolveCredentialMarkersDeep(step, variables);
  const redactLog = (value) => variables ? redactCredentialValues(value, variables) : String(value ?? "");
  const baseUrl = resolveUrlTarget(step, graph, document);
  if (!baseUrl) return { status: "skipped", reason: "This replay step has no resolvable request URL." };
  if (!publicUrl(baseUrl)) {
    return { status: "skipped", reason: "This URL is the scan harness or this machine, not an application API. Replay is not sent." };
  }
  const expectsCredential = /credential|token|authorization|bearer|session material/i.test(`${step.action || ""} ${step.consumes || ""} ${step.expected_evidence || ""}`);
  const recovered = extractCredentialCandidates(previousSteps);
  let hasCredential = recovered.length > 0 || Boolean(session?.authorization) || Boolean(session?.credentials?.length);
  let binding = null;
  if (expectsCredential && !hasCredential) {
    binding = await applyCredentialBinding({ step, context, review, session, graph });
    hasCredential = Boolean(binding?.applied) || Boolean(session?.authorization) || Boolean(session?.credentials?.length);
    if (!hasCredential) {
      const reason = binding?.reason || "No captured credential is available to replay.";
      onEvent?.({ level: "warn", message: reason });
      return { status: "skipped", reason, credential_binding: binding?.ref || null };
    }
  }
  const capturedRequest = (session?.requests || []).find((request) => {
    try { return new URL(request.url).host === new URL(baseUrl).host; } catch { return false; }
  }) || (session?.requests || [])[0] || null;
  const replayExact = /captured request|exact request|replay the exact|reusing its method/i.test(`${step.action || ""} ${step.consumes || ""}`);
  const url = replayExact && capturedRequest?.url ? capturedRequest.url : baseUrl;
  const method = String((replayExact && capturedRequest?.method) || step.method || "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method) && !allowStateChanging) {
    return { status: "blocked", reason: "Non-read-only replay requires the state-changing option." };
  }
  const headers = {
    ...(step.headers && typeof step.headers === "object" ? step.headers : {}),
    ...parseCurlHeaders(step.action),
  };
  onEvent?.({
    level: "command",
    message: redactLog(`$ ${method} ${url} (api replay)${hasCredential ? ` · authenticated replay` : ""}`),
  });
  try {
    const result = await fetchWithCredentialRetry(url, { method, headers, previousSteps, session, signal });
    if (!result) return { status: "failed", error: "The replay did not complete." };
    const { response, text } = result;
    const authorization = result.headers?.Authorization || result.headers?.authorization || null;
    if (authorization && session && response.ok) session.authorization = authorization;
    const safeText = redactLog(text);
    onEvent?.({ level: response.ok ? "info" : "warn", message: `HTTP ${response.status} · ${text.length} bytes\n${safeText.slice(0, 1200)}` });
    return {
      status: response.ok ? "succeeded" : "failed",
      http_status: response.status,
      output: `HTTP ${response.status}`,
      excerpt: safeText.slice(0, 2000),
      credential_binding: binding?.ref || null,
      reason: response.ok
        ? undefined
        : response.status === 401 || response.status === 403
          ? "The recovered credential was rejected by the target."
          : undefined,
    };
  } catch (error) {
    return { status: "failed", error: String(error?.message || error).slice(0, 500) };
  }
}

export function describeManualStep(step, { review = null, graph = null, document = null, context = null, path = null } = {}) {
  const pkg = review?.partial?.apk?.package || context?.apk?.package || graph?.summary?.package || "<package>";
  const target = String(step.target || "").trim();
  const action = String(step.action || "").trim();
  const commands = [];
  const add = (command) => {
    const value = String(command || "").trim();
    if (value && !commands.includes(value)) commands.push(value);
  };
  const exactCommands = manualCommands(step);
  for (const command of exactCommands) add(command);
  if (!exactCommands.length && (/scheme|deep.?link|route|redirect/i.test(action) || /^deeplink:/i.test(target))) {
    add(`adb shell dumpsys package ${pkg} | grep -i -A 6 -E 'scheme|host|pathPrefix'`);
  }
  if (!exactCommands.length && /^deeplink:/i.test(target)) {
    const uri = target.slice("deeplink:".length);
    if (isValidDeeplink(uri)) {
      add(`adb shell am start -a android.intent.action.VIEW -d '${uri}'`);
    }
  }
  const browserTap = /force.?stop|browser|non-adb|external caller|link tap|external reach/i.test(action);
  if (!exactCommands.length && !browserTap) {
    const component = target.match(/^component:(?:activities|activity):([^:]+)$/i);
    if (component) add(`adb shell am start -n ${pkg}/${component[1]}`);
    const uri = extractContentUri(target) || extractContentUri(action);
    if (uri && !providerReadsFile(step)) add(`adb shell content query --uri '${uri}'`);
    if (/logcat|log\b/i.test(action)) add("adb shell logcat -d -t 300");
    if (/database|storage|shared.?pref|file/i.test(action)) add(`adb shell run-as ${pkg} ls -R /data/data/${pkg}`);
    if (/webview|javascript|bridge/i.test(action)) add("adb shell cat /proc/net/unix | grep -i webview");
  }

  const facts = Array.isArray(path?.required_facts) ? path.required_facts : [];
  let deepLink = target.startsWith("deeplink:") ? target.slice("deeplink:".length) : "";
  if (!deepLink) {
    for (const fact of facts) {
      const value = resolveDeeplinkUri(String(fact).replace(/^deeplink:/i, ""), graph);
      if (isValidDeeplink(value)) { deepLink = value; break; }
    }
  }
  if (!deepLink) {
    const node = (graph?.nodes || []).find((item) => (
      item.type === "deep_link" && isValidDeeplink(String(item.label || item.id || "").replace(/^deeplink:/i, ""))
    ));
    if (node) deepLink = String(node.label || node.id).replace(/^deeplink:/i, "");
  }

  if (browserTap && deepLink) {
    add(`adb shell am force-stop ${pkg}`);
    add("adb shell am start -a android.intent.action.VIEW -d 'https://www.google.com'");
    add("adb shell logcat -d -t 200");
    return {
      commands: commands.slice(0, 8),
      deepLink,
      tips: [
        "Run setup force-stops the app and opens Chrome on the emulator.",
        `In Chrome, type this link in the address bar and press Enter: ${deepLink}`,
        "Tap the resulting app launch, then run the logcat command and paste the relevant lines into the evidence box.",
        `Package under test: ${pkg}.`,
      ],
    };
  }

  if (!exactCommands.length) add("adb shell logcat -d -t 200");
  const tips = [
    "Device commands can be run here. Offline commands need Copy and should run in the review workspace or your terminal.",
    "Paste the exact output or observation into the evidence box.",
    deepLink ? `Deep link under test: ${deepLink}` : null,
    `Package under test: ${pkg}.`,
  ];
  if (providerReadsFile(step)) {
    tips.unshift("This step retrieves a file. Resolve the concrete database or file name from the previous step or scan context, then run content read against that exact URI; a directory cannot be copied as a database.");
  }
  return {
    commands: commands.slice(0, 10),
    deepLink: deepLink || null,
    tips: tips.filter(Boolean),
  };
}

function manualCommands(step) {
  const text = String(step.action || "");
  const blocks = [...text.matchAll(/```(?:bash|sh|shell)?\s*([\s\S]*?)```/gi)].map((match) => match[1]);
  const inline = [...text.matchAll(/`([^`\n]+)`/g)].map((match) => match[1]);
  const lines = text.split(/\r?\n/);
  const commands = [...blocks.flatMap((block) => block.split(/\r?\n/)), ...inline, ...lines]
    .map((line) => line.trim().replace(/^run\s+/i, ""))
    .filter((line) => /^(adb|content|am|dumpsys|pm|unzip|strings|grep|sed|cat|ls|file|openssl|shasum|sha256sum|curl|python3)\s+/i.test(line));
  return [...new Set(commands)].slice(0, 8);
}

function rewriteHelperStrings(value, url) {
  if (typeof value === "string") {
    if (value.includes("<ATTACKER_PAGE_URL>")) return value.split("<ATTACKER_PAGE_URL>").join(url);
    return value.replace(/https?:\/\/[^\s'"&]+\/attacker-page\/[^\s'"&]+/gi, url);
  }
  if (Array.isArray(value)) return value.map((item) => rewriteHelperStrings(item, url));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, rewriteHelperStrings(item, url)]));
  }
  return value;
}

async function waitForHelperAttackerResult(reviewId, token, { mode, apiLevel, signal, deps } = {}) {
  const deadline = Date.now() + 25000;
  while (Date.now() < deadline) {
    if (signal?.aborted) return null;
    try {
      const payload = await deps.androidAttackerResult(reviewId, token, { mode, apiLevel, signal });
      if (payload?.received) return payload;
    } catch { /* keep polling until the attacker page posts */ }
    try { await abortableSleep(500, signal); } catch { return null; }
  }
  return null;
}

export async function executeHelperStep(step, {
  review,
  graph = null,
  document = null,
  context = null,
  deviceMode = null,
  apiLevel = null,
  allowStateChanging = false,
  onEvent = null,
  signal = null,
  helperDeps = null,
} = {}) {
  const started = Date.now();
  const deps = helperDeps || { buildHelperApk, runHelperProbe, androidAttackerHost, androidAttackerResult };
  const missionSteps = Array.isArray(step?.helper_steps) ? step.helper_steps : [];
  if (!missionSteps.length) {
    return { status: "failed", reason: "The helper path step has no helper mission steps.", duration_ms: Date.now() - started };
  }
  const packageName = String(step.helper_package_name || missionSteps[0].package_name || "").trim();
  const targetPackage = String(missionSteps[0].target_package || review?.partial?.apk?.package || graph?.summary?.package || "").trim();
  const missionId = String(step.helper_mission_id || step.helper_finding_id || "attack-path").slice(0, 120);
  const needsPage = step.helper_attacker_page === true
    || missionSteps.some((item) => /<ATTACKER_PAGE_URL>|\/attacker-page\//i.test(JSON.stringify(item)));
  let specs = JSON.parse(JSON.stringify(missionSteps));
  let hosted = null;
  if (needsPage) {
    try {
      hosted = await deps.androidAttackerHost(review.id, {
        mission_id: missionId,
        package_name: targetPackage,
        files: Array.isArray(step.helper_attacker_files) ? step.helper_attacker_files.slice(0, 8) : [],
      }, { mode: deviceMode, apiLevel: apiLevel || config.androidApiLevel, signal });
      if (!hosted?.url) {
        return { status: "failed", reason: "The auto-hosted attacker page could not be created.", duration_ms: Date.now() - started };
      }
      specs = rewriteHelperStrings(specs, hosted.url);
      // Launch the app once before the exported activity so its local state
      // (SharedPreferences, database seed) exists for the page to read.
      specs = specs.map((item) => (
        item.operation === "start_activity" ? { ...item, seed_target: true } : item
      ));
    } catch (error) {
      return { status: "failed", reason: `Could not host the helper path page: ${String(error?.message || error).slice(0, 400)}`, duration_ms: Date.now() - started };
    }
  }
  let input;
  if (specs.length === 1) {
    input = {
      ...specs[0],
      package_name: packageName,
      label: "HelioScan attack path helper",
      mission_id: missionId,
      permissions: [],
    };
  } else {
    input = {
      package_name: packageName,
      label: "HelioScan attack path mission",
      operation: "mission",
      mission_id: missionId,
      target_package: targetPackage,
      permissions: [],
      steps: specs.map((item) => ({
        operation: item.operation,
        target_package: item.target_package,
        target_component: item.target_component || "",
        action: item.action || "",
        data: item.data || "",
        extras: item.extras || {},
        observe_tap: item.observe_tap === true,
        seed_target: item.seed_target === true,
      })),
    };
  }
  let normalized;
  try {
    normalized = normalizeHelperSpec(input);
  } catch (error) {
    return { status: "failed", reason: `Invalid helper path mission: ${String(error?.message || error).slice(0, 400)}`, duration_ms: Date.now() - started };
  }
  let built;
  try {
    built = await deps.buildHelperApk(normalized, { reviewId: review.id, signal });
  } catch (error) {
    built = { ok: false, error: String(error?.message || error) };
  }
  if (!built?.ok || !built.helper?.helper_id) {
    return { status: "failed", reason: `Helper APK build failed: ${String(built?.error || "no helper returned").slice(0, 400)}`, duration_ms: Date.now() - started };
  }
  onEvent?.({
    level: "command",
    message: `$ helper apk ${built.helper.package_name} (separate UID) → ${specs.map((item) => item.operation).join(" → ")} → ${step.target || targetPackage}`,
  });
  let result;
  try {
    result = await deps.runHelperProbe(built.helper, {
      reviewId: review.id,
      allowStateChanging: Boolean(allowStateChanging),
      filename: review.filename || "",
      packageName: targetPackage,
      deviceMode,
      apiLevel: apiLevel || config.androidApiLevel,
      attackerPageToken: hosted?.token || null,
      installTarget: false,
      signal,
    });
  } catch (error) {
    return { status: "failed", reason: `Helper APK run failed: ${String(error?.message || error).slice(0, 400)}`, duration_ms: Date.now() - started };
  }
  let pageData = null;
  if (hosted?.token && result) {
    const collected = await waitForHelperAttackerResult(review.id, hosted.token, {
      mode: deviceMode,
      apiLevel: apiLevel || config.androidApiLevel,
      signal,
      deps,
    });
    if (collected?.received) {
      pageData = collected.body || null;
      if (!pageData && collected.raw) {
        try { pageData = JSON.parse(collected.raw); } catch { pageData = null; }
      }
    }
  }
  let status = String(result?.status || "inconclusive");
  let reason = String(result?.reason || "The helper APK returned no result.");
  if (needsPage) {
    const files = Array.isArray(pageData?.files) ? pageData.files : [];
    const readable = files.filter((item) => item && typeof item.content === "string" && item.content.trim() && !/^error:/i.test(item.content.trim()));
    const pageToken = typeof pageData?.token === "string" ? pageData.token : "";
    if (pageData?.bridge_present === true && (readable.length > 0 || pageToken.length > 0)) {
      status = "confirmed";
      reason = `The helper APK (${built.helper.package_name}, separate UID) launched the exported activity with the auto-hosted page; the page executed JavaScript against DocumentBridge and exfiltrated ${readable.length ? `${readable.length} app-private file${readable.length === 1 ? "" : "s"}` : "a stored token"} to HelioScan.`;
    } else if (status === "confirmed") {
      status = "inconclusive";
      reason = "The helper launched the exported activity, but the auto-hosted page did not return app-private data or a token.";
    }
  }
  const probe = Array.isArray(result?.evidence?.observations) ? result.evidence.observations[0] : null;
  const observation = {
    status,
    operation: normalized.operation,
    component: { kind: "component", name: step.target || targetPackage },
    helper: result?.evidence?.helper || built.helper,
    probe,
    effect: result?.effect || result?.evidence?.effect || null,
    attacker_page: pageData ? { result: pageData } : null,
    exfil: result?.evidence?.exfil || null,
    reason,
  };
  const proof = helperObservationProof(observation);
  let output = proof.output || "";
  if (needsPage && pageData) {
    const pageLines = [];
    if (Array.isArray(pageData.methods) && pageData.methods.length) pageLines.push(`DocumentBridge methods: ${pageData.methods.join(", ")}`);
    if (typeof pageData.token === "string" && pageData.token) pageLines.push(`DocumentBridge.getToken(): ${pageData.token}`);
    for (const file of Array.isArray(pageData.files) ? pageData.files : []) {
      if (file?.content) pageLines.push(`${file.path}:\n${String(file.content).slice(0, 1600)}`);
      else if (file?.error) pageLines.push(`${file.path}: ${file.error}`);
    }
    if (pageLines.length) output = `${pageLines.join("\n")}${output ? `\n${output}` : ""}`;
  }
  if (!output && result?.evidence?.logcat_excerpt) output = String(result.evidence.logcat_excerpt).slice(0, 4000);
  const succeeded = status === "confirmed";
  const matched = String(reason).slice(0, 400);
  onEvent?.({
    level: succeeded ? "info" : "warn",
    message: `${succeeded ? "confirmed" : status}: ${reason}${output ? `\n${output.slice(0, 1800)}` : ""}`,
  });
  return {
    status: succeeded ? "succeeded" : "failed",
    reason,
    matched_evidence: matched,
    output: output.slice(0, 6000),
    excerpt: output.slice(0, 2000),
    helper: result?.evidence?.helper || built.helper || null,
    helper_spec: normalized,
    helper_exfil: result?.evidence?.exfil || null,
    attacker_page: hosted ? { url: hosted.url, result: pageData || null } : null,
    observations: Array.isArray(result?.evidence?.observations) ? result.evidence.observations.slice(0, 6) : [],
    duration_ms: Date.now() - started,
  };
}

async function executeManualStep(step, { review, onEvent, index, onManualStep, signal }) {
  if (typeof onManualStep === "function") {
    if (signal?.aborted) return { status: "skipped", reason: "Run stopped." };
    const result = await onManualStep(step, index);
    const evidence = String(result?.evidence || "").trim();
    if (result?.status === "skipped") {
      return { status: "skipped", reason: evidence || "Operator skipped this step." };
    }
    return {
      status: result?.status === "failed" ? "failed" : "succeeded",
      output: evidence || "Manual step completed.",
      excerpt: (evidence || "Manual step completed.").slice(0, 2000),
    };
  }
  return { status: "skipped", reason: "Manual step requires operator action." };
}

export async function executeAttackPath({ review, path, graph = null, document = null, context = null, testContentUri = null, deviceMode = null, allowStateChanging = false, onEvent = null, onManualStep = null, signal = null, waitIfPaused = null, onProgress = null, helperDeps = null, credentialValues = null } = {}) {
  const startedAt = new Date().toISOString();
  const steps = [];
  const session = { authorization: null, credentials: [], cookies: [], requests: [] };
  const credentialVariables = credentialValues && typeof credentialValues === "object"
    ? { [CREDENTIAL_VALUES]: credentialValues }
    : null;
  const safeOnEvent = credentialVariables
    ? (event) => {
      if (!event || typeof event !== "object") return onEvent?.(event);
      const next = { ...event };
      if (typeof next.message === "string") next.message = redactCredentialValues(next.message, credentialVariables);
      onEvent?.(next);
    }
    : onEvent;
  const pushStep = (index, value) => {
    steps.push(value);
    onProgress?.(index, value);
  };
  for (let index = 0; index < (path.steps || []).length; index += 1) {
    const step = path.steps[index];
    const execStep = credentialVariables ? resolveCredentialMarkersDeep(step, credentialVariables) : step;
    if (signal?.aborted) {
      pushStep(index, { ...step, status: "cancelled", reason: "Run stopped." });
      break;
    }
    if (waitIfPaused) await waitIfPaused();
    if (signal?.aborted) {
      pushStep(index, { ...step, status: "cancelled", reason: "Run stopped." });
      break;
    }
    const safety = step.safety || "state_changing";
    onEvent?.({ level: "stage", message: `Step ${index + 1}/${path.steps.length}: ${step.kind} ${step.target}` });
    onProgress?.(index, { ...step, status: "running" });
    if (safety === "destructive") {
      pushStep(index, { ...step, status: "blocked", reason: "Destructive steps are never executed." });
      onEvent?.({ level: "warn", message: `Step ${index + 1} blocked: destructive step.` });
      continue;
    }
    if (safety === "state_changing" && !allowStateChanging) {
      pushStep(index, { ...step, status: "blocked", reason: "State-changing step requires approval." });
      onEvent?.({ level: "warn", message: `Step ${index + 1} blocked: state-changing step requires approval.` });
      continue;
    }
    let result;
    if (step.kind === "http") {
      result = await executeHttpStep(execStep, { onEvent: safeOnEvent, signal, previousSteps: steps, session, review, context, graph, variables: credentialVariables });
    } else if (["adb", "provider", "deeplink"].includes(step.kind)) {
      result = await executeAndroidStep(execStep, { review, graph, document, context, testContentUri, deviceMode, onEvent: safeOnEvent, signal });
    } else if (step.kind === "frida") {
      result = await executeFridaStep(execStep, { review, graph, deviceMode, onEvent: safeOnEvent });
      if (Array.isArray(result?.credentials) && result.credentials.length) {
        session.credentials = [...new Set([...session.credentials, ...result.credentials])].slice(0, 12);
        const bearer = session.credentials.find((value) => /^Bearer\s/i.test(value)) || `Bearer ${session.credentials[0]}`;
        session.authorization = bearer;
      }
      if (Array.isArray(result?.cookies) && result.cookies.length) {
        session.cookies = [...new Set([...session.cookies, ...result.cookies])].slice(0, 12);
      }
      if (Array.isArray(result?.requests) && result.requests.length) {
        session.requests = [...session.requests, ...result.requests].slice(0, 20);
      }
    } else if (step.kind === "browser") {
      result = await executeBrowserStep(execStep, { review, graph, document, context, deviceMode, onEvent: safeOnEvent, signal });
    } else if (step.kind === "helper") {
      result = await executeHelperStep(execStep, {
        review,
        graph,
        document,
        context,
        deviceMode,
        apiLevel: review?.android_scan?.api_level || config.androidApiLevel,
        allowStateChanging,
        onEvent: safeOnEvent,
        signal,
        helperDeps,
      });
    } else if (step.kind === "api-replay") {
      result = await executeApiReplayStep(execStep, { review, graph, document, context, allowStateChanging, onEvent: safeOnEvent, signal, previousSteps: steps, session, variables: credentialVariables });
    } else if (step.kind === "manual") {
      result = await executeManualStep(execStep, { review, onEvent: safeOnEvent, index, onManualStep, signal });
    } else {
      result = { status: "skipped", reason: `${step.kind} steps are not executable in this phase.` };
    }
    // Credentials are kept only in the in-memory session for the next replay
    // step. Never persist raw tokens in the attack-path record or report.
    const { credentials: _credentials, cookies: _cookies, ...safeResultRaw } = result || {};
    const safeResult = credentialVariables ? redactCredentialValuesDeep(safeResultRaw, credentialVariables) : safeResultRaw;
    pushStep(index, { ...step, ...safeResult, status: result.status });
    safeOnEvent?.({
      level: result.status === "failed" || result.status === "blocked" ? "warn" : "info",
      message: `Step ${index + 1} ${result.status}${result.matched_evidence ? ` — ${result.matched_evidence}` : result.reason ? `: ${result.reason}` : ""}`,
    });
  }
  const succeeded = steps.some((step) => step.status === "succeeded");
  const failed = steps.some((step) => step.status === "failed");
  const allSucceeded = steps.length > 0 && steps.every((step) => step.status === "succeeded");
  const status = allSucceeded ? "succeeded" : failed ? "failed" : succeeded ? "partial" : "failed";
  const failedStep = steps.find((step) => step.status === "failed");
  const rejectedControls = steps
    .slice(0, -1)
    .filter((step) => step.expect_no_location && step.status === "succeeded").length;
  const finalStep = steps[steps.length - 1];
  const finalEvidence = briefEvidence(finalStep?.matched_evidence
    || (finalStep?.http_status ? `HTTP ${finalStep.http_status}${finalStep.location ? ` Location: ${finalStep.location}` : ""}` : "")
    || finalStep?.reason
    || "");
  const summary = allSucceeded
    ? `Every step succeeded.${rejectedControls ? ` ${rejectedControls} control step${rejectedControls === 1 ? "" : "s"} rejected as expected.` : ""} Final step: ${finalStep?.kind || "step"} ${finalStep?.target || ""}${finalEvidence ? ` — ${finalEvidence}` : "."}`
    : failedStep
      ? `Path failed at ${failedStep.kind} step ${steps.indexOf(failedStep) + 1}: ${failedStep.reason || failedStep.error || "the step did not produce the expected evidence."}`
      : "The path did not complete all steps.";
  onEvent?.({
    level: allSucceeded ? "success" : "warn",
    message: summary,
  });
  if (allSucceeded && rejectedControls) {
    onEvent?.({
      level: "info",
      message: `Differential confirmed: ${rejectedControls} control step${rejectedControls === 1 ? "" : "s"} rejected as expected; final step produced ${finalEvidence || "the expected evidence"}.`,
    });
  }
  return {
    status,
    summary,
    started_at: startedAt,
    completed_at: new Date().toISOString(),
    steps,
  };
}
