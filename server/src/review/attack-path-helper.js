import crypto from "node:crypto";
import { helperSpecFromAmStart, helperSpecFromFinding, normalizeHelperSpec } from "../dynamic/helper-apk.js";

const MAX_HELPER_PATHS = 8;
const SENSITIVE_COMPONENT = /(?:admin|debug|diag|internal|settings|preference|webview|preview|account|profile|upload|export|sync|test|lab|developer|console|deeplink|provider|service)/i;
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };

function findingText(finding) {
  return [
    finding?.title,
    finding?.impact,
    finding?.background,
    finding?.description,
    finding?.proof_of_concept?.title,
    finding?.proof_of_concept?.code,
    ...(Array.isArray(finding?.proof_of_concept?.steps) ? finding.proof_of_concept.steps : []),
    ...(Array.isArray(finding?.evidence) ? finding.evidence.map((item) => `${item?.path || ""} ${item?.excerpt || ""} ${item?.claim || ""}`) : []),
  ].filter(Boolean).join("\n");
}

function discoverFiles(finding, document) {
  const text = `${JSON.stringify(document?.findings || [])}\n${JSON.stringify(finding || {})}`;
  const targetPackage = String(finding?.dynamic_validation?.helper_spec?.target_package
    || finding?.android_scan_validation?.helper_spec?.target_package
    || "").trim();
  return [...new Set(
    [...text.matchAll(/\/data\/data\/[A-Za-z0-9_.]+\/(?:shared_prefs|databases|files|cache|no_backup)\/[A-Za-z0-9_.$\-]+/g)].map((match) => match[0]),
  )].filter((item) => !targetPackage || item.startsWith(`/data/data/${targetPackage}/`)).slice(0, 8);
}

function rawHelperSpecForFinding(finding, context) {
  const candidates = [];
  if (finding?.proof_of_concept) {
    try {
      const amSpec = helperSpecFromAmStart(finding, context, finding.proof_of_concept, { allowUnhosted: true });
      if (amSpec) candidates.push(amSpec);
    } catch { /* try the generic helper-spec derivation */ }
    try {
      const baseSpec = helperSpecFromFinding(finding, context);
      if (baseSpec) candidates.push(baseSpec);
    } catch { /* try the runtime helper spec */ }
  }
  const runtimeSpec = finding?.android_scan_validation?.helper_spec
    || finding?.dynamic_validation?.helper_spec
    || null;
  if (runtimeSpec && typeof runtimeSpec === "object" && runtimeSpec.operation && runtimeSpec.operation !== "mission") {
    candidates.push(runtimeSpec);
  }
  for (const candidate of candidates) {
    try {
      let normalized = normalizeHelperSpec(candidate);
      if (normalized.operation === "mission" || !normalized.package_name) continue;
      // Blind/provider SQL-injection findings are sometimes misclassified as
      // file-read providers by the generic text matcher. Prefer the actual
      // query-provider operation so the helper path tests the SQL selection.
      if (normalized.operation === "open_provider_file"
        && /provider/i.test(`${finding?.title || ""} ${finding?.impact || ""}`)
        && /sql injection|\bsqli\b|blind boolean|concatenat.*selection|caller-controlled selection/i.test(`${finding?.title || ""} ${finding?.impact || ""}`)
        && !/openfile|openinputstream|path traversal|arbitrary file|file provider/i.test(`${finding?.title || ""} ${finding?.impact || ""}`)) {
        const proofUri = String(finding?.proof_of_concept?.code || "").match(/content:\/\/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+/i)?.[0] || "";
        const safeUri = proofUri && !/\.\.\//.test(proofUri)
          ? proofUri
          : String(normalized.data || "").replace(/^(content:\/\/[^/]+\/[^/]+).*$/i, "$1");
        const authority = (String(safeUri || normalized.data || "").match(/^content:\/\/([^/]+)/i) || [])[1] || "";
        const provider = (Array.isArray(context?.apk?.components?.providers) ? context.apk.components.providers : [])
          .find((item) => (Array.isArray(item?.authorities) ? item.authorities : []).includes(authority));
        const providerClass = provider?.name
          || (normalized.target_component || "").split("/").pop().replace(/^.*\.provider$/, "") || "";
        const targetComponent = providerClass && providerClass.includes(".")
          ? `${normalized.target_package}/${providerClass}`
          : normalized.target_component;
        normalized = normalizeHelperSpec({
          ...normalized,
          operation: "query_provider",
          target_component: targetComponent,
          action: "",
          data: safeUri || normalized.data,
          extras: { ...(normalized.extras || {}), selection: normalized.extras?.selection || "' OR 1=1 --" },
        });
      }
      return normalized;
    } catch { /* try the next candidate */ }
  }
  return null;
}

function needsAttackerPage(finding, spec) {
  if (!spec || spec.operation !== "start_activity") return false;
  const raw = JSON.stringify({ spec, proof: finding?.proof_of_concept, title: finding?.title, impact: finding?.impact });
  if (/<ATTACKER_PAGE_URL>|\/attacker-page\//i.test(raw)) return true;
  return /documentbridge|javascript.?bridge|readfile\s*\(/i.test(raw)
    && /webview|deep.?link|url/i.test(`${finding?.title || ""} ${finding?.impact || ""}`);
}

function specTargetKey(spec) {
  const component = spec.target_component || spec.target_package || "";
  if (["query_provider", "call_provider", "open_provider_file"].includes(spec.operation)) {
    const authority = String(spec.data || "").match(/^content:\/\/([^/]+)/i)?.[1] || "";
    return `${component || authority}|provider`;
  }
  if (["probe_service", "bind_service"].includes(spec.operation)) return `${component}|service`;
  if (spec.operation === "start_activity") {
    const dataKey = String(spec.data || "").replace(/([?&]url=)[^&]*/ig, "$1<url>").replace(/\/attacker-page\/.*$/i, "/attacker-page/");
    if (spec.data) return `${spec.target_package || component}|${spec.action || ""}|${dataKey}|activity`;
    return `${component}|${spec.action || ""}|${dataKey}|activity`;
  }
  return `${component}|${spec.operation}`;
}

function safetyFor(spec, finding) {
  if (["start_service", "send_broadcast"].includes(spec.operation)) return "state_changing";
  if (spec.operation === "call_provider") {
    const method = String(spec.action || spec.extras?.method || "");
    if (/withdraw|transfer|update|delete|insert|set|write|pay|deposit|credit|debit|reset|remove|modify|consume|redeem/i.test(method)) return "state_changing";
    if (finding?.proof_of_concept?.safety === "state_changing") return "state_changing";
  }
  if (finding?.proof_of_concept?.safety === "state_changing") return "state_changing";
  return "read_only";
}

function descriptionFor(spec, needsPage) {
  const component = spec.target_component || spec.target_package || "target package";
  const op = spec.operation.replace(/_/g, " ");
  if (spec.operation === "start_activity" && needsPage) {
    return `Use the helper app (separate UID) to launch ${component} with the auto-hosted page and collect the exported WebView bridge result.`;
  }
  if (spec.operation === "start_activity" && spec.observe_tap) {
    return `Use the helper app (separate UID) to launch ${component} with the crafted input, then observe the app output after the action button is pressed.`;
  }
  if (spec.operation === "query_provider") {
    return `Use the helper app (separate UID) to query ${spec.data || component}${spec.extras?.selection ? " with the crafted selection" : ""} and exfiltrate the returned rows.`;
  }
  if (spec.operation === "call_provider") {
    return `Use the helper app (separate UID) to invoke provider method ${spec.action || "call"} on ${component} with the crafted extras and capture the result.`;
  }
  if (spec.operation === "open_provider_file") {
    return `Use the helper app (separate UID) to open ${spec.data || component} and read the returned bytes.`;
  }
  if (spec.operation === "probe_service" || spec.operation === "bind_service") {
    return `Use the helper app (separate UID) to bind to ${component} and invoke prohibited Binder transactions on the exported service.`;
  }
  return `Use the helper app (separate UID) to run ${op} against ${component} and exfiltrate the result.`;
}

function expectedFor(spec, missionSteps, needsPage) {
  if (missionSteps.length > 1) {
    const ops = missionSteps.map((item) => item.operation).join(" then ");
    return `The helper app completes ${ops} under one separate UID and exfiltrates each step output.`;
  }
  if (spec.operation === "start_activity" && needsPage) {
    return "The helper launches the exported activity and the auto-hosted page reads app-private file or token data and posts it to HelioScan.";
  }
  if (spec.operation === "start_activity" && spec.observe_tap) {
    return "The helper launches the exported activity and a shell identity (uid/gid) appears in the app output after the action button is pressed.";
  }
  if (spec.operation === "query_provider") return "The helper app receives provider rows and the exfil callback delivers them to HelioScan.";
  if (spec.operation === "call_provider") return "The provider method returns ok/owner/balance or another state-changing result to the helper app.";
  if (spec.operation === "probe_service" || spec.operation === "bind_service") return "The Binder transaction returns application data/credentials to the helper app's exfil callback.";
  if (spec.operation === "open_provider_file") return "The helper reads provider file bytes and exfiltrates them to HelioScan.";
  return "The helper app produces direct attacker-app runtime evidence for the target component.";
}

function producesFor(spec, missionSteps) {
  if (missionSteps.length > 1) return "one mission's complete exploit output and exfiltrated evidence";
  if (spec.operation === "query_provider" || spec.operation === "call_provider" || spec.operation === "open_provider_file") return "provider response data and exfiltrated rows";
  if (spec.operation === "probe_service" || spec.operation === "bind_service") return "Binder transaction replies and exfiltrated service data";
  if (spec.operation === "start_activity") return "WebView bridge or activity output and exfiltrated app-private data";
  return "direct runtime proof from the separate helper UID";
}

function componentFactsFor({ graph, context, packageName, spec }) {
  const facts = [];
  const targetClass = String(spec.target_component || "").split("/").pop();
  if (targetClass) {
    const node = (graph?.nodes || []).find((item) => (
      ["activity", "service", "receiver", "provider"].includes(item.type)
      && (item.label === targetClass || item.label?.endsWith(`.${targetClass}`) || item.name === targetClass)
    ));
    if (node?.id) facts.push(node.id);
  }
  if (spec.operation === "start_activity" && spec.data) {
    const scheme = String(spec.data).match(/^([a-z][a-z0-9+.-]*):/i)?.[1]?.toLowerCase() || "";
    if (scheme) {
      const nodes = graph?.nodes || [];
      const linkNode = nodes.find((item) => item.type === "deep_link" && String(item.scheme || "").toLowerCase() === scheme);
      if (linkNode?.id) facts.push(linkNode.id);
      if (!facts.some((fact) => fact.startsWith("component:"))) {
        const edge = (graph?.edges || []).find((item) => item.from === linkNode?.id && /^component:/.test(String(item.to || "")));
        const targetNode = edge ? nodes.find((item) => item.id === edge.to) : null;
        if (targetNode?.id) facts.push(targetNode.id);
      }
      if (!facts.some((fact) => fact.startsWith("component:")) && packageName) {
        const component = (context?.apk?.components?.activities || []).find((item) => (
          item?.exported && (item.intent_filters || []).some((filter) => (
            (filter?.data || []).some((entry) => String(entry?.scheme || "").toLowerCase() === scheme)
          ))
        ));
        if (component?.name) {
          const id = `component:activities:${component.name}`;
          if ((graph?.nodes || []).some((item) => item.id === id)) facts.push(id);
        }
      }
    }
  }
  return [...new Set(facts)];
}

function pathForFindingGroup({ group, graph, packageName, document, context }) {
  const primaryEntry = [...group].sort((left, right) => (
    (Number(right.finding?.status === "confirmed") - Number(left.finding?.status === "confirmed"))
    || (SEVERITY_RANK[right.finding?.severity] || 0) - (SEVERITY_RANK[left.finding?.severity] || 0)
    || String(left.finding?.id || "").localeCompare(String(right.finding?.id || ""))
  ))[0];
  if (!primaryEntry) return null;
  const finding = primaryEntry.finding;
  const findings = [...new Set(group.map((entry) => entry.finding).filter(Boolean))];
  let specs = [...new Map(group.map((entry) => [`${entry.spec.operation}|${entry.spec.data}|${entry.spec.action}|${JSON.stringify(entry.spec.extras || {})}`, entry])).values()];
  let missionSpecs = [];
  let targetOperation = primaryEntry.spec.operation;
  let combinedProvider = false;
  if (group.some((entry) => entry.spec.operation === "query_provider")
    && group.some((entry) => entry.spec.operation === "call_provider")) {
    const byPriority = (left, right) => (
      (Number(right.finding?.status === "confirmed") - Number(left.finding?.status === "confirmed"))
      || (SEVERITY_RANK[right.finding?.severity] || 0) - (SEVERITY_RANK[left.finding?.severity] || 0)
      || String(left.finding?.id || "").localeCompare(String(right.finding?.id || ""))
    );
    const queryEntries = group.filter((entry) => entry.spec.operation === "query_provider").sort(byPriority);
    const callEntries = group.filter((entry) => entry.spec.operation === "call_provider").sort(byPriority);
    const query = queryEntries[0];
    const call = callEntries[0];
    if (query && call) {
      const querySpec = { ...query.spec };
      const callSpec = {
        ...call.spec,
        extras: { ...(call.spec.extras || {}) },
      };
      for (const key of Object.keys(callSpec.extras || {})) {
        if (/(?:^|_)id$/i.test(key) || /accountId/i.test(key)) {
          callSpec.extras[key] = `{{step1.values.${key}}}`;
        }
      }
      missionSpecs = [querySpec, callSpec];
      specs = [query, call];
      targetOperation = "mission";
      combinedProvider = true;
      const allFindings = [...new Set([
        ...group.filter((entry) => ["query_provider", "call_provider"].includes(entry.spec.operation)).map((entry) => entry.finding),
        query.finding,
        call.finding,
      ].filter(Boolean))];
      findings.splice(0, findings.length, ...allFindings);
    }
  }
  const chosenSpecs = missionSpecs.length ? missionSpecs : [primaryEntry.spec];
  const needsPage = chosenSpecs.some((spec) => needsAttackerPage(finding, spec));
  const missionFiles = [...new Set(findings.flatMap((item) => discoverFiles(item, document)))];
  const helperSteps = chosenSpecs.map((spec) => ({
    operation: spec.operation,
    target_package: spec.target_package,
    target_component: spec.target_component,
    action: spec.action,
    data: spec.data,
    extras: spec.extras || {},
    observe_tap: spec.observe_tap === true,
    seed_target: spec.seed_target === true,
    min_sdk: spec.min_sdk || 21,
    target_sdk: spec.target_sdk || 34,
  }));
  const visibleSpec = chosenSpecs[0];
  const target = visibleSpec.target_component || visibleSpec.target_package || (combinedProvider ? "content provider" : "exported component");
  // Installing and running a helper APK changes device state even when the
  // target operation is a read, so helper paths always require approval.
  const safety = "state_changing";
  const ids = findings.map((item) => item.id).filter(Boolean);
  const componentNodes = [...new Set(chosenSpecs.flatMap((spec) => componentFactsFor({ graph, context, packageName, spec })))];
  const facts = [
    ...ids.map((id) => `finding:${id}`),
    ...componentNodes.slice(0, 3),
    packageName ? `package:${packageName}` : null,
  ].filter(Boolean);
  const severity = findings.reduce((best, item) => (
    (SEVERITY_RANK[item.severity] || 0) > (SEVERITY_RANK[best] || 0) ? item.severity : best
  ), "medium");
  const title = combinedProvider
    ? "Test whether exported provider SQL selection and provider call form one helper-app exploit chain"
    : visibleSpec.operation === "start_activity"
      ? needsPage
        ? "Test whether exported deep-link WebView lets a helper app read app-private data"
        : `Test whether a helper app can exploit exported activity ${String(visibleSpec.target_component || visibleSpec.target_package || "").split(".").pop()}`
      : visibleSpec.operation === "query_provider"
        ? "Test whether a helper app can extract exported provider rows with the crafted selection"
        : visibleSpec.operation === "probe_service" || visibleSpec.operation === "bind_service"
          ? `Test whether a helper app can read exported service ${String(visibleSpec.target_component || visibleSpec.target_package || "").split(".").pop()}`
          : `Test whether a helper app can exploit ${target}`;
  const missionDigest = crypto.createHash("sha1")
    .update(`${ids.join(":")}:${visibleSpec.target_component || visibleSpec.target_package || visibleSpec.operation}`)
    .digest("hex")
    .slice(0, 10);
  const helperPackageName = `com.helioscan.probe.p${missionDigest}`;
  const action = combinedProvider
    ? `Run one multi-step helper mission from ${helperPackageName}: query the exported provider, use the returned row identifier, then invoke ${chosenSpecs[1].action || "the provider method"} and exfiltrate both results to HelioScan.`
    : `${descriptionFor(visibleSpec, needsPage)} Package: ${helperPackageName}.`;
  const step = {
    kind: "helper",
    target,
    action,
    safety,
    expected_evidence: expectedFor(visibleSpec, chosenSpecs, needsPage),
    stop_condition: "Stop if the helper install/run fails, the target rejects the action, or the exfil callback does not return the expected proof.",
    consumes: "the exported component and any findings/PoC input from the review",
    produces: producesFor(visibleSpec, chosenSpecs),
    helper_package_name: helperPackageName,
    helper_mission_id: ids[0] || "helper-path",
    helper_steps: helperSteps,
    helper_operation: combinedProvider ? "mission" : visibleSpec.operation,
    helper_attacker_page: needsPage,
    helper_attacker_files: needsPage ? missionFiles : [],
    helper_finding_id: finding.id || null,
  };
  return {
    id: "",
    title: title.slice(0, 240),
    goal: combinedProvider
      ? "Execute the full provider chain from one separate helper UID: extract account data with the injected selection, then invoke the withdrawal with the discovered identifier."
      : `Demonstrate ${primaryEntry.spec.operation.replace(/_/g, " ")} against ${target} from an installed helper app with its own UID and capture the resulting exfiltrated proof.`,
    impact: String(finding.impact || expectedFor(visibleSpec, chosenSpecs, needsPage)).slice(0, 500),
    confidence: "medium",
    severity_if_successful: severity,
    preconditions: [
      "The package is installed on the authorized Android emulator or device.",
      "The helper APK is built and executed as a separate package/UID with its own signing certificate.",
    ],
    required_facts: [...new Set(facts)].slice(0, 20),
    steps: [step],
    success_criteria: expectedFor(visibleSpec, chosenSpecs, needsPage),
    why_this_path: combinedProvider
      ? `Findings ${ids.join(", ")} expose a queryable provider and a state-changing call on the same component; one helper mission chains the read into the write.`
      : `Finding ${ids.join(", ")} maps to a helper APK operation (${primaryEntry.spec.operation}) that exercises the target from another installed app instead of adb shell.`,
    origin: "helper",
    helper_path: true,
    linear: true,
    status: "proposed",
  };
}

/**
 * Builds deterministic attack paths from exported-component findings and the
 * operations our helper APK can execute. Paths prefer one helper app/UID and
 * collapse provider read+write findings into a chained helper mission.
 */
export function helperAttackPaths({ graph = null, review = null, context = null, document = null } = {}) {
  const findings = (Array.isArray(document?.findings) ? document.findings : [])
    .filter((finding) => finding && !finding.false_positive)
    .sort((left, right) => (
      (Number(right.status === "confirmed") - Number(left.status === "confirmed"))
      || (SEVERITY_RANK[right.severity] || 0) - (SEVERITY_RANK[left.severity] || 0)
      || String(left.id || "").localeCompare(String(right.id || ""))
    ));
  const packageName = String(
    graph?.summary?.package
    || context?.apk?.package
    || review?.partial?.apk?.package
    || "",
  ).trim();
  const groups = new Map();
  for (const finding of findings) {
    if (!finding || !SENSITIVE_COMPONENT.test(`${finding.title || ""} ${finding.impact || ""} ${finding.component?.name || ""}`)) {
      // Still allow findings whose title clearly maps to an exported helper operation.
      if (!/exported|provider|service|webview|deep.?link|command injection|sql injection/i.test(`${finding.title || ""} ${finding.impact || ""}`)) continue;
    }
    const spec = rawHelperSpecForFinding(finding, context || {});
    if (!spec || !spec.target_package || spec.target_package !== packageName) continue;
    if (spec.operation === "query_provider" && !spec.extras?.selection
      && /^content:\/\/[^/]+\/?$/i.test(String(spec.data || ""))) continue;
    const key = specTargetKey(spec);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push({ finding, spec });
  }
  const paths = [];
  for (const group of groups.values()) {
    if (paths.length >= MAX_HELPER_PATHS) break;
    const built = pathForFindingGroup({ group, graph, packageName, document, context });
    if (built) paths.push(built);
  }
  // Also add one path per confirmed finding that carries a helper spec but was
  // skipped by grouping because its component text did not match.
  const usedFindings = new Set(paths.flatMap((item) => (item.required_facts || []).filter((fact) => fact.startsWith("finding:")).map((fact) => fact.slice("finding:".length))));
  for (const finding of findings) {
    if (paths.length >= MAX_HELPER_PATHS) break;
    if (!finding?.id || usedFindings.has(finding.id)) continue;
    const spec = rawHelperSpecForFinding(finding, context || {});
    if (!spec || !spec.target_package || spec.target_package !== packageName) continue;
    if (spec.operation === "query_provider" && !spec.extras?.selection
      && /^content:\/\/[^/]+\/?$/i.test(String(spec.data || ""))) continue;
    const built = pathForFindingGroup({ group: [{ finding, spec }], graph, packageName, document, context });
    if (built) {
      paths.push(built);
      usedFindings.add(finding.id);
    }
  }
  return paths.map((item, index) => ({ ...item, id: `AP-H${String(index + 1).padStart(2, "0")}` }));
}
