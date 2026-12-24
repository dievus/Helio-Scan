// Deterministic multi-finding chains and execution-time credential binding.
// Secret values stay in the vault and the in-memory run session. Paths, prompts,
// and stored run JSON only keep ids, labels, and redacted harvest metadata.

const MAX_COMPOSED = 6;
const MAX_EXPANSION_DEPTH = 2;
const MAX_TOTAL_PATHS = 24;
const PLACEHOLDER_URL = /\{|\}|<|>|example\.(?:com|org|net)|schemas?\.(?:android|microsoft)\.com|developer\.android\.com|w3\.org|googleapis|google-analytics|crashlytics/i;
const HARNESS_HOST = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|10\.0\.2\.2|10\.0\.2\.3)$/i;
const CREDENTIAL_TEXT = /token|secret|session|auth|bearer|cookie|password|api[_-]?key|credential|\bjwt\b/i;

function clean(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}

function packageNameOf({ graph, review, context } = {}) {
  return clean(graph?.summary?.package || review?.partial?.apk?.package || context?.apk?.package || review?.apk?.package, 200);
}

function findingsOf(document) {
  return Array.isArray(document?.findings) ? document.findings : [];
}

function findingBlob(finding) {
  return `${finding?.id || ""} ${finding?.title || ""} ${finding?.impact || ""} ${finding?.description || ""}`;
}

function scanModules(review) {
  return [
    ...(Array.isArray(review?.android_scan?.modules) ? review.android_scan.modules : []),
    ...(Array.isArray(review?.dynamic?.modules) ? review.dynamic.modules : []),
  ];
}

function moduleBase(module) {
  return String(module?.base_id || module?.id || "").split(":")[0];
}

export function publicUrl(value) {
  const raw = clean(value, 500);
  if (!/^https?:\/\//i.test(raw)) return "";
  try {
    const parsed = new URL(raw);
    if (!parsed.host || HARNESS_HOST.test(parsed.hostname) || PLACEHOLDER_URL.test(parsed.href)) return "";
    for (const key of [...parsed.searchParams.keys()]) {
      if (CREDENTIAL_TEXT.test(key)) parsed.searchParams.delete(key);
    }
    return parsed.toString();
  } catch {
    return "";
  }
}

function hostOf(value) {
  try { return new URL(String(value || "")).host.toLowerCase(); } catch { return ""; }
}

function addUrl(urls, value) {
  const url = publicUrl(value);
  if (!url || urls.includes(url)) return;
  urls.push(url);
}

export function knownUrls({ graph, document, review } = {}) {
  const urls = [];
  for (const node of Array.isArray(graph?.nodes) ? graph.nodes : []) {
    if (node?.type === "endpoint") addUrl(urls, node.label);
  }
  for (const finding of findingsOf(document)) {
    for (const evidence of Array.isArray(finding?.evidence) ? finding.evidence : []) addUrl(urls, evidence?.path);
  }
  for (const module of scanModules(review)) {
    for (const observation of Array.isArray(module?.observations) ? module.observations : []) {
      addUrl(urls, observation?.url);
      addUrl(urls, observation?.tampered_url);
      addUrl(urls, observation?.request_url);
    }
  }
  return urls;
}

function knownHosts(input) {
  return new Set(knownUrls(input).map((url) => hostOf(url)).filter(Boolean));
}

function adbFromArgv(argv) {
  const parts = Array.isArray(argv) ? argv.map((item) => String(item)) : [];
  if (!parts.length) return "";
  if (parts[0] === "adb") return parts.join(" ");
  if (parts[0] === "shell") return `adb shell ${parts.slice(1).join(" ")}`;
  return `adb ${parts.join(" ")}`;
}

function leadStep(kind, target, action, { safety = "read_only", expected = "", consumes = "", produces = "", dependsOn = [] } = {}) {
  return {
    kind,
    target: clean(target, 600),
    action: clean(action, 600),
    safety,
    expected_evidence: clean(expected, 400),
    stop_condition: "",
    depends_on: dependsOn,
    consumes: clean(consumes, 300),
    produces: clean(produces, 300),
  };
}

function leadPath({ id, title, goal, impact, severity = "high", requiredFacts = [], steps = [], success = "", why = "", origin = "composed", parentPathId = null, expansionDepth = 0, derivedFromSteps = null }) {
  const path = {
    id,
    title: clean(title, 240),
    goal: clean(goal, 600),
    confidence: "medium",
    severity_if_successful: severity,
    preconditions: ["The package and endpoint are reachable in the authorized test environment."],
    required_facts: requiredFacts.map((item) => clean(item, 300)).filter(Boolean).slice(0, 20),
    steps: steps.slice(0, 8),
    linear: true,
    impact: clean(impact, 400),
    success_criteria: clean(success, 500),
    why_this_path: clean(why, 1000),
    origin,
    status: "proposed",
    expansion_depth: expansionDepth,
  };
  if (parentPathId) path.parent_path_id = parentPathId;
  if (Array.isArray(derivedFromSteps) && derivedFromSteps.length) path.derived_from_steps = derivedFromSteps.slice(0, 8);
  return path;
}

function vaultEntriesOf(context) {
  return Array.isArray(context?.vault_entries) ? context.vault_entries : [];
}

function publicVaultEntry(entry) {
  return {
    id: entry?.id || entry?.vaultId || null,
    source: entry?.source || null,
    kind: entry?.kind || null,
    label: entry?.label || null,
    path: entry?.path || entry?.metadata?.path || null,
    metadata: entry?.metadata && typeof entry.metadata === "object" ? {
      path: entry.metadata.path || null,
      module: entry.metadata.module || null,
      type: entry.metadata.type || null,
      purpose: entry.metadata.purpose || null,
    } : null,
  };
}

// Context snapshots are written before runtime secrets are vaulted, and the
// module observations are scrubbed afterward. The live vault is the copy the
// replay step can still reveal.
export function entriesForCredentialBinding(context, liveEntries = []) {
  const merged = [];
  const seen = new Set();
  for (const entry of [...(Array.isArray(liveEntries) ? liveEntries : []), ...vaultEntriesOf(context)]) {
    const id = clean(entry?.id || entry?.vaultId, 120);
    if (id && seen.has(id)) continue;
    if (id) seen.add(id);
    merged.push(entry);
  }
  return merged;
}

async function liveVaultEntries(review) {
  const reviewId = clean(review?.id, 80);
  if (!reviewId) return [];
  try {
    const { databaseEnabled } = await import("../db/index.js");
    if (!databaseEnabled()) return [];
    const { listVaultEntries } = await import("../vault.js");
    return listVaultEntries([reviewId]).map(publicVaultEntry);
  } catch {
    return [];
  }
}

function entryBlob(entry) {
  return `${entry?.kind || ""} ${entry?.label || ""} ${entry?.source || ""} ${entry?.path || ""} ${entry?.metadata?.path || ""} ${entry?.metadata?.module || ""}`;
}

export function matchVaultEntry(entries, { step = null, packageName = "" } = {}) {
  const text = `${step?.action || ""} ${step?.consumes || ""} ${step?.target || ""}`.toLowerCase();
  const wantsPassword = /password|pin/.test(text);
  const pinned = text.match(/credential:([a-z0-9_-]+)/i);
  const ranked = [];
  for (const entry of Array.isArray(entries) ? entries : []) {
    const id = clean(entry?.id || entry?.vaultId, 120);
    if (!id) continue;
    const blob = entryBlob(entry);
    if (pinned && pinned[1] !== id) continue;
    if (!CREDENTIAL_TEXT.test(blob)) continue;
    if (/password|pin/i.test(blob) && !/token|session|bearer/i.test(blob) && !wantsPassword) continue;
    let score = 1;
    if (/runtime|scan|frida|auth_token/i.test(blob)) score += 5;
    if (/bearer|session|auth.?token|authorization|\bjwt\b/i.test(blob)) score += 4;
    if (/token|credential/i.test(blob)) score += 2;
    if (packageName && blob.includes(packageName)) score += 2;
    const label = clean(entry?.label, 120).toLowerCase();
    if (label.length > 3 && text.includes(label)) score += 2;
    ranked.push({
      id,
      kind: clean(entry?.kind, 80),
      label: clean(entry?.label, 120),
      source: clean(entry?.source, 80),
      path: clean(entry?.path || entry?.metadata?.path, 300),
      score,
    });
  }
  ranked.sort((left, right) => right.score - left.score || left.id.localeCompare(right.id));
  return ranked[0] || null;
}

function credentialSignal(context, review, findings) {
  const vault = matchVaultEntry(vaultEntriesOf(context), {
    step: { action: "Authorization bearer token", consumes: "session token" },
  });
  if (vault) return { kind: "vault", id: vault.id, label: vault.label };
  for (const module of scanModules(review)) {
    const base = moduleBase(module);
    if (!["auth_token", "storage", "storage_deep", "api_calls"].includes(base)) continue;
    for (const observation of Array.isArray(module?.observations) ? module.observations : []) {
      if (observation?.type === "auth.token") return { kind: "scan", module: base, label: clean(observation.key || observation.name || "token", 80) };
    }
    if (base === "auth_token" && module?.status === "confirmed") return { kind: "scan", module: base, label: "auth token" };
  }
  const finding = findings.find((item) => /authentication token|auth token|session token|bearer token/i.test(findingBlob(item)));
  if (finding?.id) return { kind: "finding", id: finding.id, label: finding.title || "token" };
  return null;
}

function isStorageRead(command) {
  const text = String(command || "");
  if (!/\bcat\b|shared_prefs|\.xml|\bbackup\b|sqlite3|\.db\b/i.test(text)) return false;
  return !/\brun-as\s+\S+\s+id\b/i.test(text);
}

function storageCommand(finding, packageName) {
  const commands = Array.isArray(finding?.dynamic_validation?.commands) ? finding.dynamic_validation.commands : [];
  for (const command of commands) {
    const rendered = adbFromArgv(command?.argv);
    if (isStorageRead(rendered)) return rendered;
  }
  const evidence = `${findingBlob(finding)} ${(finding?.evidence || []).map((item) => item?.path || "").join(" ")}`;
  const pref = evidence.match(/\/(?:data|sdcard)\/[^\s'"]*shared_prefs[^\s'"]*/i);
  if (pref) return `adb shell cat '${pref[0].replace(/'/g, `'\\''`)}'`;
  if (/debuggable/i.test(evidence) && packageName) {
    return `adb shell 'run-as ${packageName} cat /data/data/${packageName}/shared_prefs/*.xml'`;
  }
  return "";
}

function withAccountId(url, accountId) {
  const id = clean(accountId, 80);
  const base = publicUrl(url);
  if (!base || !id || !/^[A-Za-z0-9._-]{1,80}$/.test(id)) return base;
  try {
    const parsed = new URL(base);
    const parts = parsed.pathname.split("/");
    for (let index = parts.length - 1; index >= 0; index -= 1) {
      if (!parts[index]) continue;
      if (!/^\d+$/.test(parts[index]) && !/^[0-9a-f-]{8,}$/i.test(parts[index])) return base;
      parts[index] = encodeURIComponent(id);
      parsed.pathname = parts.join("/");
      return parsed.toString();
    }
  } catch {
    return base;
  }
  return base;
}

function componentClass(packageName, name) {
  const text = String(name || "");
  if (!text) return "";
  return packageName && text.startsWith(`${packageName}.`) ? text.slice(packageName.length) : text;
}

function endpointFact(url) {
  return `endpoint:${url}`;
}

function pushLead(leads, value) {
  if (!value || !Array.isArray(value.steps) || value.steps.length < 2) return;
  if (leads.length >= MAX_COMPOSED) return;
  if (leads.some((item) => item.title === value.title)) return;
  leads.push(value);
}

function debuggableLead({ findings, packageName, urls, signal, review }) {
  const finding = findings.find((item) => /debuggable|shared preferences|private storage|world-readable|backup/i.test(findingBlob(item)));
  const storageModule = scanModules(review).find((module) => (
    ["storage", "storage_deep", "backup"].includes(moduleBase(module)) && module?.status === "confirmed"
  ));
  const moduleCommand = (storageModule?.commands || [])
    .map((command) => adbFromArgv(command?.argv))
    .find((command) => isStorageRead(command));
  const command = (finding && storageCommand(finding, packageName)) || moduleCommand || "";
  const apiUrl = urls.find((url) => /^https?:\/\//i.test(url));
  if ((!finding && !storageModule) || !command || !apiUrl) return null;
  const facts = [
    finding?.id ? `finding:${finding.id}` : null,
    storageModule?.id ? `module:${moduleBase(storageModule)}` : null,
    endpointFact(apiUrl),
    signal?.kind === "vault" && signal.id ? `credential:${signal.id}` : null,
    packageName ? `package:${packageName}` : null,
  ];
  return leadPath({
    id: "AP-L00",
    title: "Test whether private storage yields an authenticated API call",
    goal: "Read app-private storage, then replay a known API request with the harvested credential.",
    impact: "A credential in private storage can be reused against an application API that this review already observed.",
    severity: "high",
    requiredFacts: facts,
    steps: [
      leadStep("adb", packageName || "package", command, {
        expected: "Persisted token, session, or authentication state.",
        consumes: "debuggable or backup access to app-private storage",
        produces: "persisted authentication material",
      }),
      leadStep("api-replay", apiUrl, "Replay this known API request with the Authorization credential harvested from the previous step.", {
        expected: "An authenticated response, or a clear 401 or 403.",
        consumes: "authentication material from the previous step",
        produces: "authenticated API response",
        dependsOn: [1],
      }),
    ],
    success: "The storage read yields authentication material and the known API accepts it or rejects it explicitly.",
    why: "Private storage and a concrete API endpoint are both present, so the chain continues into authenticated replay.",
  });
}

function exportedLead({ findings, context, review, packageName }) {
  const finding = findings.find((item) => /exported activities|exported components|exported activity|admin activity/i.test(findingBlob(item)));
  const components = context?.apk?.components || review?.partial?.apk?.components || {};
  const activity = (components.activities || []).find((item) => item?.exported && item?.name && !/admin/i.test(`${item.name} ${item.label || ""}`));
  const provider = (components.providers || []).find((item) => (
    item?.exported
    && Array.isArray(item.authorities) && item.authorities[0]
    && !/fileprovider|firebaseinitprovider|initializationprovider/i.test(item.name || "")
  ));
  if (!finding || !activity || !provider || !packageName) return null;
  const className = componentClass(packageName, activity.name);
  const authority = provider.authorities[0];
  return leadPath({
    id: "AP-L00",
    title: "Test whether an exported component reaches provider data",
    goal: "Launch the exported component, capture the UI, and query the exported provider with that context.",
    impact: "An exported component can hand an identifier or authority to a provider query.",
    requiredFacts: [`finding:${finding.id}`, `component:activities:${activity.name}`, `component:providers:${provider.name}`, `package:${packageName}`],
    steps: [
      leadStep("adb", packageName, `adb shell am start -W -n ${packageName}/${className}`, {
        expected: "The exported activity starts.",
        consumes: "the exported component from the finding",
        produces: "the component running as the target app",
      }),
      leadStep("adb", packageName, "adb shell uiautomator dump /sdcard/helio_ui.xml && adb shell cat /sdcard/helio_ui.xml", {
        expected: "UI hierarchy or account identifiers.",
        consumes: "the launched component",
        produces: "screen content and exposed identifiers",
        dependsOn: [1],
      }),
      leadStep("adb", packageName, `adb shell content query --uri content://${authority}/`, {
        expected: "Provider rows or a clear denial.",
        consumes: "the provider authority and any identifier from the previous step",
        produces: "provider rows or an access decision",
        dependsOn: [2],
      }),
    ],
    success: "The exported component opens and the provider query returns rows or a permission decision.",
    why: `Finding ${finding.id} and exported provider ${authority} are both in the manifest.`,
  });
}

function idorLead({ findings, review, urls, signal }) {
  if (!signal) return null;
  let chosen = null;
  for (const module of scanModules(review)) {
    for (const observation of Array.isArray(module?.observations) ? module.observations : []) {
      if (observation?.type !== "api.idor_result") continue;
      const original = publicUrl(observation.url);
      const tampered = publicUrl(observation.tampered_url);
      if (!original || !tampered) continue;
      if (!urls.includes(original) && !urls.includes(tampered)) continue;
      chosen = { original, tampered, module: moduleBase(module) };
      break;
    }
    if (chosen) break;
  }
  if (!chosen) return null;
  const secondary = review?.android_scan?.secondary_account_id;
  const swapped = secondary ? withAccountId(chosen.tampered, secondary) : chosen.tampered;
  const follow = swapped && hostOf(swapped) === hostOf(chosen.tampered) ? swapped : chosen.tampered;
  const finding = findings.find((item) => /idor|object-level authorization/i.test(findingBlob(item)));
  const facts = [
    finding?.id ? `finding:${finding.id}` : null,
    chosen.module ? `module:${chosen.module}` : null,
    endpointFact(chosen.original),
    endpointFact(follow),
    signal.kind === "vault" && signal.id ? `credential:${signal.id}` : null,
    secondary ? `account:${clean(secondary, 80)}` : null,
  ];
  return leadPath({
    id: "AP-L00",
    title: "Test whether a captured token replays across object identifiers",
    goal: "Replay the confirmed object request and the tampered object URL with a bound credential.",
    impact: "A captured credential can reach another object's data on an API this review already called.",
    requiredFacts: facts,
    steps: [
      leadStep("api-replay", chosen.original, "Replay the captured object request with the Authorization credential bound from the vault or runtime capture.", {
        expected: "The original object response or a clear rejection.",
        consumes: "the bound credential and the captured object URL",
        produces: "authenticated access to the original object",
      }),
      leadStep("api-replay", follow, "Replay the tampered object URL with the same bound Authorization credential.", {
        expected: "A different object, or a clear 401, 403, or 404.",
        consumes: "the bound credential and the tampered object URL",
        produces: "cross-object response or an authorization decision",
        dependsOn: [1],
      }),
    ],
    success: "The tampered object URL returns different data or an explicit authorization decision.",
    why: "An IDOR observation and a credential source are both present, so replay can continue with object swapping.",
  });
}

function cleartextLead({ findings, urls, signal }) {
  if (!signal) return null;
  const httpUrl = urls.find((url) => url.startsWith("http://"));
  if (!httpUrl) return null;
  const finding = findings.find((item) => /cleartext|HTTP traffic/i.test(findingBlob(item)));
  return leadPath({
    id: "AP-L00",
    title: "Test whether captured auth travels over the cleartext endpoint",
    goal: "Request the known cleartext endpoint, then repeat it with a bound Authorization credential.",
    impact: "A credential captured elsewhere can be observed on a cleartext request the app already references.",
    severity: "medium",
    requiredFacts: [
      finding?.id ? `finding:${finding.id}` : null,
      endpointFact(httpUrl),
      signal.kind === "vault" && signal.id ? `credential:${signal.id}` : null,
    ],
    steps: [
      leadStep("http", httpUrl, "Request the cleartext endpoint and record status, headers, and body.", {
        expected: "An HTTP response from the known cleartext endpoint.",
        consumes: "the cleartext endpoint from the APK or scan",
        produces: "the cleartext response",
      }),
      leadStep("api-replay", httpUrl, "Replay the same cleartext request with the Authorization credential bound from the vault or runtime capture.", {
        expected: "An authenticated response or a clear rejection on the same host.",
        consumes: "the bound credential and the cleartext response",
        produces: "authenticated cleartext response",
        dependsOn: [1],
      }),
    ],
    success: "The same known HTTP endpoint is requested with and without the bound credential.",
    why: "Cleartext transport and a credential source are both facts in this review.",
  });
}

function sqlLead({ findings, urls }) {
  const finding = findings.find((item) => /\bsql injection\b|\bsqli\b|provider sql/i.test(findingBlob(item)));
  if (!finding) return null;
  const dumps = [
    ...(Array.isArray(finding.data_dumps) ? finding.data_dumps : []),
    ...(Array.isArray(finding.dynamic_validation?.data_dumps) ? finding.dynamic_validation.data_dumps : []),
  ].filter((dump) => dump?.command);
  const apiUrl = urls.find((url) => url.startsWith("https://") || url.startsWith("http://"));
  if (!dumps.length || !apiUrl) return null;
  const command = String(dumps[0].command);
  if (!/^adb\s+/i.test(command)) return null;
  return leadPath({
    id: "AP-L00",
    title: "Test whether provider dump identifiers reach the API",
    goal: "Re-run the confirmed provider extraction, then call a known API with the harvested object identifier.",
    impact: "Identifiers or tokens dumped from the provider can be sent to an API the app already references.",
    severity: "critical",
    requiredFacts: [`finding:${finding.id}`, endpointFact(apiUrl)],
    steps: [
      leadStep("adb", "package", command, {
        expected: "Extracted provider rows.",
        consumes: "the confirmed provider query",
        produces: "row identifiers from the provider dump",
      }),
      leadStep("api-replay", apiUrl, "Replay the known API request using an object identifier harvested from the provider dump.", {
        expected: "An API response for the harvested identifier, or a clear rejection.",
        consumes: "the object identifier from the previous step",
        produces: "API access decided for the dumped identifier",
        dependsOn: [1],
      }),
    ],
    success: "The provider dump yields an identifier and the known API is called with it.",
    why: `Finding ${finding.id} already extracted rows, and ${apiUrl} is a known application endpoint.`,
  });
}

function assignIds(leads) {
  return leads.map((lead, index) => ({ ...lead, id: `AP-L${String(index + 1).padStart(2, "0")}` }));
}

export function composeAttackLeads({ document = null, context = null, review = null, graph = null } = {}) {
  const findings = findingsOf(document);
  const packageName = packageNameOf({ graph, review, context });
  const urls = knownUrls({ graph, document, review });
  const signal = credentialSignal(context, review, findings);
  const leads = [];
  pushLead(leads, debuggableLead({ findings, packageName, urls, signal, review }));
  pushLead(leads, exportedLead({ findings, context, review, packageName }));
  pushLead(leads, idorLead({ findings, review, urls, signal }));
  pushLead(leads, cleartextLead({ findings, urls, signal }));
  pushLead(leads, sqlLead({ findings, urls }));
  return assignIds(leads);
}

export function composedSupersedes(composed, chain) {
  if (!Array.isArray(composed) || !composed.length || !chain) return false;
  const facts = (chain.required_facts || []).filter((fact) => /^(finding|endpoint|component|deeplink):/.test(String(fact)));
  if (!facts.length) return false;
  const shares = composed.some((item) => facts.some((fact) => (item.required_facts || []).includes(fact)) && (item.steps || []).some((step) => step.kind === "api-replay" || step.kind === "http"));
  if (!shares) return false;
  if (chain.origin === "verified" && /debuggable|private storage|shared preferences/i.test(String(chain.title || ""))) return true;
  if (chain.origin !== "deterministic") return false;
  if ((chain.steps || []).some((step) => step.kind === "api-replay")) return false;
  return true;
}

function scanCredentialValue(review) {
  for (const module of scanModules(review)) {
    const base = moduleBase(module);
    if (!["auth_token", "storage", "storage_deep", "api_calls"].includes(base)) continue;
    for (const observation of Array.isArray(module?.observations) ? module.observations : []) {
      if (observation?.type !== "auth.token") continue;
      const value = clean(observation.value, 500);
      if (!value || value.length < 6 || /[\s<>]/.test(value)) continue;
      return {
        value,
        ref: { source: "scan", module: base, kind: "token", label: clean(observation.key || observation.name || "token", 80) },
      };
    }
  }
  return null;
}

function rememberCredential(session, value) {
  const text = clean(value, 500);
  if (!text || text.length < 6 || /[\s<>]/.test(text)) return false;
  if (!session) return false;
  if (!Array.isArray(session.credentials)) session.credentials = [];
  const raw = text.replace(/^Bearer\s+/i, "");
  const bearer = /^Bearer\s+/i.test(text) ? text : `Bearer ${raw}`;
  if (!session.credentials.includes(raw)) session.credentials.push(raw);
  session.authorization = bearer;
  session.credentials = session.credentials.slice(0, 12);
  return true;
}

async function resolveVaultValue(match, resolveVault) {
  if (typeof resolveVault === "function") return clean(await resolveVault(match), 500);
  try {
    const { revealVaultEntry } = await import("../vault.js");
    const revealed = revealVaultEntry(match.id);
    if (!revealed || revealed.artifact) return "";
    return clean(revealed.value, 500);
  } catch {
    return "";
  }
}

export async function applyCredentialBinding({ step, context = null, review = null, session = null, graph = null, resolveVault = null } = {}) {
  const text = `${step?.action || ""} ${step?.consumes || ""} ${step?.expected_evidence || ""} ${step?.target || ""}`;
  if (!/authorization|bearer|token|credential|session|cookie/i.test(text)) {
    return { applied: false, status: "not_required" };
  }
  if (session?.authorization || (Array.isArray(session?.credentials) && session.credentials.length)) {
    return { applied: true, source: "session", ref: { source: "session" } };
  }
  const scan = scanCredentialValue(review);
  if (scan && rememberCredential(session, scan.value)) {
    return { applied: true, source: "scan", ref: scan.ref };
  }
  const packageName = packageNameOf({ graph, review, context });
  const match = matchVaultEntry(entriesForCredentialBinding(context, await liveVaultEntries(review)), { step, packageName });
  if (!match) return { applied: false, reason: "No vault or runtime credential matches this step." };
  const value = await resolveVaultValue(match, resolveVault);
  if (!value || !rememberCredential(session, value)) {
    return { applied: false, reason: "A vault credential matched but could not be read for this step." };
  }
  return {
    applied: true,
    source: "vault",
    ref: { source: "vault", id: match.id, kind: match.kind, label: match.label },
  };
}

function safeHarvestUrl(value, hosts) {
  const url = publicUrl(value);
  if (!url) return "";
  if (hosts && !hosts.has(hostOf(url))) return "";
  return url;
}

export function harvestStepProduces(steps = [], { hosts = null } = {}) {
  const urls = [];
  const objectIds = [];
  const authorities = [];
  const credentialSteps = [];
  const objectSteps = [];
  for (const [index, step] of (Array.isArray(steps) ? steps : []).entries()) {
    if (step?.status !== "succeeded") continue;
    const produced = `${step.produces || ""} ${step.action || ""}`;
    const output = `${step.output || ""}\n${step.excerpt || ""}`;
    if (/credential|token|authorization|bearer|session/i.test(produced) || /<string\s+name="[^"]*(?:token|secret|auth|session|credential)[^"]*"/i.test(output) || /Authorization:\s*Bearer\s+\S+/i.test(output)) {
      credentialSteps.push(index + 1);
    }
    for (const match of output.matchAll(/https?:\/\/[^\s'"<>]+/g)) {
      const url = safeHarvestUrl(match[0], hosts);
      if (url && !urls.includes(url)) urls.push(url);
    }
    for (const match of output.matchAll(/content:\/\/([A-Za-z0-9._-]+)/g)) {
      if (!authorities.includes(match[1])) authorities.push(match[1]);
    }
    for (const match of output.matchAll(/\b(owner|user_id|account_id|note_id|object_id|id)[=:]["']?([A-Za-z0-9._-]{1,64})/gi)) {
      if (/^(?:uid|gid|pid)$/i.test(match[1])) continue;
      if (/^eyJ/.test(match[2])) continue;
      if (!objectIds.includes(match[2])) objectIds.push(match[2]);
      if (!objectSteps.includes(index + 1)) objectSteps.push(index + 1);
    }
  }
  return {
    credential_captured: credentialSteps.length > 0,
    credential_steps: credentialSteps.slice(0, 8),
    urls: urls.slice(0, 8),
    object_ids: objectIds.slice(0, 8),
    object_steps: objectSteps.slice(0, 8),
    authorities: authorities.slice(0, 8),
  };
}

function swapObjectId(url, objectId) {
  const base = publicUrl(url);
  const id = clean(objectId, 64);
  if (!base || !id || !/^[A-Za-z0-9._-]{1,64}$/.test(id) || /^eyJ/.test(id)) return "";
  try {
    const parsed = new URL(base);
    const parts = parsed.pathname.split("/");
    for (let index = parts.length - 1; index >= 0; index -= 1) {
      if (!parts[index]) continue;
      if (!/^\d+$/.test(parts[index]) && !/^[0-9a-f-]{8,}$/i.test(parts[index])) return "";
      parts[index] = encodeURIComponent(id);
      parsed.pathname = parts.join("/");
      const next = parsed.toString();
      return hostOf(next) === hostOf(base) ? next : "";
    }
  } catch {
    return "";
  }
  return "";
}

function nextExpandedId(existing) {
  const used = new Set((existing || []).map((item) => item?.id));
  for (let index = 1; index < 100; index += 1) {
    const id = `AP-E${String(index).padStart(2, "0")}`;
    if (!used.has(id)) return id;
  }
  return "";
}

export function proposeExpandedPaths({ parent = null, harvest = null, document = null, context = null, review = null, graph = null, existingPaths = [] } = {}) {
  const depth = Number(parent?.expansion_depth) || 0;
  if (!parent?.id || !harvest || depth >= MAX_EXPANSION_DEPTH) return [];
  if ((existingPaths || []).length >= MAX_TOTAL_PATHS) return [];
  const hosts = knownHosts({ graph, document, review });
  const packageName = packageNameOf({ graph, review, context });
  const producedStep = (parent.steps || []).find((step, index) => (
    harvest.credential_steps?.includes(index + 1) && step?.kind === "adb" && /^adb\s+/i.test(String(step.action || ""))
  ));
  const urls = [
    ...knownUrls({ graph, document, review }),
    ...(harvest.urls || []).filter((url) => hosts.has(hostOf(url))),
  ];
  const apiUrl = urls.find((url) => /^https?:\/\//i.test(url));
  const leads = [];
  if (harvest.credential_captured && producedStep && apiUrl && packageName) {
    leads.push(leadPath({
      id: nextExpandedId([...(existingPaths || []), ...leads]),
      title: `Continue ${parent.id} with the captured credential`,
      goal: "Repeat the credential-producing step and replay a known API with what it captures.",
      impact: "Credential material captured by the parent path is reused against a known API.",
      requiredFacts: [...(parent.required_facts || []), endpointFact(apiUrl)],
      origin: "expanded",
      parentPathId: parent.id,
      expansionDepth: depth + 1,
      derivedFromSteps: harvest.credential_steps || [],
      steps: [
        leadStep("adb", packageName, producedStep.action, {
          expected: "Authentication material from the parent path's producing step.",
          consumes: `the same foothold as ${parent.id}`,
          produces: "authentication material for the next request",
        }),
        leadStep("api-replay", apiUrl, "Replay the known API request with the Authorization credential harvested from the previous step.", {
          expected: "An authenticated response or a clear rejection.",
          consumes: "authentication material from the previous step",
          produces: "authenticated API response",
          dependsOn: [1],
        }),
      ],
      success: "The follow-up replays a known API with material captured in this run.",
      why: `Expanded from ${parent.id} after a step captured credential material.`,
    }));
  }
  const objectId = (harvest.object_ids || []).find((id) => id && id.length <= 64);
  const objectUrl = apiUrl ? swapObjectId(apiUrl, objectId) : "";
  if (objectId && objectUrl && apiUrl && objectUrl !== apiUrl) {
    leads.push(leadPath({
      id: nextExpandedId([...(existingPaths || []), ...leads]),
      title: `Continue ${parent.id} against harvested object ${objectId}`,
      goal: "Call the known API for the original object and for the identifier harvested from the parent path.",
      impact: "An identifier harvested by the parent path is tested against a known API.",
      requiredFacts: [...(parent.required_facts || []), endpointFact(apiUrl), endpointFact(objectUrl)],
      origin: "expanded",
      parentPathId: parent.id,
      expansionDepth: depth + 1,
      derivedFromSteps: harvest.object_steps || [],
      steps: [
        leadStep("http", apiUrl, "Request the known API object and record the response.", {
          expected: "A response from the known API.",
          consumes: "the known API URL",
          produces: "the baseline object response",
        }),
        leadStep("http", objectUrl, "Request the same API with the harvested object identifier.", {
          expected: "A different object response or a clear rejection.",
          consumes: `object identifier ${objectId} from the parent path`,
          produces: "access decision for the harvested identifier",
          dependsOn: [1],
        }),
      ],
      success: "The harvested identifier is requested on a host this review already knows.",
      why: `Expanded from ${parent.id} using a harvested object identifier.`,
    }));
  }
  const room = MAX_TOTAL_PATHS - (existingPaths || []).length;
  return leads.filter((item) => item?.id && item.steps.length >= 2).slice(0, Math.min(2, room));
}
