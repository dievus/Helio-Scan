import { binderRejectedCount, binderReplyReturnedData } from "./binder-reply.js";

// Turn helper/dynamic-verification evidence into the actual data that was
// exfiltrated to HelioScan instead of showing only the callback envelope.

function readableBinderReply(raw) {
  const text = String(raw || "");
  const compact = text.replace(/\./g, "").trim();
  return compact.length >= 3 && /^[\x20-\x7E]+$/.test(compact) ? compact : text;
}

function probeLines(probe, operation = "") {
  const lines = [];
  if (!probe || typeof probe !== "object") return lines;
  if ((operation === "mission" || probe.operation === "mission") && Array.isArray(probe.steps)) {
    for (const step of probe.steps) {
      const result = step?.result && typeof step.result === "object" ? step.result : {};
      const op = String(step?.operation || "probe");
      const nested = probeLines(result, op);
      lines.push(...nested.map((line) => `Step ${step?.index || "?"} · ${line}`));
    }
    return lines;
  }
  if (operation === "query_provider" || Number.isFinite(Number(probe.rows))) {
    const rows = Number(probe.rows) || 0;
    const columns = Array.isArray(probe.columns) && probe.columns.length ? ` columns=${probe.columns.join(",")}` : "";
    lines.push(`Provider rows=${rows}${columns}`);
    if (probe.values && typeof probe.values === "object" && Object.keys(probe.values).length) {
      lines.push(JSON.stringify(probe.values, null, 2));
    } else if (probe.excerpt) {
      lines.push(String(probe.excerpt).slice(0, 2400));
    }
    return lines;
  }
  if (operation === "call_provider") {
    const method = probe.method ? `call(${probe.method})` : "provider call";
    lines.push(`${method} ok=${probe.ok ?? probe.called ?? true}`);
    if (probe.result && typeof probe.result === "object") lines.push(JSON.stringify(probe.result, null, 2));
    else if (probe.excerpt) lines.push(String(probe.excerpt).slice(0, 2400));
    return lines;
  }
  if (operation === "open_provider_file") {
    lines.push(`opened=${probe.opened ?? probe.read ?? true}`);
    if (probe.excerpt) lines.push(String(probe.excerpt).slice(0, 2400));
    return lines;
  }
  if (operation === "probe_service" || operation === "bind_service") {
    const returned = (Array.isArray(probe.transactions) ? probe.transactions : []).filter(binderReplyReturnedData);
    for (const item of returned.slice(0, 8)) {
      lines.push(`Binder transaction code=${item.code}: ${readableBinderReply(item.reply_excerpt)}`);
    }
    if (!lines.length && probe.bound === true) {
      const rejected = binderRejectedCount(probe);
      lines.push(`Service bound; ${rejected ? `${rejected} malformed Binder transaction${rejected === 1 ? " was" : "s were"} rejected with framework exceptions; ` : ""}no application data was returned.`);
    }
    return lines;
  }
  if (probe.excerpt && typeof probe.excerpt === "string") lines.push(probe.excerpt.slice(0, 2400));
  return lines;
}

function commandOutputLines(commands = []) {
  const lines = [];
  for (const command of Array.isArray(commands) ? commands : []) {
    const argv = Array.isArray(command?.argv) ? command.argv.map(String) : [];
    const stdout = String(command?.stdout || "").trim();
    if (!stdout) continue;
    const joined = argv.join(" ");
    const isInstall = argv[0] === "install" || /^Performing Streamed Install/i.test(stdout) || /^Success\s*$/i.test(stdout);
    const isLaunch = /\bam\s+start\b/i.test(joined) && /^(Starting: Intent|Status: ok)/i.test(stdout) && !/Relevant output:|uid=\d+\(|FLAG\{/i.test(stdout);
    if (isInstall || isLaunch) continue;
    const isUiOrObserve = /\binput\s+tap\b|\buiautomator\b|helper-observe-ui/i.test(joined)
      || /Relevant output:|uid=\d+\(|gid=\d+\(|FLAG\{|scope=|text="/i.test(stdout);
    if (isUiOrObserve) lines.push(stdout.slice(0, 4000));
  }
  return lines;
}

export function exfilCaptureKind(result = {}) {
  if (result.capture_kind === "target_data" || result.capture_kind === "ui_output" || result.capture_kind === "probe_status") {
    return result.capture_kind;
  }
  if (result.captured_app_data) return "target_data";
  const page = result.attacker_page?.result;
  if (result.exfil?.via === "attacker_page_webview" || (page && (
    (typeof page.token === "string" && page.token.trim())
    || (Array.isArray(page.files) && page.files.some((file) => file?.content))
  ))) return "target_data";
  const exfil = result.exfil?.body ?? result.exfil ?? result.helper_exfil?.body ?? null;
  const probe = exfil?.probe ?? result.observations?.[0]?.probe ?? null;
  const operation = String(exfil?.operation || probe?.operation || result.operation || result.helper_spec?.operation || "");
  if (probe && operation === "query_provider" && Number(probe.rows) > 0) return "target_data";
  if (probe && operation === "open_provider_file" && (probe.read === true || probe.opened === true)) return "target_data";
  if (probe && operation === "call_provider" && probe.called === true && probe.ok !== false) return "target_data";
  if (probe && (operation === "probe_service" || operation === "bind_service")
    && Array.isArray(probe.transactions)
    && probe.transactions.some(binderReplyReturnedData)) return "target_data";
  if (probe && operation === "mission" && Array.isArray(probe.steps)
    && probe.steps.some((step) => ["query_provider", "open_provider_file", "call_provider"].includes(step?.operation)
      || (step?.operation === "probe_service" && Array.isArray(step?.result?.transactions)
        && step.result.transactions.some(binderReplyReturnedData)))) return "target_data";
  if (result.effect?.type === "ui_output" || result.observations?.some((item) => item?.effect?.type === "ui_output")) return "ui_output";
  return "probe_status";
}

export function exfilPanelLabel(result = {}) {
  const kind = exfilCaptureKind(result);
  if (kind === "target_data") return "Target data returned to HelioScan";
  if (kind === "ui_output") return "Observed UI output received by HelioScan";
  return "Helper callback — probe status only";
}

export function exfilPanelNote(result = {}) {
  const kind = exfilCaptureKind(result);
  if (kind === "target_data") return "";
  if (kind === "ui_output") return "The helper callback delivered UI text observed on the device.";
  return "This callback only confirms the helper probe ran. No data from the target app was returned.";
}

export function formatExfiltratedInfo(result = {}) {
  const exfil = result.exfil?.body ?? result.exfil ?? result.helper_exfil?.body ?? null;
  const lines = [];
  const add = (items) => {
    for (const item of items) {
      const text = String(item || "").trim();
      if (text && !lines.includes(text)) lines.push(text);
    }
  };
  if (exfil) {
    const probe = exfil.probe ?? (exfil.helper_exfil?.body?.probe) ?? exfil.helper_exfil?.body ?? null;
    if (probe) add(probeLines(probe, exfil.operation));
    else if (exfil.result && typeof exfil.result === "object") add([JSON.stringify(exfil.result, null, 2)]);
  }
  for (const observation of Array.isArray(result.observations) ? result.observations : []) {
    if (observation?.probe) add(probeLines(observation.probe, observation.operation));
    if (observation?.effect?.type === "ui_output" && observation.effect.excerpt) add([String(observation.effect.excerpt).slice(0, 2400)]);
  }
  const page = result.attacker_page?.result;
  if (page) {
    if (Array.isArray(page.methods) && page.methods.length) add([`Bridge methods: ${page.methods.join(", ")}`]);
    if (page.token) add([`Bridge token: ${page.token}`]);
    for (const file of Array.isArray(page.files) ? page.files : []) {
      if (file?.content) add([`${file.path}:\n${String(file.content).slice(0, 2400)}`]);
    }
  }
  const effect = result.effect || result.exfil?.effect;
  if (effect?.type === "ui_output" && effect.excerpt) add([String(effect.excerpt).slice(0, 2400)]);
  add(commandOutputLines(result.commands));
  if (lines.length) return lines.join("\n\n").slice(0, 6000);
  if (exfil && Object.keys(exfil).length) return JSON.stringify(exfil, null, 2).slice(0, 6000);
  return "No exfiltrated data was returned.";
}
