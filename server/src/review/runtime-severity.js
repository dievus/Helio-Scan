import { binderProbeReturnedData } from "../dynamic/binder-reply.js";

// Runtime confirmations are stronger evidence than static QA heuristics.
// When a helper APK or dynamic probe demonstrates a real consequence (private
// file read, unauthenticated state change, SQL data return, Binder key
// disclosure, command execution), the finding severity must reflect that
// demonstrated impact instead of remaining at a static/QA-capped level.

const RANK = { informational: 0, info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function rank(value) {
  return RANK[String(value || "").toLowerCase()] || 0;
}

function findingText(finding) {
  return [
    finding?.title,
    finding?.impact,
    finding?.background,
    finding?.description,
    finding?.recommendation,
    ...(Array.isArray(finding?.evidence) ? finding.evidence.slice(0, 4).map((item) => `${item?.claim || ""} ${item?.excerpt || ""}`) : []),
  ].filter(Boolean).join("\n");
}

function commandText(validation) {
  const commands = Array.isArray(validation?.commands) ? validation.commands : [];
  return commands
    .map((command) => [
      Array.isArray(command?.argv) ? command.argv.join(" ") : String(command?.command || ""),
      command?.stdout || "",
      command?.stderr || "",
    ].join("\n"))
    .join("\n");
}

function addProbe(records, value, context = {}) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const inner = value.probe && typeof value.probe === "object" && !Array.isArray(value.probe) ? value.probe : value;
  const spec = inner.helper_spec || value.helper_spec || context.helper_spec || null;
  records.push({
    ...inner,
    operation: inner.operation || value.operation || context.operation || null,
    component: inner.component || value.component || context.component || null,
    helper_spec: spec,
  });
}

function probeRecords(validation) {
  const records = [];
  if (!validation || typeof validation !== "object") return records;
  if (validation.probe) addProbe(records, validation.probe, validation);
  for (const observation of Array.isArray(validation.observations) ? validation.observations : []) {
    addProbe(records, observation, validation);
    if (observation?.probe) addProbe(records, observation.probe, { ...validation, operation: observation.operation, component: observation.component });
  }
  for (const source of [validation.exfil, validation.helper_exfil]) {
    if (!source || typeof source !== "object") continue;
    const body = source.body && typeof source.body === "object" ? source.body : source;
    if (body?.probe) addProbe(records, body.probe, { ...validation, operation: body.operation || validation.operation });
    else addProbe(records, body, validation);
  }
  return records;
}

function pageRecords(validation) {
  const pages = [];
  const add = (value) => {
    if (value && typeof value === "object" && !Array.isArray(value) && (
      value.bridge_present !== undefined
      || Array.isArray(value.files)
      || Array.isArray(value.methods)
      || typeof value.token === "string"
    )) pages.push(value);
  };
  add(validation?.attacker_page?.result);
  for (const source of [validation?.exfil, validation?.helper_exfil]) {
    if (source && typeof source === "object") add(source.body);
  }
  for (const observation of Array.isArray(validation?.observations) ? validation.observations : []) {
    add(observation?.attacker_page?.result);
    if (observation?.exfil) add(observation.exfil.body);
  }
  return pages;
}

function readableFiles(page) {
  return (Array.isArray(page?.files) ? page.files : []).filter((file) => (
    file
    && typeof file.content === "string"
    && file.content.trim().length > 0
    && !/^error:/i.test(file.content.trim())
  ));
}

export function runtimeImpactProfile(finding, validation) {
  if (!finding || !validation || String(validation.status || "").toLowerCase() !== "confirmed") return null;
  const text = findingText(finding);
  const reason = String(validation.reason || "");
  const commands = commandText(validation);
  let best = null;
  const consider = (severity, effect, basis) => {
    if (!severity || rank(severity) === 0) return;
    if (!best || rank(severity) > rank(best.severity)) {
      best = { severity, effect, basis };
    }
  };

  for (const page of pageRecords(validation)) {
    const files = readableFiles(page);
    const token = typeof page.token === "string" ? page.token.trim() : "";
    if (files.length || token) {
      consider(
        "critical",
        "credential_and_file_exposure",
        files.length
          ? `Another app read ${files.length} app-private file${files.length === 1 ? "" : "s"}${token ? " and a stored token" : ""} through the exported component; the helper exfiltrated the data to HelioScan.`
          : "Another app read a stored token through the exported component; the helper exfiltrated the data to HelioScan.",
      );
    }
  }

  for (const probe of probeRecords(validation)) {
    const operation = String(probe.operation || probe.helper_spec?.operation || "").toLowerCase();
    const excerpt = String(probe.excerpt || "");
    if (operation === "query_provider") {
      const rows = Number(probe.rows) || 0;
      if (rows > 0) {
        const sqlInjection = /sql injection|\bsqli\b|raw sql|concatenat|caller-controlled selection|selection\b/i.test(text)
          && /provider|query|selection|sql|content:\/\//i.test(text);
        consider(
          sqlInjection ? "critical" : "high",
          sqlInjection ? "unauthenticated_data_return" : "provider_data_exposure",
          sqlInjection
            ? `Another app injected selection input into the exported provider and received ${rows} row${rows === 1 ? "" : "s"} of application data.`
            : `Another app queried the exported provider and received ${rows} row${rows === 1 ? "" : "s"} of application data.`,
        );
      }
    } else if (operation === "open_provider_file") {
      if (probe.read === true || (probe.not_found === false && probe.content)) {
        consider(
          "critical",
          "arbitrary_file_read",
          "Another app read a file through the exported provider.",
        );
      }
    } else if (operation === "call_provider") {
      const called = probe.called !== false;
      const ok = probe.ok !== false;
      if (called && ok) {
        const method = String(probe.method || probe.helper_spec?.action || "").trim();
        const result = probe.result && typeof probe.result === "object" ? probe.result : {};
        const stateChange = /withdraw|transfer|update|delete|insert|set|write|pay|deposit|credit|debit|reset|remove|modify|consume|redeem/i.test(method)
          || /withdraw|balance.*(?:reduced|updated|changed)|state.change/i.test(text);
        const resultBits = [
          result.owner ? `owner=${result.owner}` : "",
          result.balance != null ? `balance=${result.balance}` : "",
          result.flag ? "challenge flag returned" : "",
        ].filter(Boolean).join(", ");
        if (stateChange) {
          consider(
            "critical",
            "unauthenticated_state_change",
            `Another app invoked exported provider${method ? ` method ${method}` : ""} without authentication${resultBits ? ` (${resultBits})` : ""} and changed application state.`,
          );
        } else {
          consider(
            "high",
            "privileged_provider_call",
            `Another app invoked an exported provider method${method ? ` (${method})` : ""}${resultBits ? ` and received ${resultBits}` : ""}.`,
          );
        }
      }
    } else if (operation === "probe_service" || operation === "bind_service") {
      if (binderProbeReturnedData(probe)) {
        consider(
          "high",
          "credential_exposure",
          "Another app bound to the exported service and a Binder transaction returned application data/credentials to the helper.",
        );
      }
    } else if (operation === "start_activity") {
      const output = `${excerpt}\n${commands}\n${reason}`;
      if (/uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(output)
        && /command injection|os command|shell command|command execution/i.test(text)) {
        consider(
          "critical",
          "command_injection",
          "Another app launched the exported activity with crafted input and the app executed a shell command (uid/gid output observed).",
        );
      }
    }
  }

  const allRuntimeText = `${reason}\n${commands}\n${JSON.stringify(validation.exfil || "")}\n${JSON.stringify(validation.observations || "")}`;
  if (/with the captured credential/i.test(reason) && /without it/i.test(reason)) {
    consider("critical", "credential_reuse", "The captured credential replayed successfully outside the app.");
  }
  if (/app-private file|arbitrary local file|readFile\(\) returned|readFile returned|returned \d+ app-private file/i.test(allRuntimeText)
    && /file read|readFile|local file|arbitrary.*file|private path/i.test(text)) {
    consider("critical", "arbitrary_file_read", "The runtime proof read one or more app-private files through the exported component.");
  }
  if (/(?:command injection|os command|shell command|command execution)/i.test(text) && /uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(allRuntimeText)) {
    consider("critical", "command_injection", "The runtime probe executed an injected command inside the target app (uid/gid output observed).");
  }

  // An effect-based adjudication from the artifact is still valid when the
  // runtime probe confirms the same operation.
  const adjudication = finding.severity_adjudication;
  if (adjudication?.severity) {
    consider(
      adjudication.severity,
      adjudication.effect || "adjudicated_effect",
      adjudication.basis || "The effect-based severity adjudication is confirmed by runtime evidence.",
    );
  }
  if (finding.severity_class) {
    consider(
      finding.severity_class,
      "class_demonstrated",
      `Runtime confirmation supports the ${finding.severity_class} issue class.`,
    );
  }
  return best;
}

/**
 * Applies a confirmed runtime result to a finding: upgrades severity to the
 * demonstrated impact, clears stale static-QA downgrades/flags, and marks the
 * impact as demonstrated. It never lowers severity on confirmation.
 */
export function applyRuntimeConfirmation(finding, validation, { at = new Date().toISOString() } = {}) {
  if (!finding || typeof finding !== "object" || finding.false_positive) return { changed: false, severity: finding?.severity || null };
  if (!validation || String(validation.status || "").toLowerCase() !== "confirmed") {
    return { changed: false, severity: finding.severity || null };
  }
  const profile = runtimeImpactProfile(finding, validation);
  const previous = String(finding.severity || "medium").toLowerCase();
  let changed = false;
  let next = previous;

  if (profile && rank(profile.severity) > rank(previous)) {
    next = profile.severity;
    const existing = finding.severity_adjudication;
    if (existing && String(existing.severity || "").toLowerCase() === profile.severity) {
      finding.severity_adjudication = {
        ...existing,
        source: existing.source || "runtime",
        runtime_confirmed_at: at,
      };
    } else {
      finding.severity_adjudication = {
        previous,
        severity: profile.severity,
        effect: profile.effect,
        basis: profile.basis,
        source: "runtime",
        at,
      };
    }
    finding.severity_adjudicated = true;
    finding.severity = profile.severity;
    const original = String(finding.severity_original || "").toLowerCase();
    if (original && rank(original) < rank(profile.severity)) finding.severity_original = profile.severity;
    finding.severity_capped = false;
    delete finding.severity_capped_reason;
    changed = true;
  }

  if (profile && rank(profile.severity) >= 2) {
    finding.impact_status = "demonstrated";
    finding.impact_evidence = "runtime";
    finding.impact_reason = `Runtime confirmation demonstrated the impact: ${profile.basis}`;
    finding.severity_capped = false;
    delete finding.severity_capped_reason;
    changed = true;
  }

  if (Array.isArray(finding.qa_flags) && finding.qa_flags.length) {
    delete finding.qa_flags;
    delete finding.qa_reason;
    changed = true;
  }
  if (finding.qa && typeof finding.qa === "object" && (
    finding.qa.status !== finding.status
    || finding.qa.severity !== finding.severity
    || (Array.isArray(finding.qa.flags) && finding.qa.flags.length)
  )) {
    finding.qa = {
      ...finding.qa,
      status: finding.status || "confirmed",
      severity: finding.severity,
      flags: [],
      reason: "Runtime confirmation supersedes static QA flags.",
      checked_at: at,
    };
    changed = true;
  }
  if (finding.status === "confirmed" && finding.requires_validation) {
    finding.requires_validation = false;
    changed = true;
  }
  if (finding.dynamic_validation && typeof finding.dynamic_validation === "object" && finding.dynamic_validation.status === "confirmed") {
    finding.dynamic_validation.severity = finding.severity;
  }
  if (finding.android_scan_validation && typeof finding.android_scan_validation === "object" && finding.android_scan_validation.status === "confirmed") {
    finding.android_scan_validation.severity = finding.severity;
  }
  return { changed, previous, severity: finding.severity, profile };
}
