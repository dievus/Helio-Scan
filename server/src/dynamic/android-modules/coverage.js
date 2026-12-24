/**
 * Android module coverage classification.
 *
 * A module status is not a security verdict. "not_reproduced" is only valid
 * when the module actually exercised the target path. This module separates:
 *   confirmed        — the module observed the vulnerable behavior
 *   tested_negative  — the path ran and the expected evidence was absent
 *   not_exercised    — the path never ran
 *   blocked          — an environment/precondition failure prevented the run
 *   not_applicable   — the module does not apply to this package
 *   informational    — inventory/recon only
 */

import { moduleContract } from "./contract.js";

export function androidModuleCoverage(module = {}) {
  const contract = moduleContract(module.id, module);
  const kind = String(module.kind || contract.kind || "");
  const status = String(module.status || "");
  const commands = Array.isArray(module.commands) ? module.commands : [];
  const observations = Array.isArray(module.observations) ? module.observations : [];
  const dataDumps = Array.isArray(module.data_dumps) ? module.data_dumps : [];
  const executed = commands.filter((command) => command?.exit_code !== null && command?.exit_code !== undefined);
  const text = commands.map((command) => `${command?.stdout || ""}\n${command?.stderr || ""}`).join("\n");
  const signals = observations.filter((observation) => observation && observation.signal !== false);
  const reason = String(module.reason || "");

  // Inventory and recon modules never produce a security verdict, even when
  // their internal status is "confirmed". A framework probe confirming that it
  // found 315 loaded modules is not a confirmed vulnerability.
  if (contract.coverage === "inventory" || contract.coverage === "recon") {
    return { status: "informational", exercised: false, adapter: primaryAdapter(contract), reason: "Inventory or recon module; it does not produce a security verdict." };
  }
  if (status === "confirmed") {
    return { status: "confirmed", exercised: true, adapter: primaryAdapter(contract), reason: "Confirmed by module output." };
  }
  if (status === "completed") {
    return { status: "informational", exercised: false, adapter: primaryAdapter(contract), reason: "Module completed without a security verdict." };
  }
  if (status === "skipped") {
    return { status: "not_applicable", exercised: false, adapter: primaryAdapter(contract), reason: reason || "Module was skipped." };
  }
  if (status === "failed") {
    return { status: "blocked", exercised: false, adapter: primaryAdapter(contract), reason: reason || "Module failed before exercising the target." };
  }

  let exercised = false;
  let why = "The module did not reach the target path.";
  switch (kind) {
    case "network": {
      const exchanges = Array.isArray(module.exchanges) ? module.exchanges : [];
      exercised = exchanges.length > 0 || signals.some((item) => /proxy\.request|request|exchange|traffic/i.test(`${item.type || ""} ${item.kind || ""}`));
      why = exercised ? "Traffic was captured." : "No HTTP/TLS traffic was captured.";
      break;
    }
    case "frida": {
      const runtimeSignals = signals.filter((item) => !/(?:\.ready|\.available|\.error|\.settingsClass|\.settingsHooked|\.settingsDeclared|\.connectionClass|\.connectionError|initialized|loaded)$/i.test(String(item.type || "")) && String(item.type || "") !== "runtime.ready");
      exercised = runtimeSignals.length > 0;
      if (module.id === "ssl_pinning") {
        exercised = runtimeSignals.some((item) => /^(?:tls|ssl|native)\./i.test(String(item.type || "")));
        why = exercised ? "A TLS/certificate-pinning hook fired." : "No TLS or pinning hook fired.";
      } else {
        why = exercised ? "The hook script produced runtime events." : "The hook script loaded but did not observe the target API.";
      }
      break;
    }
    case "commands":
    case "injection": {
      if (module.id === "components" || module.id === "deep_links" || module.id === "injection") {
        exercised = executed.length > 0 && !/no matching commands|not applicable/i.test(reason);
      } else if (module.id === "storage" || module.id === "storage_deep") {
        exercised = dataDumps.length > 0 || /ACCESS=(?:direct|run-as)|uid=0\(root\)|^total\s+\d+/im.test(text) || /succeeded/i.test(reason);
      } else if (module.id === "backup") {
        exercised = commands.some((command) => Number(command?.file_bytes) > 0) || /produced.*backup|archive/i.test(text);
      } else {
        exercised = executed.length > 0;
      }
      why = exercised ? "The commands executed against the target." : "The commands did not exercise the target.";
      break;
    }
    case "monkey": {
      exercised = executed.length > 0 && /events|monkey|crash|anr/i.test(`${text}\n${reason}`);
      why = exercised ? "Monkey events ran." : "The app was not exercised.";
      break;
    }
    case "login": {
      exercised = status === "confirmed" || /login|authenticated|session/i.test(text);
      why = exercised ? "The login flow ran." : "No credentialed session was established.";
      break;
    }
    default:
      return { status: "informational", exercised: false, adapter: primaryAdapter(contract), reason: "Inventory or recon module." };
  }

  if (exercised && status === "not_reproduced") {
    return { status: "tested_negative", exercised: true, adapter: primaryAdapter(contract), reason: why };
  }
  if (exercised) return { status: "inconclusive", exercised: true, adapter: primaryAdapter(contract), reason: why };
  return { status: "not_exercised", exercised: false, adapter: primaryAdapter(contract), reason: why };
}

export function primaryAdapter(contract = {}) {
  const adapters = Array.isArray(contract.adapters) ? contract.adapters : [];
  return adapters[0] || "android";
}

export function coverageSummary(modules = []) {
  const counts = {};
  for (const module of Array.isArray(modules) ? modules : []) {
    const state = module?.coverage?.status || "not_exercised";
    counts[state] = (counts[state] || 0) + 1;
  }
  return counts;
}
