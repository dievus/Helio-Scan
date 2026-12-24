import { binderProbeDescriptor, binderReplyReturnedData, isAndroidAutoBinderProbe } from "./binder-reply.js";

const LABELS = { none: "None", informational: "Informational", low: "Low", medium: "Medium", high: "High", critical: "Critical" };

function output(command) {
  return `${command?.stdout || ""}\n${command?.stderr || ""}`.trim();
}

function succeeded(command) {
  if (!command) return false;
  if (/Permission Denial|SecurityException|not allowed|not debuggable|Error:|does not exist|Unknown package/i.test(output(command))) return false;
  return command.exit_code === 0 || command.status === "confirmed" || command.status === "succeeded";
}

function blocked(command) {
  return /Permission Denial|SecurityException|not allowed|not debuggable|Permission denied/i.test(output(command));
}

function sensitive(text) {
  const value = String(text || "");
  // Boolean UI/XML attributes such as password="false" are not credentials.
  // Require a value after the key and ignore flag-like values.
  const pattern = /(?:pwd|password|passwd|secret|token|api[_-]?key|authorization|bearer)\s*[=:]\s*["']?([^\s"'<>]+)/gi;
  const nonSecret = /^(?:true|false|null|undefined|none|n\/a|0|1|yes|no|on|off)$/i;
  for (const match of value.matchAll(pattern)) {
    const candidate = String(match[1] || "").replace(/[,;]+$/, "");
    if (candidate && !nonSecret.test(candidate)) return true;
  }
  return false;
}

function launcherNames(apk) {
  const names = new Set();
  for (const activity of Array.isArray(apk?.components?.activities) ? apk.components.activities : []) {
    const launchable = (Array.isArray(activity?.intent_filters) ? activity.intent_filters : [])
      .some((filter) => (Array.isArray(filter?.categories) ? filter.categories : []).includes("android.intent.category.LAUNCHER"));
    if (launchable && activity?.name) names.add(String(activity.name));
  }
  return names;
}

function isLauncher(name, launchers) {
  const value = String(name || "");
  for (const launcher of launchers) {
    if (launcher === value || launcher.endsWith(`.${value}`) || value.endsWith(`.${launcher.split(".").pop()}`)) return true;
  }
  return /MainActivity|Launcher|Splash|HomeActivity|StartActivity/i.test(value);
}

function componentsImpact(module, apk) {
  const commands = Array.isArray(module?.commands) ? module.commands : [];
  const success = commands.filter(succeeded);
  const denials = commands.filter(blocked);
  const launchers = launcherNames(apk);
  const activities = success.filter((command) => /^component:activity:/.test(String(command.id || "")));
  const services = success.filter((command) => /^component:service:/.test(String(command.id || "")));
  const standardCarAppServices = new Set((Array.isArray(apk?.components?.services) ? apk.components.services : [])
    .filter((service) => service?.exported && (Array.isArray(service.intent_filters) ? service.intent_filters : [])
      .some((filter) => (Array.isArray(filter?.actions) ? filter.actions : []).includes("androidx.car.app.CarAppService")))
    .map((service) => String(service.name || "")));
  const isStandardCarAppServiceName = (name) => {
    const value = String(name || "");
    for (const candidate of standardCarAppServices) {
      if (candidate === value || candidate.endsWith(`.${value}`) || value.endsWith(`.${candidate.split(".").pop()}`)) return true;
    }
    return false;
  };
  const serviceName = (command) => {
    const id = String(command?.id || "");
    return id.includes(":service:") ? id.split(":service:")[1].replace(/^\./, "") : String(command?.label || "");
  };
  const standardServices = services.filter((command) => isStandardCarAppServiceName(serviceName(command)));
  const nonStandardServices = services.filter((command) => !isStandardCarAppServiceName(serviceName(command)));
  const providers = commands.filter((command) => /^component:provider(?:-path|-schema)?:/.test(String(command.id || "")));
  const receivers = success.filter((command) => /^component:receiver:/.test(String(command.id || "")));
  const providerOutput = providers.map(output).join("\n");
  const providerRows = /(?:^|\n)\s*Row:|_id=|CREATE TABLE|sqlite_master/i.test(providerOutput);
  const providerCredentials = sensitive(providerOutput);
  const nonLauncher = activities.filter((command) => {
    const name = String(command.id || "").split(":activity:")[1] || command.label;
    return !isLauncher(name, launchers);
  });

  const commandImpact = {};
  for (const command of commands) {
    const id = String(command.id || "");
    const name = id.split(":").slice(2).join(":").replace(/^\./, "") || command.label;
    if (/^component:activity:/.test(id)) {
      const launcher = isLauncher(name, launchers);
      commandImpact[command.id] = {
        level: launcher ? "none" : "low",
        label: launcher ? "Intended" : "Reachable",
        note: launcher
          ? "This is the app's launcher activity. Opening it is intended behavior and does not cross a privilege boundary."
          : "The exported activity opened from an unprivileged shell. No sensitive data or privileged action was observed in this run.",
      };
    } else if (/^component:service:/.test(id)) {
      const standardCarApp = isStandardCarAppServiceName(serviceName(command));
      commandImpact[command.id] = {
        level: standardCarApp ? "low" : "medium",
        label: standardCarApp ? "Android Auto service" : "IPC reachable",
        note: standardCarApp
          ? "Standard Android Auto CarAppService export. Binding is expected for the car host; no application data or privileged action was demonstrated."
          : "The exported service accepted the call. No returned data or privileged action was observed; its callers still need review.",
      };
    } else if (/^component:provider(?:-path|-schema)?:/.test(id)) {
      const text = output(command);
      const rows = /(?:^|\n)\s*Row:|_id=|CREATE TABLE|sqlite_master/i.test(text);
      const credentials = sensitive(text);
      commandImpact[command.id] = {
        level: credentials ? "critical" : rows ? "high" : blocked(command) ? "none" : "low",
        label: credentials ? "Credential data" : rows ? "Data returned" : blocked(command) ? "Blocked" : "No rows",
        note: credentials
          ? "The provider returned credential-like fields to an unprivileged query."
          : rows
            ? "The provider returned application rows to an unprivileged query."
            : blocked(command)
              ? "The system denied the query; no data was exposed."
              : "The provider did not return rows in this run.",
      };
    } else if (/^component:receiver:/.test(id)) {
      commandImpact[command.id] = {
        level: blocked(command) ? "none" : "low",
        label: blocked(command) ? "Blocked" : "Reachable",
        note: blocked(command)
          ? "The system blocked the broadcast; no effect was observed."
          : "The exported receiver accepted the broadcast. No privileged effect was observed.",
      };
    }
  }

  const helperObservations = (Array.isArray(module?.observations) ? module.observations : [])
    .filter((observation) => observation && String(observation.type || "").startsWith("component.helper"));
  const helperImpacts = [];
  for (const observation of helperObservations) {
    const operation = String(observation.operation || "");
    const component = observation.component?.name || "exported component";
    const componentKind = observation.component?.kind || "component";
    const probe = observation.probe && typeof observation.probe === "object" ? observation.probe : {};
    const effectData = observation.effect && typeof observation.effect === "object" ? observation.effect : null;
    let helperLevel = "low";
    let helperLabel = "Not confirmed";
    let helperSummary = String(observation.reason || "");
    let helperEffect = "None demonstrated";
    if (operation === "query_provider" || operation === "open_provider_file") {
      const rows = Number(probe.rows) || 0;
      const read = probe.read === true;
      const dataPresent = rows > 0 || read || String(observation.exfil?.body?.probe?.rows || "") !== "" && Number(observation.exfil?.body?.probe?.rows) > 0;
      if (dataPresent) {
        const credential = sensitive(JSON.stringify(probe)) || sensitive(JSON.stringify(observation.exfil?.body || {}));
        helperLevel = credential ? "critical" : "high";
        helperLabel = credential ? "Credential data returned" : "Application data returned";
        helperEffect = credential ? "Credential data exposed" : "Application data exposed";
        helperSummary = `The helper APK (different package) queried exported ${componentKind} ${component} and ${rows > 0 ? `received ${rows} row${rows === 1 ? "" : "s"}` : "read provider content"}${credential ? ", including credential-like data" : ""}.`;
      } else if (observation.status === "confirmed") {
        helperLevel = "medium";
        helperLabel = "Provider reachable";
        helperSummary = `The helper APK reached exported ${componentKind} ${component}, but returned no rows in this run.`;
      } else {
        helperSummary = String(observation.reason || `The helper APK probe for ${component} returned no data.`);
      }
    } else if (operation === "call_provider") {
      const result = probe.result && typeof probe.result === "object" ? probe.result : {};
      if (observation.status === "confirmed" && probe.called === true && probe.ok !== false) {
        const credential = sensitive(JSON.stringify(result));
        helperLevel = credential ? "critical" : "high";
        helperLabel = "Provider call succeeded";
        helperEffect = "Privileged provider action";
        helperSummary = `The helper APK (different package) invoked exported provider ${component}${probe.method ? ` method ${probe.method}` : ""}${result.owner ? `; returned owner=${result.owner}` : ""}${result.balance != null ? `, balance=${result.balance}` : ""}${result.flag ? ", and a challenge flag" : ""}.`;
      } else {
        helperSummary = String(observation.reason || `The helper APK called ${component}, but no privileged result was returned.`);
      }
    } else if (operation === "probe_service" || operation === "bind_service") {
      const transactions = Array.isArray(probe.transactions) ? probe.transactions : [];
      const effectTransactions = Array.isArray(effectData?.transactions) ? effectData.transactions : [];
      const returned = [...transactions, ...effectTransactions].some(binderReplyReturnedData);
      const carApp = isAndroidAutoBinderProbe(probe);
      if (observation.status === "confirmed" && returned) {
        helperLevel = "high";
        helperLabel = "Binder data returned";
        helperEffect = "Binder data returned";
        helperSummary = `The helper APK (different package) bound to exported service ${component} and Binder transactions returned application data to the helper.`;
      } else if (observation.status === "confirmed") {
        const rejected = transactions.filter((item) => item?.exception || item?.security_exception || item?.error).length;
        if (carApp) {
          helperLevel = "low";
          helperLabel = "Android Auto service reachable";
          helperEffect = "None demonstrated";
          helperSummary = `The helper APK bound to standard exported Android Auto service ${component}${binderProbeDescriptor(probe) ? ` (${binderProbeDescriptor(probe)})` : ""}. ${rejected ? `${rejected} malformed Binder transaction${rejected === 1 ? " was" : "s were"} rejected with framework exceptions; ` : ""}no application data was returned.`;
        } else {
          helperLevel = "medium";
          helperLabel = "IPC reachable";
          helperSummary = `The helper APK bound to exported service ${component}, but no Binder transaction returned application data in this run.`;
        }
      } else {
        helperSummary = String(observation.reason || `The helper APK did not confirm exported service ${component}.`);
      }
    } else if (operation === "start_activity") {
      const page = observation.attacker_page?.result;
      if (page?.bridge_present === true) {
        const files = Array.isArray(page.files) ? page.files : [];
        const readable = files.filter((file) => file && typeof file.content === "string" && file.content.trim() && !/^error:/i.test(file.content.trim()));
        const token = typeof page.token === "string" ? page.token : "";
        if (observation.status === "confirmed" && (readable.length > 0 || token.length > 0)) {
          helperLevel = "critical";
          helperLabel = "Private data read";
          helperEffect = "App-private data read";
          helperSummary = `The helper APK launched exported activity ${component} with an attacker-hosted page; the page called DocumentBridge and read ${readable.length > 0 ? `${readable.length} app-private file${readable.length === 1 ? "" : "s"}` : "a stored token"}.`;
        } else {
          helperLevel = "medium";
          helperLabel = "WebView bridge reachable";
          helperSummary = String(observation.reason || `The helper APK launched ${component} with a hosted page, but no private data was returned.`);
        }
      } else if (effectData?.type === "ui_output" && /uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(String(effectData.excerpt || ""))) {
        helperLevel = "critical";
        helperLabel = "Command execution";
        helperEffect = "Command execution";
        helperSummary = `The helper APK (different package) launched exported activity ${component} with crafted input; a simulated victim tap produced a shell identity (uid/gid) in the app's output.`;
      } else if (observation.status === "confirmed") {
        helperLevel = "medium";
        helperLabel = "Activity reachable";
        helperSummary = `The helper APK launched exported activity ${component} from another package. No sensitive data or privileged action was demonstrated.`;
      } else {
        helperSummary = String(observation.reason || `The helper APK did not confirm exported activity ${component}.`);
      }
    } else if (operation === "send_broadcast") {
      if (observation.status === "confirmed") {
        helperLevel = "medium";
        helperLabel = "Receiver reachable";
        helperSummary = `The helper APK delivered a broadcast to exported receiver ${component}. No sensitive effect was demonstrated.`;
      } else {
        helperSummary = String(observation.reason || `The helper APK did not confirm exported receiver ${component}.`);
      }
    }
    if (observation.command_id) {
      commandImpact[observation.command_id] = {
        level: helperLevel,
        label: helperLabel,
        note: helperSummary,
      };
    }
    helperImpacts.push({
      level: helperLevel,
      label: helperLabel,
      summary: helperSummary,
      effect: helperEffect,
    });
  }
  const strongHelpers = helperImpacts.filter((item) => ["critical", "high"].includes(item.level));

  let level = "none";
  let summary = "No exported component was reachable from an unprivileged shell in this run.";
  let effect = "None demonstrated";
  if (strongHelpers.length) {
    level = strongHelpers.some((item) => item.level === "critical") ? "critical" : "high";
    summary = strongHelpers.map((item) => item.summary).join(" ");
    effect = [...new Set(strongHelpers.map((item) => item.effect).filter(Boolean))].join("; ");
  } else if (helperImpacts.some((item) => item.level === "medium")) {
    level = "medium";
    summary = helperImpacts.filter((item) => item.level === "medium").map((item) => item.summary).join(" ");
    effect = "Reachability from another app; no data demonstrated";
  } else if (providerCredentials) {
    level = "critical";
    summary = "An exported content provider returned credential-like data to an unprivileged shell.";
    effect = "Credential data exposed";
  } else if (providerRows) {
    level = "high";
    summary = "An exported content provider returned application data to an unprivileged shell.";
    effect = "Application data exposed";
  } else if (nonStandardServices.length || nonLauncher.length) {
    level = "medium";
    summary = `${nonLauncher.length + nonStandardServices.length} non-launcher exported component${nonLauncher.length + nonStandardServices.length === 1 ? "" : "s"} were reachable from an unprivileged shell (${nonLauncher.length} activit${nonLauncher.length === 1 ? "y" : "ies"}, ${nonStandardServices.length} service${nonStandardServices.length === 1 ? "" : "s"}). No sensitive data or privileged action was demonstrated in this run.`;
    effect = "Reachability only; no data or privileged action observed";
  } else if (standardServices.length) {
    level = "low";
    summary = `${standardServices.length} standard Android Auto CarAppService export${standardServices.length === 1 ? " was" : "s were"} reachable from another app for expected host binding. Helper probes returned no application data; malformed Binder transactions were rejected with framework errors.`;
    effect = "Reachability only; no data demonstrated";
  } else if (helperImpacts.length) {
    level = "low";
    summary = helperImpacts.map((item) => item.summary).filter(Boolean).join(" ");
    effect = "Reachability from another app; no data demonstrated";
  } else if (activities.length) {
    level = "low";
    summary = "Only the app's launcher activity was reachable. No non-launcher component or data exposure was demonstrated.";
    effect = "Intended launcher behavior only";
  } else if (denials.length) {
    summary = "The attempted component calls were blocked by the system.";
  }

  return {
    level,
    label: LABELS[level],
    summary,
    effect,
    boundary: helperImpacts.length
      ? "Exported component → another installed app (helper APK)"
      : "Exported component → unprivileged app/shell",
    commands: commandImpact,
  };
}

function storageImpact(module) {
  const commands = (module?.commands || []).filter(succeeded);
  const dumps = Array.isArray(module?.data_dumps) ? module.data_dumps : [];
  const rows = dumps.reduce((total, dump) => total + (Number(dump?.row_count) || 0), 0);
  const text = commands.map(output).join("\n");
  const credential = sensitive(text) || dumps.some((dump) => (dump?.sensitive_columns || []).length);
  const filesRead = /run-as|databases|shared_prefs|files|\.db|\.xml/i.test(text);
  const level = credential || rows > 0 ? "high" : filesRead ? "medium" : "none";
  return {
    level,
    label: LABELS[level],
    summary: level === "high"
      ? "Application-private storage was readable and returned data from the runtime shell."
      : level === "medium"
        ? "Application-private files or preferences were readable from the runtime shell; no credential values were extracted."
        : "No application-private storage was read in this run.",
    effect: level === "high" ? "Private data read" : level === "medium" ? "Filesystem readability only" : "None demonstrated",
    boundary: "App-private storage → test shell",
  };
}

// A session id, advertising id, push registration token, or ad URL is not an
// authentication credential. Old runs predate the `credential` flag, so apply
// the same value/key checks used by the Android suite.
function isCredentialAuthObservation(item) {
  if (!item) return false;
  if (item.credential === false) return false;
  const value = String(item.value || "");
  if (!value) return false;
  if (item.credential === true) return true;
  if (/^https?:\/\//i.test(value)) return false;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)) return false;
  const key = String(item.key || "");
  if (/session[._-]?info|session[._-]?id|advertising[._-]?id|\bgaid\b|\bhoaid\b|applovin|compass[._-]?random|random[._-]?token|gads|doubleclick|appmetrica|push[._-]?token/i.test(key)) return false;
  return true;
}

function networkImpact(module) {
  const observations = Array.isArray(module?.observations) ? module.observations : [];
  const sensitive = Array.isArray(module?.sensitive) ? module.sensitive : [];
  const cleartext = Number(module?.cleartext_count) || observations.filter((item) => item?.cleartext).length;
  const secrets = Number(module?.url_secret_count) || sensitive.filter((item) => item?.metadata?.location === "URL parameter").length;
  const auth = Number(module?.auth_https_count) || sensitive.filter((item) => item?.auth).length;
  const level = secrets ? "high" : auth || cleartext ? "medium" : observations.length ? "low" : "none";
  return {
    level,
    label: LABELS[level],
    summary: level === "high"
      ? "Network traffic exposed secrets in URLs to the interception proxy."
      : level === "medium"
        ? `Traffic was captured${cleartext ? ` with ${cleartext} cleartext request(s)` : ""}${auth ? ` and ${auth} authenticated HTTPS request(s)` : ""}; no credential values were demonstrated in the URL.`
        : level === "low"
          ? "Application traffic was observed, but no cleartext, authentication header, or URL secret was demonstrated."
          : "No application traffic was captured in this run.",
    effect: level === "high" ? "Secrets exposed in traffic" : level === "medium" ? "Traffic visibility" : "None demonstrated",
    boundary: "App network traffic → interception proxy",
  };
}

const INJECTION_TRIGGER_PATTERNS = {
  xss: /HELIOSCAN_XSS/i,
  open_redirect: /example\.invalid\/redirect/i,
  traversal: /HELIOSCAN_TRAVERSAL|root:x:0:0|root:\*:0:0|SQLite format 3/i,
  sqli: /SQLiteException|no such table|no such column|unrecognized token|Row:\s*\d+|CREATE TABLE|sqlite_master|\bMatch:\s*(?:true|false)\b/i,
  ssrf: /upstream status:\s*[23]\d\d/i,
  graphql: /__schema|introspection/i,
  nosql: /MongoError|MongoServerError|NoSQL|\$(?:gt|regex|ne)\b/i,
  provider_exposure: /Row:\s*\d+|CREATE TABLE|sqlite_master/i,
  command_injection: /uid=\d+\(/i,
  log: /HELIOSCAN_LOG/i,
};

function injectionTriggerCommand(module, observation) {
  if (observation?.trigger?.id) return observation.trigger.id;
  const pattern = INJECTION_TRIGGER_PATTERNS[observation?.kind];
  if (!pattern) return null;
  const commands = Array.isArray(module?.commands) ? module.commands : [];
  const matches = commands.filter((command) => pattern.test(`${command?.stdout || ""}\n${command?.stderr || ""}`));
  const command = matches.find((item) => item.phase === "observe" || /:observe|:dump|:logcat/i.test(String(item.id || ""))) || matches[0];
  return command?.id || null;
}

function injectionObservationLevel(kind) {
  if (kind === "command_injection") return "critical";
  if (["xss", "sqli", "ssrf", "traversal", "provider_exposure"].includes(kind)) return "high";
  if (["open_redirect", "redirect", "url_forwarding", "log", "graphql", "nosql"].includes(kind)) return "medium";
  return "medium";
}

function injectionObservationEffect(kind) {
  return {
    xss: "JavaScript execution in app UI/WebView",
    sqli: "SQL injection / data extraction",
    ssrf: "Server-side request forgery (SSRF)",
    redirect: "Redirect to attacker-controlled URL",
    provider_exposure: "Unauthenticated data read",
    traversal: "Local file read",
    open_redirect: "Redirect to attacker-controlled URL",
    url_forwarding: "WebView navigation to an untrusted URL",
    command_injection: "Command execution",
    log: "Log injection",
    graphql: "GraphQL schema exposure",
    nosql: "NoSQL operator behavior",
  }[kind] || "Injection effect";
}

function injectionObservationBoundary(kind) {
  return {
    xss: "Untrusted input → app DOM/WebView",
    sqli: "Untrusted input → SQL query",
    ssrf: "Untrusted input → server-side URL fetch",
    redirect: "Untrusted input → redirect target",
    provider_exposure: "Exported provider → unprivileged caller",
    traversal: "Untrusted input → local file read",
    open_redirect: "Untrusted input → redirect target",
    url_forwarding: "Exported activity → WebView navigation",
    command_injection: "Untrusted input → shell command",
    log: "Untrusted input → log sink",
    graphql: "Untrusted input → GraphQL introspection",
    nosql: "Untrusted input → NoSQL query",
  }[kind] || "Untrusted input → application sink";
}

function idorImpact(module) {
  const observations = Array.isArray(module?.observations) ? module.observations : [];
  const confirmed = observations.filter((item) => item.type === "api.idor_result" && item.status === "confirmed");
  const protectedCount = observations.filter((item) => item.type === "api.idor_result" && item.status === "protected").length;
  const candidates = observations.filter((item) => item.type === "api.idor_candidate");
  const checkLog = (Array.isArray(module?.commands) ? module.commands : []).map(output).join("\n");
  const returnedObjectPayload = /"balance"\s*:|"account"\s*:|"owner(?:Id)?"\s*:|"transactions"\s*:|FLAG\{|FLAG\[/i.test(checkLog)
    || confirmed.some((item) => {
      const status = Number(item.tampered_status) || 0;
      const bytes = Number(item.tampered_bytes) || 0;
      return status >= 200 && status < 300 && bytes > 0;
    });

  if (confirmed.length) {
    return {
      level: "high",
      label: LABELS.high,
      summary: returnedObjectPayload
        ? "Changing the object identifier returned another object's data under the same authentication. That is an object-level authorization failure, not sink reachability."
        : `${confirmed.length} tampered request${confirmed.length === 1 ? "" : "s"} returned different data for a modified object identifier under the same authentication.`,
      effect: "Unauthorized object data returned",
      boundary: "Authenticated request → object-level authorization",
      evidenceCount: confirmed.length,
      evaluated: true,
    };
  }

  if (module?.status === "not_reproduced" || protectedCount) {
    return {
      level: "none",
      label: LABELS.none,
      summary: protectedCount
        ? "Replayed requests with modified object identifiers were rejected or did not return different object data."
        : "IDOR replay did not return different data for modified object identifiers in this run.",
      effect: "None demonstrated",
      boundary: "Authenticated request → object-level authorization",
      evaluated: true,
    };
  }

  if (candidates.length || module?.status === "inconclusive") {
    return {
      level: "low",
      label: LABELS.low,
      summary: "Object identifiers were observed in API requests, but active replay did not confirm unauthorized access to another object.",
      effect: "Candidate only",
      boundary: "Authenticated request → object identifier",
      evaluated: true,
    };
  }

  return genericImpact(module);
}

function injectionImpact(module) {
  const dumps = Array.isArray(module?.data_dumps) ? module.data_dumps : [];
  const rows = dumps.reduce((total, dump) => total + (Number(dump.row_count) || 0), 0);
  const observations = (Array.isArray(module?.observations) ? module.observations : [])
    .filter((observation) => {
      if (!observation || observation.signal === false) return false;
      if (observation.type === "proxy.request") return false;
      if (observation.kind === "command_injection" && observation.status !== "confirmed") {
        const evidence = `${observation.trigger?.output || ""}\n${observation.evidence || ""}`;
        // Unconfirmed probes need concrete shell output, not just a UI
        // hierarchy that happens to contain a uid string. A confirmed
        // command-injection observation already passed that check in the
        // runner, so do not drop it just because its trigger is a UI dump.
        if (/<\?xml|<hierarchy|<node/i.test(evidence)) return false;
        if (!/uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(evidence)) return false;
      }
      // A true/false row-count differential is proof of boolean SQL injection
      // even when the older stored observation still says needs_validation.
      const sqlDifferential = observation.kind === "sqli" && observation.status === "needs_validation"
        && /row\(s\) for a true SQL condition|different row counts|row-count differential/i.test(String(observation.reason || ""));
      if (observation.status !== "confirmed" && !sqlDifferential) return false;
      // UI-input probes record kind/status/evidence without a namespaced type.
      return Boolean(observation.kind) || String(observation.type || "").startsWith("injection.");
    });

  // Summarize the confirmed signals, not unrelated logcat text. A token marker
  // in a system log must not turn an XSS result into "data extraction".
  if (observations.length) {
    const levels = observations.map((observation) => injectionObservationLevel(observation.kind));
    const level = levels.includes("critical") ? "critical" : levels.includes("high") ? "high" : "medium";
    const summary = [...new Set(observations.map((observation) => observation.reason).filter(Boolean))].join(" ");
    const effect = [...new Set(observations.map((observation) => injectionObservationEffect(observation.kind)))].join("; ");
    const boundary = [...new Set(observations.map((observation) => injectionObservationBoundary(observation.kind)))].join(" · ");
    const commandImpact = {};
    for (const observation of observations) {
      const triggerId = injectionTriggerCommand(module, observation);
      if (!triggerId) continue;
      commandImpact[triggerId] = {
        level: injectionObservationLevel(observation.kind),
        label: injectionObservationEffect(observation.kind),
        note: "This command and its matched output line confirmed the finding.",
      };
    }
    for (const observation of observations) {
      if (observation.kind !== "sqli") continue;
      for (const command of Array.isArray(module?.commands) ? module.commands : []) {
        const id = String(command.id || "");
        if (!/(?:sqli|static-)/i.test(id)) continue;
        const output = `${command.stdout || ""}\n${command.stderr || ""}`;
        const hasSignal = /(?:Row:\s*\d+|SQLiteException|no such table|no such column)/i.test(output)
          || (/No result found/i.test(output) && /sqli|blind/i.test(id));
        if (!hasSignal) continue;
        commandImpact[id] = {
          level: "high",
          label: "SQL injection",
          note: "This true/false provider query demonstrates SQL injection.",
        };
      }
    }
    return {
      level,
      label: LABELS[level],
      summary,
      effect,
      boundary,
      commands: commandImpact,
      evidenceCount: observations.length,
    };
  }

  const text = (module?.commands || []).filter(succeeded).map(output).join("\n");
  const codeExecution = /uid=0\(root\)|root:x:0:0|command execution|shell command/i.test(text);
  const sensitiveData = dumps.some((dump) => (dump?.sensitive_columns || []).length);
  const level = codeExecution ? "critical" : sensitiveData || rows > 0 ? "high" : module?.status === "confirmed" ? "medium" : "none";
  return {
    level,
    label: LABELS[level],
    summary: level === "critical"
      ? "Injection reached command execution or a privileged shell."
      : level === "high"
        ? "Injection returned application data or credential-like fields."
        : level === "medium"
          ? "The injection probe confirmed the input reached a sensitive sink, but no data or code execution was demonstrated."
          : "No injection effect was demonstrated in this run.",
    effect: level === "critical" ? "Command execution" : level === "high" ? "Data extraction" : level === "medium" ? "Sink reachability only" : "None demonstrated",
    boundary: "Untrusted input → application query/command sink",
  };
}

function notEvaluated(module) {
  const status = String(module?.status || "");
  return {
    level: "none",
    label: "Not evaluated",
    summary: status === "cancelled"
      ? "The scan was stopped before this module completed; impact was not evaluated."
      : status === "skipped"
        ? "The module was skipped; impact was not evaluated."
        : status === "failed"
          ? "The module failed before producing a usable result; impact was not evaluated."
          : "The module did not run; impact was not evaluated.",
    effect: "Not evaluated",
    boundary: null,
    evaluated: false,
  };
}

function genericImpact(module) {
  const status = String(module?.status || "");
  if (status === "not_reproduced") {
    return {
      level: "none",
      label: LABELS.none,
      summary: "The probe did not reproduce the tested behavior in this run.",
      effect: "None demonstrated",
      boundary: null,
      evaluated: true,
    };
  }
  if (status === "inconclusive") {
    return {
      level: "none",
      label: "Inconclusive",
      summary: "The probe ran but could not confirm or exclude a security-relevant effect.",
      effect: "Inconclusive",
      boundary: null,
      evaluated: true,
    };
  }
  if (status !== "confirmed") return notEvaluated(module);
  return {
    level: "low",
    label: LABELS.low,
    summary: `${module?.label || module?.id || "The module"} completed, but the result did not demonstrate sensitive data, privileged action, or a high-impact effect.`,
    effect: "Reachability/observation only",
    boundary: null,
    evaluated: true,
  };
}

function moduleIdOf(module) {
  return String(module?.id || "").split(":")[0];
}

function bypassChainEvidence(module, peers = [], findings = []) {
  const id = moduleIdOf(module);
  const confirmedPeers = (Array.isArray(peers) ? peers : [])
    .filter((peer) => peer && peer !== module && peer.status === "confirmed");
  // Certificate pinning is deliberately disabled by the Frida hooks used to
  // observe traffic. A bypass observed under instrumentation is a test
  // artifact, not proof that production traffic can be intercepted.
  if (id !== "bypass") return null;
  const pairip = [module, ...confirmedPeers].some((peer) => (peer?.observations || [])
    .some((item) => /^pairip\.(licenseSuppressed|validatorSuppressed)$/i.test(String(item?.type || ""))));
  if (pairip) {
    return {
      level: "medium",
      summary: "The resilience bypass ran alongside a suppressed PairIP licence response in the same instrumentation session, so the control bypass contributed to licence-gate circumvention.",
      effect: "Resilience bypass → licence bypass",
      boundary: "Instrumentation → client-side licensing",
    };
  }
  const tamper = confirmedPeers.find((peer) => moduleIdOf(peer) === "method_tamper"
    && (peer.observations || []).some((item) => /license|licence|auth|login|session|premium|pin|password|purchase|subscri/i.test(`${item?.type || ""} ${item?.className || ""} ${item?.method || ""} ${item?.key || ""}`)));
  const finding = (Array.isArray(findings) ? findings : []).find((item) => {
    const validated = item?.status === "confirmed" || item?.dynamic_validation?.status === "confirmed";
    return validated && /authentication bypass|client-side authentication|licen[cs]e|premium|purchase|subscri/i.test(String(item?.title || ""));
  });
  if (!tamper && !finding) return null;
  const sensitive = Boolean(tamper && (tamper.observations || []).some((item) => item?.sensitive));
  const severe = Boolean(finding && ["critical", "high"].includes(String(finding.severity || "")));
  return {
    level: sensitive || severe ? "high" : "medium",
    summary: tamper
      ? `${tamper.label || tamper.id} bypassed a client-side authentication or licence check in the same run, so the resilience bypass contributed to a demonstrated capability.`
      : `${finding.title} was confirmed in the same review, so the resilience bypass contributed to that capability.`,
    effect: "Resilience bypass → authentication/licence bypass",
    boundary: "Instrumentation → client-side control",
  };
}

export function assessAndroidModuleImpact(module, { apk = null, peers = [], findings = [] } = {}) {
  const status = String(module?.status || "");
  if (["cancelled", "queued", "skipped", "failed", "planned"].includes(status)) return notEvaluated(module);
  // A module that did not reproduce the tested behavior has no demonstrated
  // impact, even when it collected observations (for example captured HTTPS
  // traffic or inventory details) along the way.
  if (status === "not_reproduced") return genericImpact(module);
  const id = String(module?.id || "").split(":")[0];
  if (id === "components") return componentsImpact(module, apk);
  if (id === "storage" || id === "storage_deep") return storageImpact(module);
  if (id === "network") return networkImpact(module);
  if (id === "injection") return injectionImpact(module);
  if (id === "idor") return idorImpact(module);
  if (id === "crashes") {
    const confirmed = module?.status === "confirmed";
    return {
      level: confirmed ? "low" : "none",
      label: LABELS[confirmed ? "low" : "none"],
      summary: confirmed
        ? "A runtime crash or ANR was triggered. Impact is limited to availability and denial of service unless the crash is reachable in a privileged flow."
        : "No crash or ANR was triggered in this run.",
      effect: confirmed ? "Availability only" : "None demonstrated",
      boundary: "Application runtime → process availability",
    };
  }
  if (id === "backup") {
    const confirmed = module?.status === "confirmed";
    return {
      level: confirmed ? "high" : "none",
      label: LABELS[confirmed ? "high" : "none"],
      summary: confirmed
        ? "An application backup was produced or was extractable without additional protection."
        : "No backup was extracted in this run.",
      effect: confirmed ? "Application data extractable" : "None demonstrated",
      boundary: "Backup channel → application data",
    };
  }
  if (id === "deep_links") {
    const confirmed = module?.status === "confirmed";
    return {
      level: confirmed ? "low" : "none",
      label: LABELS[confirmed ? "low" : "none"],
      summary: confirmed
        ? "A deep link opened an activity from an unprivileged context. No authentication bypass or sensitive data was demonstrated."
        : "No deep-link effect was demonstrated in this run.",
      effect: confirmed ? "Navigation/reachability only" : "None demonstrated",
      boundary: "Deep link → exported activity",
    };
  }
  if (id === "pending_intents") {
    const confirmed = module?.status === "confirmed";
    const created = (Array.isArray(module?.observations) ? module.observations : [])
      .filter((item) => item?.type === "pendingIntent.create" && item?.mutable === true
        && ((Number(item?.flags) || 0) & 0x20000000) === 0);
    const implicit = created.some((item) => !String(item?.component || "").trim() && !String(item?.packageName || "").trim());
    if (!confirmed || !created.length) {
      return {
        level: "none",
        label: LABELS.none,
        summary: "No mutable PendingIntent creation was demonstrated.",
        effect: "None demonstrated",
        boundary: null,
      };
    }
    if (implicit) {
      return {
        level: "medium",
        label: LABELS.medium,
        summary: "A mutable PendingIntent with an implicit base intent was observed. If delivered to another app, the holder could fill in the target component or action.",
        effect: "Intent redirection potential",
        boundary: "PendingIntent → another app",
      };
    }
    return {
      level: "low",
      label: LABELS.low,
      summary: "Mutable PendingIntents were created, but each targets an explicit internal component; fill-in cannot redirect them.",
      effect: "Data injection only",
      boundary: null,
    };
  }
  if (id === "logging") {
    const values = Array.isArray(module?.observations) ? module.observations.filter((item) => item?.sensitive) : [];
    const level = values.length ? "medium" : "none";
    return {
      level,
      label: LABELS[level],
      summary: level === "medium" ? "Sensitive values were written to the device log." : "No sensitive logging was demonstrated in this run.",
      effect: level === "medium" ? "Data in device logs" : "None demonstrated",
      boundary: "Application data → device log",
    };
  }
  if (id === "auth_token" || id === "api_calls") {
    const values = Array.isArray(module?.observations)
      ? module.observations.filter((item) => item?.sensitive && (id !== "auth_token" || isCredentialAuthObservation(item)))
      : [];
    const level = values.length ? "high" : "none";
    return {
      level,
      label: LABELS[level],
      summary: level === "high" ? "Runtime instrumentation captured a sensitive token or authenticated API data." : "No sensitive runtime value was captured in this run.",
      effect: level === "high" ? "Sensitive value captured" : "None demonstrated",
      boundary: "Runtime value → instrumentation",
    };
  }
  if (id === "play_requirements") {
    const confirmed = module?.status === "confirmed";
    return {
      level: confirmed ? "low" : "none",
      label: LABELS[confirmed ? "low" : "none"],
      summary: confirmed
        ? "Runtime hooks satisfied Play Store installer/signature checks. Play Integrity and licensing decisions remain server-side and were observed, not faked."
        : "No Play distribution check was demonstrated.",
      effect: confirmed ? "Distribution check bypass (instrumentation)" : "None demonstrated",
      boundary: "Runtime instrumentation → Play distribution checks",
      evaluated: true,
    };
  }
  if (id === "ssl_pinning" || id === "bypass") {
    const confirmed = module?.status === "confirmed";
    const chain = confirmed ? bypassChainEvidence(module, peers, findings) : null;
    if (chain) {
      return {
        level: chain.level,
        label: LABELS[chain.level],
        summary: chain.summary,
        effect: chain.effect,
        boundary: chain.boundary,
        evaluated: true,
      };
    }
    return {
      level: confirmed ? "low" : "none",
      label: LABELS[confirmed ? "low" : "none"],
      summary: confirmed
        ? "Pinning or defense hooks were exercised under instrumentation. This is a test-environment result, not proof that production traffic can be intercepted."
        : "No runtime bypass effect was demonstrated.",
      effect: confirmed ? "Instrumentation control only" : "None demonstrated",
      boundary: null,
    };
  }
  if (id === "supply_chain") {
    const count = Array.isArray(module?.observations) ? module.observations.length : 0;
    return {
      level: count ? "informational" : "none",
      label: LABELS[count ? "informational" : "none"],
      summary: count
        ? "Bundled package metadata, third-party SDKs, frameworks, ABIs, and signing metadata were inventoried. This is supply-chain visibility, not a vulnerability by itself."
        : "No package, third-party SDK, framework, native ABI, or signing signal was inventoried.",
      effect: count ? "Third-party inventory" : "None demonstrated",
      boundary: null,
      evaluated: true,
    };
  }
  if (id === "native") {
    const confirmed = module?.status === "confirmed";
    return {
      level: confirmed ? "low" : "none",
      label: LABELS[confirmed ? "low" : "none"],
      summary: confirmed
        ? "The native module observed behavior. Review the observation detail for a concrete memory-safety or trust-boundary effect."
        : "No native runtime effect was demonstrated.",
      effect: confirmed ? "Observation only" : "None demonstrated",
      boundary: null,
    };
  }
  return genericImpact(module);
}
