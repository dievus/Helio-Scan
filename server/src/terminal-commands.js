import crypto from "node:crypto";
import { config } from "./config.js";
import { store } from "./store.js";
import { getPlaygroundSession } from "./playground/manager.js";

const FRIDA_SCRIPTS = [
  ["bypass.js", "Root/emulator/debugger bypass"],
  ["pairipfix.js", "Pairip installer + license hooks"],
  ["method_tamper.js", "Client-side PIN/auth tamper"],
  ["ssl-unpinning.js", "SSL unpinning (Java + native)"],
  ["api_calls.js", "API/OkHttp capture"],
  ["auth_token.js", "Auth token capture"],
  ["storage.js", "Storage inspection"],
  ["logging.js", "Logging hooks"],
  ["webview.js", "WebView hooks"],
  ["library_load.js", "Library-load hooks"],
  ["native_hooks.js", "Native hooks"],
  ["java_hooks.js", "Java auth hooks"],
  ["pending_intents.js", "Pending intents"],
  ["crypto.js", "Crypto hooks"],
  ["telephony.js", "Telephony identifiers"],
];

const ANDROID_SCAN_MODULES = [
  { id: "supply_chain", label: "Third-party SDK and supply chain" },
  { id: "login", label: "Credentialed access" },
  { id: "component_matrix", label: "Component permission matrix" },
  { id: "components", label: "Exported components" },
  { id: "deep_links", label: "Deep links and App Links" },
  { id: "injection", label: "Injection and OWASP probes" },
  { id: "storage", label: "Storage inspection" },
  { id: "storage_deep", label: "Deep local storage" },
  { id: "logging", label: "Insecure logging", requires: "Frida" },
  { id: "pending_intents", label: "Pending intents", requires: "Frida" },
  { id: "deserialization", label: "Deserialization sinks", requires: "Frida" },
  { id: "intent_redirection", label: "Intent redirection", requires: "Frida" },
  { id: "clipboard", label: "Clipboard leakage", requires: "Frida" },
  { id: "screenshot", label: "Screenshot protection", requires: "Frida" },
  { id: "tapjacking", label: "Tapjacking and overlays", requires: "Frida" },
  { id: "task_hijacking", label: "Task hijacking" },
  { id: "library_load", label: "Insecure library loading", requires: "Frida" },
  { id: "java_hooks", label: "Java method hooking", requires: "Frida" },
  { id: "method_tamper", label: "Method value tampering", requires: "Frida" },
  { id: "native_hooks", label: "Native method hooking", requires: "Frida" },
  { id: "auth_token", label: "Authentication tokens", requires: "Frida" },
  { id: "play_requirements", label: "Google Play requirements", requires: "Frida" },
  { id: "api_calls", label: "API call interception", requires: "Frida" },
  { id: "idor", label: "IDOR replay", requires: "Frida" },
  { id: "ssl_pinning", label: "SSL/TLS pinning bypass", requires: "Frida" },
  { id: "backup", label: "Backup exposure" },
  { id: "crashes", label: "Crash and ANR sweep" },
  { id: "webview", label: "WebView runtime hooks", requires: "Frida" },
  { id: "network", label: "Network and TLS interception", requires: "mitmproxy + system CA" },
  { id: "crypto", label: "Cryptography runtime hooks", requires: "Frida" },
  { id: "bypass", label: "Root/emulator defense bypass", requires: "Frida" },
  { id: "native", label: "Native library analysis", requires: "Frida" },
  { id: "telephony", label: "Telephony and device identifiers", requires: "Frida" },
  { id: "objection", label: "Objection recon", requires: "Objection" },
  { id: "runtime_probe", label: "Runtime framework probe", requires: "Frida" },
  { id: "mono_hooks", label: "Mono / .NET managed hooks", requires: "Frida" },
];

const DEVICE_SLASH_TEMPLATES = [
  {
    name: "permissions",
    aliases: ["perms"],
    usage: "/permissions [package] [--apk <path>]",
    description: "Dump APK manifest permissions and installed runtime grants.",
    required: ["package"],
    steps: [
      { kind: "exec", command: "aapt dump permissions ${apk}" },
      { kind: "adb", command: "adb shell dumpsys package ${package} | grep -i permission" },
    ],
  },
];

export const TERMINAL_SLASH_COMMAND_NAMES = [
  "help", "?", "attack", "bypass", "frida", "run", "enumerate", "enum", "recon",
  "modules", "module", "module-status", "module-result", "apps", "packages", "pkgs",
  "components", "component", "files", "appfiles", "network", "net", "netinfo",
  "device", "device-info", "deviceinfo", "proxy", "ca", "root", "unroot", "unpin",
  "frida-on", "frida-start", "frida-off", "frida-stop", "scripts", "list", "payloads",
  "uploaded-scripts", "chain", "stop", "kill", "log", "tools", "toolbox", "running",
  "ps-apps", "foreground", "fg", "ps", "apps-ps", "labels", "label", "use", "select",
  "history", "activity", "clear-history", "activity-clear", "permissions", "perms",
];

function done(stdout, extra = {}) {
  return { stdout: String(stdout ?? ""), stderr: "", exit_code: 0, ok: true, ...extra };
}

function summarize(value) {
  try {
    const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
    return String(text || "").slice(0, 16000);
  } catch {
    return String(value || "").slice(0, 16000);
  }
}

function quotePath(value) {
  return `'${String(value || "/").replace(/'/g, "'\\''")}'`;
}

function linesOf(text) {
  return String(text || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function packageNames(text) {
  return [...new Set(linesOf(text).map((line) => line.replace(/^package:/, "").trim()).filter(Boolean))];
}

function foregroundFrom(text) {
  const line = linesOf(text).find((item) => /mCurrentFocus|mFocusedApp|mResumedActivity|topResumedActivity/.test(item)) || "";
  const match = line.match(/([A-Za-z][A-Za-z0-9_.]*\/[A-Za-z0-9_.$]+)/);
  return match ? match[1] : "";
}

function dumpValue(text, pattern) {
  const match = String(text || "").match(pattern);
  return match ? String(match[1] || "").trim() : "";
}

function fromExec(result, extra = {}) {
  const stdout = String(result?.stdout ?? "");
  const stderr = String(result?.stderr ?? "");
  const exitCode = Number.isFinite(Number(result?.exit_code)) ? Number(result.exit_code) : (result?.ok === false ? 1 : 0);
  return { stdout, stderr, exit_code: exitCode, ok: exitCode === 0, ...extra };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function requestApi(session, pathname, { method = "GET", body = null, timeoutMs = 120000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1000, Number(timeoutMs) || 120000));
  try {
    const response = await fetch(`http://127.0.0.1:${config.port}${pathname}`, {
      method,
      headers: {
        Cookie: session.commandCookie || "",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    const text = await response.text();
    let payload = {};
    try { payload = text ? JSON.parse(text) : {}; } catch { payload = {}; }
    if (!response.ok) {
      const error = new Error(String(payload?.error || `Request failed (${response.status}).`));
      error.status = response.status;
      throw error;
    }
    return payload;
  } catch (error) {
    if (error?.name === "AbortError") throw new Error("The command timed out.");
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function createContext(session) {
  const isReview = session.scope === "review";
  const id = session.scopeId;
  const review = isReview ? store.get(id) : null;
  const playground = isReview ? null : getPlaygroundSession(id);
  if (isReview && !review) throw new Error("Review not found.");
  if (!isReview && !playground) throw new Error("Playground device not found.");
  const base = isReview
    ? `/api/reviews/${encodeURIComponent(id)}`
    : `/api/playground/${encodeURIComponent(id)}`;
  const call = (pathname, options = {}) => requestApi(session, `${base}${pathname}`, options);
  const defaultPackage = isReview
    ? String(review?.apk?.package || review?.partial?.apk?.package || "")
    : String(playground?.package_name || "");
  const runnerCwd = isReview ? `/data/reviews/${id}` : `/data/playground/${id}`;
  const ctx = {
    session,
    isReview,
    id,
    review,
    playground,
    base,
    defaultPackage,
    runnerCwd,
    async onAdb(command) {
      const payload = isReview
        ? await call("/device/adb", { method: "POST", body: { command } })
        : await call("/adb", { method: "POST", body: { command, manual: true } });
      return payload.result || {};
    },
    async onExec(command) {
      const payload = isReview
        ? await call("/device/exec", { method: "POST", body: { command }, timeoutMs: 180000 })
        : await call("/exec", { method: "POST", body: { command }, timeoutMs: 180000 });
      return payload.result || {};
    },
    async onRoot() {
      const payload = isReview
        ? await call("/device/root", { method: "POST", body: {}, timeoutMs: 90000 })
        : await call("/root", { method: "POST", body: {}, timeoutMs: 90000 });
      return payload.result || {};
    },
    async onUnroot() {
      const payload = isReview
        ? await call("/device/unroot", { method: "POST", body: {}, timeoutMs: 90000 })
        : await call("/unroot", { method: "POST", body: {}, timeoutMs: 90000 });
      return payload.result || {};
    },
    async onProxy(action, proxy = "") {
      const payload = isReview
        ? await call("/device/proxy", { method: "POST", body: { action, proxy }, timeoutMs: 150000 })
        : await call("/proxy", { method: "POST", body: { action, proxy }, timeoutMs: 150000 });
      return payload.result || {};
    },
    async onCa() {
      const payload = isReview
        ? await call("/device/ca", { method: "POST", body: {}, timeoutMs: 150000 })
        : await call("/ca", { method: "POST", body: {}, timeoutMs: 150000 });
      return payload.result || {};
    },
    async onFrida(action) {
      const payload = isReview
        ? await call("/device/frida", { method: "POST", body: { action }, timeoutMs: 210000 })
        : await call("/frida", { method: "POST", body: { action }, timeoutMs: 210000 });
      return payload.result || {};
    },
    async onFridaScripts() {
      const payload = isReview
        ? await call("/device/frida/scripts")
        : await call("/frida/scripts");
      return Array.isArray(payload.scripts) ? payload.scripts : [];
    },
    async onFridaChain(packageName, scripts, duration) {
      const payload = isReview
        ? await call("/device/frida/chain", { method: "POST", body: { package: packageName, scripts, duration }, timeoutMs: 300000 })
        : await call("/frida/chain", { method: "POST", body: { package: packageName, scripts, duration }, timeoutMs: 300000 });
      return payload.result || {};
    },
    async onFridaStop(packageName) {
      const payload = isReview
        ? await call("/device/frida/stop", { method: "POST", body: { package: packageName }, timeoutMs: 60000 })
        : await call("/frida/stop", { method: "POST", body: { package: packageName }, timeoutMs: 60000 });
      return payload.result || {};
    },
    async onSetProxy(address) {
      const payload = isReview
        ? await call("/device/proxy", { method: "POST", body: { action: "set", proxy: address }, timeoutMs: 150000 })
        : await call("/proxy", { method: "POST", body: { action: "set", proxy: address }, timeoutMs: 150000 });
      return payload.result || {};
    },
    async onComponents(packageName) {
      const query = packageName ? `?package=${encodeURIComponent(packageName)}` : "";
      const payload = isReview
        ? await call(`/device/components${query}`, { timeoutMs: 180000 })
        : await call(`/components${query}`, { timeoutMs: 180000 });
      return payload.result || {};
    },
    async onFuzzComponents(kind, packageName) {
      const body = { kind, ...(packageName ? { package: packageName } : {}) };
      const payload = isReview
        ? await call("/device/fuzz-components", { method: "POST", body, timeoutMs: 620000 })
        : await call("/fuzz-components", { method: "POST", body, timeoutMs: 620000 });
      return payload.result || {};
    },
    async onModule(moduleId, allowStateChanging) {
      if (isReview) {
        const current = store.get(id) || {};
        const payload = await call("/android-scan", {
          method: "POST",
          body: {
            authorization: true,
            modules: [moduleId],
            allow_state_changing: Boolean(allowStateChanging),
            device_mode: current.android_scan?.device_mode || undefined,
            use_installed_app: current.android_scan?.use_installed_app,
          },
          timeoutMs: 120000,
        });
        return payload.review?.android_scan || payload.review || payload;
      }
      return call("/scan", { method: "POST", body: { modules: [moduleId], allow_state_changing: Boolean(allowStateChanging) }, timeoutMs: 120000 });
    },
    async onModuleStatus() {
      if (isReview) {
        const payload = await call("", { timeoutMs: 60000 });
        return payload.review?.android_scan || null;
      }
      return call("/scan", { timeoutMs: 60000 });
    },
    async activityList() {
      const payload = await call("/activity", { timeoutMs: 30000 });
      return Array.isArray(payload.activity) ? payload.activity : [];
    },
    async recordActivity(entry) {
      const item = {
        id: crypto.randomUUID(),
        ts: new Date().toISOString(),
        ...entry,
      };
      try {
        await call("/activity", { method: "POST", body: { entries: [item] }, timeoutMs: 30000 });
      } catch { /* activity is best effort */ }
      return item;
    },
    async clearActivity() {
      await call("/activity", { method: "DELETE", timeoutMs: 30000 });
    },
  };
  return ctx;
}

function findModule(token) {
  const value = String(token || "").toLowerCase();
  if (!value) return null;
  return ANDROID_SCAN_MODULES.find((module) => (
    module.id === value || String(module.label || "").toLowerCase().includes(value)
  )) || null;
}

function slashHelp() {
  return [
    "Terminal shortcuts. Anything else is a device or runner command.",
    "",
    "Frida (no suite/module run):",
    "  /scripts                       list built-in scripts",
    "  /payloads                      list built-in and uploaded scripts",
    "  /chain <pkg> <script> [script...] [--secs N]",
    "                                 run several scripts in order",
    "  /bypass [package] [secs]       run bypass.js (root/emulator/debugger)",
    "  /frida <script> [package] [s]  run any built-in script",
    "  /run <script> <package> [s]    same as /frida",
    "  /stop [package]                stop the script session and save its log",
    "  /log                           refresh the current script log",
    "",
    "Modules and attacks:",
    "  /modules                       list every Android check module",
    "  /module <id|name> [--state-changing]",
    "                                 run one check, no other modules",
    "  /module-status [id]            show module progress/results",
    "  /attack <action>               root, unroot, frida-on, frida-off,",
    "                                 unpin, unpin-stop, components, fuzz [kind]",
    "  /root | /unroot | /unpin       shortcuts for the common attacks",
    "  /proxy <host:port>             set the device HTTP proxy",
    "  /ca                            install the HelioScan proxy CA",
    "",
    "History and device:",
    "  /enumerate                     lay of the land: device, foreground, apps",
    "  /tools                         list aapt, apktool, jadx, frida, and runner tools",
    "  /enumerate <package|name>      details for one installed app",
    "  /apps [filter] [--system]      list third-party (or all) packages",
    "  /running                       running app processes",
    "  /foreground                    current foreground activity",
    "  /device                        build, ABI, SELinux, root posture",
    "  /network                       interfaces, routes, DNS, proxy, listeners",
    "  /components                    exported components for the selected app",
    "  /files [package]               list the app data directory",
    "  /labels [query]                search app labels (pulls APKs; slower)",
    "  /use <package>                 use this package for /bypass and /unpin",
    "  /history                       show recent activity entries",
    "  /activity                      reload the activity log",
    "  /ps                            list processes via frida-ps -U",
    "  /frida-on | /frida-off         start/stop frida-server",
    "",
    "Custom templates:",
    ...DEVICE_SLASH_TEMPLATES.map((item) => `  ${item.usage.padEnd(34)} ${item.description}`),
    "",
    "Examples:",
    "  /enumerate",
    "  /enumerate mybank",
    "  /apps bank",
    "  /bypass com.example.bank 600",
    "  /chain com.example.bank bypass.js ssl-unpinning.js --secs 600",
    "  /module bypass --state-changing",
    "  /attack unpin",
    "  /attack fuzz activity",
  ].join("\n");
}

async function detectForegroundPackage(ctx) {
  try {
    const result = await ctx.onAdb("shell dumpsys window displays | grep -E 'mCurrentFocus|mFocusedApp'");
    const match = String(result?.stdout || "").match(/\b([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\/[A-Za-z0-9_.$]+/);
    return match ? match[1] : "";
  } catch {
    return "";
  }
}

async function adbText(ctx, command) {
  const result = await ctx.onAdb(command);
  return {
    text: String(result?.stdout || ""),
    stderr: String(result?.stderr || ""),
    code: result?.exit_code ?? null,
  };
}

async function pullAppLabel(ctx, pkg) {
  const cache = ctx.session.labelCache;
  if (cache.has(pkg)) return cache.get(pkg);
  try {
    const paths = linesOf((await adbText(ctx, `shell pm path ${pkg}`)).text).map((line) => line.replace(/^package:/, "").trim());
    if (!paths.length) return "";
    const apk = paths.find((item) => item.endsWith("/base.apk")) || paths[0];
    const safe = pkg.replace(/[^A-Za-z0-9._-]/g, "_");
    const local = `/tmp/enum-${safe}.apk`;
    const pulled = await ctx.onAdb(`pull ${apk} ${local}`);
    if ((pulled?.exit_code ?? 1) !== 0) return "";
    const badging = await ctx.onExec(`aapt dump badging ${local}`);
    const labelMatch = String(badging?.stdout || "").match(/^application-label:'([^']*)'/m);
    const label = labelMatch ? labelMatch[1].trim() : "";
    await ctx.onExec(`rm -f ${local}`).catch(() => {});
    if (label) cache.set(pkg, label);
    return label;
  } catch {
    return "";
  }
}

async function collectPackages(ctx) {
  const all = packageNames((await adbText(ctx, "shell pm list packages")).text);
  const third = packageNames((await adbText(ctx, "shell pm list packages -3")).text);
  return { all, third };
}

async function appProcessLines(ctx) {
  const formatted = await adbText(ctx, "shell ps -A -o PID,USER,NAME");
  if (formatted.text.trim()) {
    const rows = linesOf(formatted.text).filter((line) => /^\d+\s+\S+\s+\S+\.\S+/.test(line));
    if (rows.length) return rows;
  }
  const fallback = await adbText(ctx, "shell ps -A");
  return linesOf(fallback.text)
    .filter((line) => !/^\s*USER\s+PID\b/.test(line))
    .filter((line) => /[A-Za-z0-9_]\.[A-Za-z0-9_.]+$/.test(line));
}

async function resolvePackages(ctx, query) {
  const q = String(query || "").trim().toLowerCase();
  const { all, third } = await collectPackages(ctx);
  const source = third.length ? third : all;
  let matches = source.filter((pkg) => pkg.toLowerCase() === q);
  if (!matches.length) matches = source.filter((pkg) => pkg.toLowerCase().includes(q));
  if (!matches.length) matches = all.filter((pkg) => pkg.toLowerCase().includes(q));
  if (!matches.length) {
    for (const [pkg, label] of ctx.session.labelCache) {
      if (label.toLowerCase().includes(q) || pkg.toLowerCase().includes(q)) matches.push(pkg);
    }
  }
  return { matches: [...new Set(matches)], all, third };
}

async function enumerateApp(ctx, pkg) {
  const dump = await adbText(ctx, `shell dumpsys package ${pkg}`);
  const paths = linesOf((await adbText(ctx, `shell pm path ${pkg}`)).text).map((line) => line.replace(/^package:/, "").trim());
  const launcher = await adbText(ctx, `shell cmd package resolve-activity --brief ${pkg}`);
  const pids = (await adbText(ctx, `shell pidof ${pkg}`)).text.trim();
  const label = await pullAppLabel(ctx, pkg);
  const d = dump.text;
  const versionName = dumpValue(d, /versionName=(\S+)/);
  const versionCode = dumpValue(d, /versionCode=(\d+)/);
  const userId = dumpValue(d, /userId=(\d+)/);
  const codePath = dumpValue(d, /codePath=([^\s]+)/);
  const dataDir = dumpValue(d, /dataDir=([^\s]+)/);
  const flags = dumpValue(d, /pkgFlags=\[([^\]]*)\]/) || dumpValue(d, /flags=\[([^\]]*)\]/);
  const firstInstall = dumpValue(d, /firstInstallTime=(.+)/);
  const lastUpdate = dumpValue(d, /lastUpdateTime=(.+)/);
  const launcherLine = linesOf(launcher.text).filter((line) => line.includes("/")).pop() || "";
  const permsBlock = String(d).split("requested permissions:")[1]?.split(/\n\s*(?:install permissions:|User \d+:)/)[0] || "";
  const permissions = linesOf(permsBlock).filter((line) => /^[A-Za-z0-9_.]+$/.test(line));
  ctx.session.fridaPackage = pkg;
  return [
    `app         ${pkg}`,
    label ? `label       ${label}` : null,
    versionName || versionCode ? `version     ${versionName || "?"}${versionCode ? ` (${versionCode})` : ""}` : null,
    userId ? `uid         ${userId}` : null,
    codePath ? `code        ${codePath}` : null,
    dataDir ? `data        ${dataDir}` : null,
    flags ? `flags       ${flags}` : null,
    firstInstall ? `installed   ${firstInstall}` : null,
    lastUpdate ? `updated     ${lastUpdate}` : null,
    launcherLine ? `launcher    ${launcherLine}` : null,
    pids ? `running     pid ${pids}` : "running     not running",
    paths.length ? `apks\n${paths.map((item) => `  ${item}`).join("\n")}` : null,
    permissions.length
      ? `permissions (${permissions.length})\n${permissions.slice(0, 30).map((item) => `  ${item}`).join("\n")}${permissions.length > 30 ? `\n  … ${permissions.length - 30} more` : ""}`
      : null,
    `next        /bypass ${pkg}\n            /attack unpin ${pkg}\n            /module api_calls`,
  ].filter(Boolean).join("\n");
}

async function fridaReady(ctx) {
  try {
    if (ctx.isReview) {
      const payload = await requestApi(ctx.session, `${ctx.base}/device/status`, { timeoutMs: 30000 });
      return Boolean(payload.device?.frida_ready);
    }
    const payload = await requestApi(ctx.session, ctx.base, { timeoutMs: 30000 });
    return Boolean(payload.session?.stats?.frida_ready);
  } catch {
    return false;
  }
}

async function enumerateOverview(ctx) {
  const props = await adbText(ctx, "shell getprop");
  const all = await adbText(ctx, "shell pm list packages");
  const third = await adbText(ctx, "shell pm list packages -3");
  const focus = await adbText(ctx, "shell dumpsys activity activities");
  const identity = await adbText(ctx, "shell id");
  const prop = (name) => dumpValue(props.text, new RegExp(`\\[${name}\\]: \\[([^\\]]*)\\]`));
  const allPkgs = packageNames(all.text);
  const thirdPkgs = packageNames(third.text);
  const systemCount = Math.max(0, allPkgs.length - thirdPkgs.length);
  const appProcesses = (await appProcessLines(ctx)).slice(0, 80);
  let fg = foregroundFrom(focus.text);
  if (!fg) {
    const window = await adbText(ctx, "shell dumpsys window displays");
    fg = foregroundFrom(window.text);
  }
  const rooted = /uid=0\(root\)/.test(identity.text);
  const frida = await fridaReady(ctx);
  return [
    `device      ${prop("ro.product.model") || prop("ro.product.device") || "unknown"} · Android ${prop("ro.build.version.release") || "?"} (SDK ${prop("ro.build.version.sdk") || "?"}) · ${prop("ro.product.cpu.abi") || "?"}`,
    `root        ${rooted ? "yes" : "no"} · frida-server ${frida ? "running" : "not started"}`,
    `foreground  ${fg || "unknown"}`,
    `packages    ${allPkgs.length} installed · ${thirdPkgs.length} third-party · ${systemCount} system`,
    "",
    "third-party apps",
    ...(thirdPkgs.length ? thirdPkgs.slice(0, 120).map((pkg) => `  ${pkg}${ctx.session.labelCache.get(pkg) ? `  — ${ctx.session.labelCache.get(pkg)}` : ""}`) : ["  (none)"]),
    thirdPkgs.length > 120 ? `  … ${thirdPkgs.length - 120} more (use /apps <filter>)` : null,
    "",
    "running app processes",
    ...(appProcesses.length ? appProcesses.map((line) => `  ${line}`) : ["  (none)"]),
    "",
    "next        /enumerate <package|name>  ·  /apps <filter>  ·  /running  ·  /foreground",
  ].filter((line) => line !== null).join("\n");
}

async function enumerateQuery(ctx, query) {
  const { matches } = await resolvePackages(ctx, query);
  if (!matches.length) {
    return `No package matched "${query}".\nRun /apps to list installed packages, or /labels ${query} to search app labels.`;
  }
  if (matches.length > 1) {
    const rows = matches.slice(0, 60).map((pkg) => `  ${pkg}${ctx.session.labelCache.get(pkg) ? `  — ${ctx.session.labelCache.get(pkg)}` : ""}`);
    return `${matches.length} matches for "${query}":\n${rows.join("\n")}${matches.length > 60 ? `\n  … ${matches.length - 60} more` : ""}\n\nUse /enumerate <exact.package>.`;
  }
  return enumerateApp(ctx, matches[0]);
}

async function labelSearch(ctx, query) {
  const { all, third } = await collectPackages(ctx);
  const packages = (third.length ? third : all);
  const candidates = [...packages]
    .sort((a, b) => Number(ctx.session.labelCache.has(a)) - Number(ctx.session.labelCache.has(b)))
    .slice(0, 12);
  const rows = [];
  for (const pkg of candidates) {
    const label = ctx.session.labelCache.get(pkg) || await pullAppLabel(ctx, pkg);
    if (label) rows.push({ pkg, label });
  }
  for (const [pkg, label] of ctx.session.labelCache) {
    if (!rows.some((row) => row.pkg === pkg)) rows.push({ pkg, label });
  }
  const q = String(query || "").trim().toLowerCase();
  const matches = rows.filter(({ pkg, label }) => !q || label.toLowerCase().includes(q) || pkg.toLowerCase().includes(q));
  const output = matches.length
    ? matches.map(({ pkg, label }) => `${label}  —  ${pkg}`).join("\n")
    : `No label matched "${query}".`;
  return `${output}\n\nSearched ${candidates.length} third-party app${candidates.length === 1 ? "" : "s"}${third.length > candidates.length ? ` of ${third.length}` : ""}.`;
}

async function refreshFridaScripts(ctx) {
  let remote = [];
  try { remote = await ctx.onFridaScripts(); } catch { remote = []; }
  const map = new Map(FRIDA_SCRIPTS.map(([name, label]) => [name, {
    name, label, source: "builtin", path: `/app/frida/${name}`,
  }]));
  for (const entry of Array.isArray(remote) ? remote : []) {
    const name = String(typeof entry === "string" ? entry : entry?.name || "").trim();
    if (!name || !/\.js$/i.test(name)) continue;
    const existing = map.get(name);
    const source = existing?.source || (entry?.source === "uploaded" ? "uploaded" : "builtin");
    map.set(name, {
      name,
      label: existing?.label || (source === "uploaded" ? "Uploaded payload" : name.replace(/\.js$/i, "")),
      source,
      path: entry?.path || existing?.path || (source === "uploaded" ? `/data/frida-payloads/${name}` : `/app/frida/${name}`),
      size: Number(entry?.size) || existing?.size || 0,
    });
  }
  return [...map.values()].sort((a, b) => (a.source === b.source ? a.name.localeCompare(b.name) : a.source === "builtin" ? -1 : 1));
}

async function stopFridaScript(ctx, pkgArg) {
  const pkg = String(pkgArg || ctx.session.fridaPackage || ctx.defaultPackage || "").trim();
  const wasRunning = Boolean(ctx.session.fridaLogPath);
  if (/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
    await ctx.onFridaStop(pkg).catch(() => {});
  }
  if (wasRunning) {
    let output = "";
    try {
      const result = await ctx.onExec(`sh -c "tail -c 20000 ${ctx.session.fridaLogPath}"`);
      output = result?.stdout || "";
    } catch { /* log may already be gone */ }
    await ctx.recordActivity({
      kind: "frida",
      label: `Frida ${ctx.session.fridaRunLabel} stopped`,
      command: `stop ${pkg}`,
      stdout: output,
      status: "stopped",
      log_path: ctx.session.fridaLogPath,
    });
  }
  ctx.session.fridaLogPath = "";
  return pkg;
}

async function startFridaSession(ctx, scriptNames, pkg, seconds) {
  const duration = Math.max(30, Math.min(1800, Number(seconds) || 300));
  const names = (Array.isArray(scriptNames) ? scriptNames : [scriptNames])
    .map((name) => String(name || "").trim())
    .filter(Boolean);
  if (!names.length) throw new Error("Select at least one Frida script.");
  const available = await refreshFridaScripts(ctx);
  const resolved = names.map((name) => {
    const item = available.find((script) => script.name === name);
    if (!item) throw new Error(`Unknown script ${name}. Upload it in the Frida scripts panel first, or run /payloads to list available scripts.`);
    return item;
  });
  const label = resolved.map((item) => item.name).join(" + ");
  const logStem = resolved.map((item) => item.name.replace(/\.js$/i, "")).join("-").slice(0, 48);
  const fallbackLog = `/data/frida-logs/frida-${logStem}-${Date.now()}.log`;
  const command = `frida -U -f ${pkg} ${resolved.map((item) => `-l ${item.path}`).join(" ")} -q -t ${duration}`;
  if (ctx.session.fridaLogPath) {
    await stopFridaScript(ctx, pkg).catch(() => null);
  }
  const result = await ctx.onFridaChain(pkg, resolved.map((item) => item.name), duration);
  const logPath = result?.log || fallbackLog;
  ctx.session.fridaLogPath = logPath;
  ctx.session.fridaRunLabel = label;
  ctx.session.fridaPackage = pkg;
  await ctx.recordActivity({
    kind: "frida",
    label: `Frida ${label}`,
    command,
    stdout: result?.stdout || "",
    stderr: result?.stderr || "",
    exit_code: result?.exit_code ?? 0,
    log_path: logPath,
    status: "running",
    meta: { scripts: resolved.map((item) => item.name), package: pkg, duration, mode: result?.mode || null },
  });
  return { ...result, logPath, command };
}

async function unpinDevice(ctx, pkgArg) {
  const pkg = String(pkgArg || ctx.session.fridaPackage || ctx.defaultPackage || "").trim();
  if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
    throw new Error("Install an APK first, or pass a valid package: /attack unpin <package>.");
  }
  await ctx.onProxy("start");
  await ctx.onFrida("start");
  const safe = pkg.replace(/[^A-Za-z0-9._-]/g, "_");
  const log = `/data/frida-logs/frida-unpin-${safe}.log`;
  const command = [
    "mkdir -p /data/frida-logs",
    `: > ${log}`,
    `pkill -f 'frida -U -f ${pkg}' || true`,
    `pkill -f 'frida -U -n ${pkg}' || true`,
    `adb shell am force-stop ${pkg}`,
    `nohup frida -U -f ${pkg} -l /app/frida/bypass.js -l /app/frida/ssl-unpinning.js -l /app/frida/native-ssl-unpinning.js -q -t 300 > ${log} 2>&1 &`,
  ].join("; ");
  await ctx.onExec(command);
  ctx.session.unpinPackage = pkg;
  return { ok: true, package: pkg, log, mode: "spawn" };
}

async function stopUnpinDevice(ctx) {
  const pkg = String(ctx.session.unpinPackage || ctx.session.fridaPackage || ctx.defaultPackage || "").trim();
  if (/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
    await ctx.onExec(`pkill -f 'frida -U -f ${pkg}' || true; pkill -f 'frida -U -n ${pkg}' || true`).catch(() => {});
  }
  ctx.session.unpinPackage = "";
  return { ok: true };
}

async function runAttack(ctx, action, args) {
  const render = (result) => result?.stdout || result?.stderr || summarize(result ?? {});
  const record = (label, result, status) => ctx.recordActivity({
    kind: "attack",
    label,
    command: `/attack ${[action, ...args].filter(Boolean).join(" ")}`,
    stdout: summarize(result ?? {}),
    stderr: result?.stderr || "",
    exit_code: result?.exit_code ?? null,
    log_path: result?.log || "",
    status: status || result?.status || (result?.ok === false ? "failed" : "completed"),
  });
  if (action === "root") {
    const result = await ctx.onRoot();
    await record("Root device", result);
    return render(result);
  }
  if (action === "unroot") {
    const result = await ctx.onUnroot();
    await record("Unroot device", result);
    return render(result);
  }
  if (action === "frida-on" || action === "frida-off") {
    const result = await ctx.onFrida(action === "frida-on" ? "start" : "stop");
    await record(action === "frida-on" ? "Start frida-server" : "Stop frida-server", result);
    return render(result) || (action === "frida-on" ? "frida-server starting" : "frida-server stopped");
  }
  if (action === "unpin") {
    const pkg = String(args[0] || ctx.session.fridaPackage || ctx.defaultPackage || "").trim() || await detectForegroundPackage(ctx);
    const result = await unpinDevice(ctx, pkg);
    await record("SSL pinning bypass", result, "running");
    return `unpin started for ${result?.package || pkg || "the app"}${result?.log ? `\nlog ${result.log}` : ""}`;
  }
  if (action === "unpin-stop") {
    const result = await stopUnpinDevice(ctx);
    await record("Stop SSL pinning bypass", result);
    return "unpin stopped";
  }
  if (action === "components") {
    const result = await ctx.onComponents(ctx.defaultPackage);
    await record("Scan components", result);
    return summarize(result?.components || result || {});
  }
  if (action === "fuzz") {
    const kind = String(args[0] || "activity").toLowerCase();
    const plural = kind === "activity" ? "activities" : kind === "service" ? "services" : kind === "receiver" ? "receivers" : "providers";
    const pkg = String(ctx.session.fridaPackage || ctx.defaultPackage || "").trim();
    if (!pkg) throw new Error("Install an APK on this device first, or pass a package with /use.");
    const result = await ctx.onFuzzComponents(kind, pkg);
    await record(`Fuzz ${plural}`, result);
    return summarize(result?.results || result || {});
  }
  throw new Error(`Unknown attack ${action}. Try /help.`);
}

async function runTemplate(ctx, template, args) {
  const opts = {};
  const rest = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (["--package", "-p"].includes(arg) && args[index + 1]) {
      opts.package = args[index + 1];
      index += 1;
      continue;
    }
    if (["--apk", "-a"].includes(arg) && args[index + 1]) {
      opts.apk = args[index + 1];
      index += 1;
      continue;
    }
    rest.push(arg);
  }
  let pkg = String(opts.package || rest[0] || ctx.session.fridaPackage || ctx.defaultPackage || "").trim();
  if (!pkg && (template.required || []).includes("package")) pkg = await detectForegroundPackage(ctx);
  let apk = String(opts.apk || rest[1] || template.defaults?.apk || "").trim();
  let tempApk = "";
  const wantsApk = (template.steps || []).some((step) => String(step.command || "").includes("${apk}"));
  if (!apk && wantsApk && pkg) {
    const paths = linesOf((await adbText(ctx, `shell pm path ${pkg}`)).text).map((line) => line.replace(/^package:/, "").trim());
    const deviceApk = paths.find((item) => item.endsWith("/base.apk")) || paths[0];
    if (deviceApk) {
      const safe = pkg.replace(/[^A-Za-z0-9._-]/g, "_");
      tempApk = `/tmp/logicproxy-${safe}.apk`;
      const pulled = await ctx.onAdb(`pull ${deviceApk} ${tempApk}`);
      if ((pulled?.exit_code ?? 1) === 0) apk = tempApk;
    }
  }
  const values = { package: pkg, apk, runnerCwd: ctx.runnerCwd, deviceCwd: "/" };
  for (const key of template.required || []) {
    if (!values[key]) throw new Error(`Missing ${key}. Usage: ${template.usage}`);
  }
  const render = (text) => String(text || "").replace(/\$\{(\w+)\}/g, (match, key) => (
    values[key] != null && values[key] !== "" ? values[key] : match
  ));
  const blocks = [];
  try {
    for (const step of template.steps || []) {
      if (step.kind === "exec" && !values.apk && String(step.command || "").includes("${apk}")) {
        blocks.push(`$ ${render(step.command)}\n(skipped: no APK path; pass --apk <path>)`);
        continue;
      }
      const rendered = render(step.command);
      let result;
      if (step.kind === "exec") {
        result = await ctx.onExec(`cd ${quotePath(ctx.runnerCwd)} && ${rendered}`);
      } else {
        const deviceCommand = rendered.replace(/^adb\s+/i, "").replace(/^shell\s+/i, "");
        result = await ctx.onAdb(deviceCommand.startsWith("shell ") ? deviceCommand : `shell ${deviceCommand}`);
      }
      blocks.push(`$ ${rendered}\n${result?.stdout || result?.stderr || "(no output)"}`.trim());
    }
    const output = blocks.join("\n\n");
    await ctx.recordActivity({
      kind: "recon",
      label: template.name,
      command: `/${template.name}`,
      stdout: output,
      status: "completed",
    });
    return done(output);
  } finally {
    if (tempApk) await ctx.onExec(`rm -f ${quotePath(tempApk)}`).catch(() => {});
  }
}

function scheduleModuleResult(ctx, moduleId, moduleLabel) {
  void (async () => {
    for (let attempt = 0; attempt < 240; attempt += 1) {
      await sleep(5000);
      if (!ctx.session.alive) return;
      let status;
      try { status = await ctx.onModuleStatus(); } catch { continue; }
      const list = status?.modules || status?.result?.modules || [];
      const entry = list.find((item) => item.id === moduleId);
      if (!entry || ["queued", "running", "pending"].includes(entry.status)) continue;
      await ctx.recordActivity({
        kind: "module",
        label: `${moduleLabel} result`,
        command: `/module ${moduleId}`,
        stdout: summarize(entry),
        status: entry.status,
        meta: { module: moduleId },
      });
      return;
    }
  })().catch(() => null);
}

function activityLines(activity) {
  return activity.slice(-40).map((item) => {
    const state = item.status || (item.exit_code === 0 ? "exit 0" : item.exit_code != null ? `exit ${item.exit_code}` : "");
    return `${item.ts || ""} [${item.kind || "log"}] ${item.command || item.label || ""}${state ? `  (${state})` : ""}`;
  });
}

async function executeCommand(ctx, rawName, args) {
  const name = String(rawName || "").trim().toLowerCase();
  if (name === "tools" || name === "toolbox") {
    const command = "which adb aapt aapt2 apktool jadx apkanalyzer zipalign apksigner bundletool frida frida-ps objection mitmdump mitmproxy sqlite3 openssl unzip curl strings readelf 2>&1";
    try {
      const result = await ctx.onExec(command);
      const output = result?.stdout || result?.stderr || "No runner tools found.";
      await ctx.recordActivity({ kind: "recon", label: "Runner tools", command: "/tools", stdout: output, status: result?.exit_code === 0 ? "completed" : "partial" });
      return done(output);
    } catch {
      const output = ["adb", "aapt", "aapt2", "apktool", "jadx", "apkanalyzer", "zipalign", "apksigner", "bundletool", "frida", "frida-ps", "objection", "mitmdump", "mitmproxy", "sqlite3", "openssl", "unzip", "curl", "strings", "readelf"].join("\n");
      return done(output);
    }
  }
  if (name === "enumerate" || name === "enum" || name === "recon") {
    const query = args.join(" ").trim();
    const output = query ? await enumerateQuery(ctx, query) : await enumerateOverview(ctx);
    await ctx.recordActivity({ kind: "recon", label: query ? `Enumerate ${query}` : "Enumerate device", command: `/${name}${query ? ` ${query}` : ""}`, stdout: output, status: "completed" });
    return done(output);
  }
  if (name === "apps" || name === "packages" || name === "pkgs") {
    const includeSystem = args.includes("--system");
    const filter = args.filter((arg) => !arg.startsWith("--")).join(" ").toLowerCase();
    const result = await adbText(ctx, includeSystem ? "shell pm list packages" : "shell pm list packages -3");
    const allPackages = packageNames(result.text);
    const packages = filter ? allPackages.filter((pkg) => pkg.toLowerCase().includes(filter)) : allPackages;
    return done(`${packages.length} package${packages.length === 1 ? "" : "s"}${includeSystem ? " (all)" : " (third-party)"}\n${packages.join("\n")}`);
  }
  if (name === "running" || name === "ps-apps") {
    const rows = await appProcessLines(ctx);
    return done(rows.length ? rows.join("\n") : "No app processes are running.");
  }
  if (name === "foreground" || name === "fg") {
    const focus = await adbText(ctx, "shell dumpsys activity activities");
    let value = foregroundFrom(focus.text);
    if (!value) {
      const window = await adbText(ctx, "shell dumpsys window displays");
      value = foregroundFrom(window.text);
    }
    return done(value || "No foreground activity.");
  }
  if (name === "device" || name === "device-info" || name === "deviceinfo") {
    const props = await adbText(ctx, "shell getprop");
    const identity = await adbText(ctx, "shell id");
    const selinux = await adbText(ctx, "shell getenforce");
    const get = (key) => dumpValue(props.text, new RegExp(`\\[${key}\\]: \\[([^\\]]*)\\]`));
    const output = [
      `model        ${get("ro.product.manufacturer")} ${get("ro.product.model")}`.trim(),
      `device       ${get("ro.product.device")} · ${get("ro.product.name")}`,
      `android      ${get("ro.build.version.release")} (SDK ${get("ro.build.version.sdk")})`,
      `build        ${get("ro.build.id")} · ${get("ro.build.type")} · ${get("ro.build.tags")}`,
      `abi          ${get("ro.product.cpu.abi")}`,
      `security     ${get("ro.build.version.security_patch")}`,
      `fingerprint  ${get("ro.build.fingerprint")}`,
      `selinux      ${selinux.text.trim() || "unknown"}`,
      `root         ${/uid=0\(root\)/.test(identity.text) ? "yes" : "no"}`,
      `debuggable   ${get("ro.debuggable")} · secure ${get("ro.secure")} · adb-secure ${get("ro.adb.secure")}`,
      `frida        ${await fridaReady(ctx) ? "running" : "not started"}`,
    ].join("\n");
    await ctx.recordActivity({ kind: "recon", label: "Device information", command: `/${name}`, stdout: output, status: "completed" });
    return done(output);
  }
  if (name === "network" || name === "net" || name === "netinfo") {
    const addr = await adbText(ctx, "shell ip -o addr");
    const route = await adbText(ctx, "shell ip route");
    const dns = await adbText(ctx, "shell getprop net.dns1");
    const proxy = await adbText(ctx, "shell settings get global http_proxy");
    let listeners = await adbText(ctx, "shell ss -lntu");
    if (!listeners.text.trim()) listeners = await adbText(ctx, "shell netstat -lntu");
    const hosts = await adbText(ctx, "shell cat /etc/hosts");
    const output = [
      "addresses",
      ...linesOf(addr.text).map((line) => `  ${line}`),
      "routes",
      ...linesOf(route.text).map((line) => `  ${line}`),
      `dns          ${dns.text.trim() || "unset"}`,
      `http proxy   ${proxy.text.trim() || "unset"}`,
      "listening",
      ...linesOf(listeners.text).slice(0, 40).map((line) => `  ${line}`),
      "hosts",
      ...linesOf(hosts.text).map((line) => `  ${line}`),
    ].join("\n");
    await ctx.recordActivity({ kind: "recon", label: "Network information", command: `/${name}`, stdout: output, status: "completed" });
    return done(output);
  }
  if (name === "components" || name === "component") {
    const result = await ctx.onComponents(ctx.defaultPackage);
    const components = result?.components || result || {};
    const kinds = [["activities", "activity"], ["services", "service"], ["receivers", "receiver"], ["providers", "provider"]];
    const rows = [];
    for (const [key, label] of kinds) {
      for (const component of components[key] || []) {
        rows.push(`${label.padEnd(9)} ${component.exported ? "exported" : "internal "} ${component.name}`);
      }
    }
    const output = rows.length ? rows.slice(0, 200).join("\n") + (rows.length > 200 ? `\n… ${rows.length - 200} more` : "") : "No components found.";
    await ctx.recordActivity({ kind: "recon", label: "Component enumeration", command: `/${name}`, stdout: output, status: "completed" });
    return done(output);
  }
  if (name === "files" || name === "appfiles") {
    const pkg = String(args[0] || ctx.session.fridaPackage || ctx.defaultPackage || "").trim();
    if (!pkg) throw new Error("Usage: /files <package> (or /use <package> first).");
    const result = await adbText(ctx, `shell ls -la /data/data/${pkg}`);
    const output = result.text || result.stderr || "No output.";
    await ctx.recordActivity({ kind: "recon", label: `Files ${pkg}`, command: `/${name}${args[0] ? ` ${args[0]}` : ""}`, stdout: output, status: "completed" });
    return done(output);
  }
  if (name === "use" || name === "select") {
    const pkg = String(args[0] || "").trim();
    if (!pkg) throw new Error("Usage: /use com.example.app");
    ctx.session.fridaPackage = pkg;
    return done(`selected ${pkg}. /bypass, /frida, and /attack unpin will use it.`);
  }
  if (name === "labels" || name === "label") {
    return done(await labelSearch(ctx, args.join(" ").trim()));
  }
  if (name === "scripts" || name === "list") {
    return done(`${FRIDA_SCRIPTS.map(([file, label]) => `${file.padEnd(24)} ${label}`).join("\n")}\n\n${ANDROID_SCAN_MODULES.map((module) => `${module.id.padEnd(24)} ${module.label}`).join("\n")}`);
  }
  if (name === "payloads" || name === "uploaded-scripts") {
    const list = await refreshFridaScripts(ctx);
    const output = list.length
      ? list.map((item) => `${item.source === "uploaded" ? "custom " : "builtin"} ${item.name.padEnd(28)} ${item.label || ""}`).join("\n")
      : "No Frida scripts found.";
    return done(output);
  }
  if (name === "chain") {
    const rest = [...args];
    let seconds = 300;
    const secondsIndex = rest.findIndex((arg) => arg === "--secs" || arg === "-s");
    if (secondsIndex >= 0) {
      seconds = rest[secondsIndex + 1];
      rest.splice(secondsIndex, 2);
    }
    const pkg = String(rest.shift() || ctx.session.fridaPackage || ctx.defaultPackage || "").trim() || await detectForegroundPackage(ctx);
    const scripts = rest.filter(Boolean);
    if (!pkg || !scripts.length) {
      throw new Error("Usage: /chain <package> <script> [script...] [--secs N]. Upload custom scripts in the Frida panel first.");
    }
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
      throw new Error("Enter a package name, e.g. com.example.app.");
    }
    const result = await startFridaSession(ctx, scripts, pkg, seconds);
    return done(`started chain ${scripts.join(" + ")} on ${pkg}\nlog ${result.logPath}`, {
      stderr: result?.stderr || "",
      exit_code: result?.exit_code ?? 0,
    });
  }
  if (name === "bypass" || name === "run" || name === "frida") {
    const isBypass = name === "bypass";
    const script = isBypass ? "bypass.js" : args[0];
    const pkgArg = isBypass ? args[0] : args[1];
    const seconds = isBypass ? args[1] : args[2];
    if (!script) return done(FRIDA_SCRIPTS.map(([file, label]) => `${file.padEnd(24)} ${label}`).join("\n"));
    const pkg = String(pkgArg || ctx.session.fridaPackage || ctx.defaultPackage || "").trim() || await detectForegroundPackage(ctx);
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
      throw new Error("No package. Usage: /bypass com.example.app (or /packages to find it).");
    }
    const result = await startFridaSession(ctx, script, pkg, seconds || 300);
    return done(`started ${script} on ${pkg}\nlog ${result.logPath}`, {
      stderr: result?.stderr || "",
      exit_code: result?.exit_code ?? 0,
    });
  }
  if (name === "stop" || name === "kill") {
    const pkg = await stopFridaScript(ctx, args[0]);
    return done(pkg ? `stopped ${pkg} and saved the log` : "No package to stop.");
  }
  if (name === "log") {
    if (!ctx.session.fridaLogPath) throw new Error("No script log yet. Start one with /bypass <package>.");
    const result = await ctx.onExec(`sh -c "tail -c 20000 ${ctx.session.fridaLogPath}"`);
    return fromExec(result);
  }
  if (name === "ps" || name === "apps-ps") {
    const result = await ctx.onExec("frida-ps -U");
    return fromExec(result);
  }
  if (name === "frida-on" || name === "frida-start") {
    return done(await runAttack(ctx, "frida-on", []));
  }
  if (name === "frida-off" || name === "frida-stop") {
    return done(await runAttack(ctx, "frida-off", []));
  }
  if (name === "root" || name === "unroot" || name === "unpin") {
    return done(await runAttack(ctx, name, args));
  }
  if (name === "proxy") {
    const address = String(args[0] || "").trim();
    if (!/^[A-Za-z0-9_.-]+:\d{1,5}$/.test(address)) throw new Error("Usage: /proxy 10.0.2.2:8888");
    const result = await ctx.onSetProxy(address);
    await ctx.recordActivity({ kind: "attack", label: "Set proxy", command: `/proxy ${address}`, stdout: summarize(result ?? {}), status: "completed" });
    return done(`proxy ${address}`);
  }
  if (name === "ca") {
    const result = await ctx.onCa();
    await ctx.recordActivity({ kind: "attack", label: "Install proxy CA", command: "/ca", stdout: summarize(result ?? {}), status: result?.installed === false ? "failed" : "completed" });
    return done(summarize(result ?? {}));
  }
  if (name === "attack") {
    return done(await runAttack(ctx, String(args[0] || "").toLowerCase(), args.slice(1)));
  }
  if (name === "modules" || name === "module") {
    if (!args[0] || ["list", "ls"].includes(String(args[0]).toLowerCase())) {
      return done(ANDROID_SCAN_MODULES.map((module) => `${module.id.padEnd(24)} ${module.label}${module.requires ? `  (${module.requires})` : ""}`).join("\n"));
    }
    const module = findModule(args[0]);
    if (!module) throw new Error(`Unknown module ${args[0]}. /modules lists them.`);
    const allowStateChanging = args.includes("--state-changing") || args.includes("state-changing");
    const result = await ctx.onModule(module.id, allowStateChanging);
    await ctx.recordActivity({
      kind: "module",
      label: module.label,
      command: `/module ${module.id}${allowStateChanging ? " --state-changing" : ""}`,
      stdout: summarize(result || {}),
      status: result?.status || "running",
      meta: { module: module.id, allow_state_changing: allowStateChanging },
    });
    scheduleModuleResult(ctx, module.id, module.label);
    return done(`started ${module.id} (${module.label})\nstatus: /module-status ${module.id}`);
  }
  if (name === "module-status" || name === "module-result") {
    const status = await ctx.onModuleStatus();
    const list = status?.modules || status?.result?.modules || [];
    const filter = String(args[0] || "").toLowerCase();
    const rows = (filter ? list.filter((module) => module.id === filter) : list)
      .map((module) => `${String(module.id).padEnd(24)} ${module.status || "queued"}${module.reason ? `  ${module.reason}` : ""}`);
    const output = rows.join("\n") || "No module status available yet.";
    const statusName = status?.status || "";
    if (statusName && !["running", "queued", "paused", "idle"].includes(statusName)) {
      await ctx.recordActivity({
        kind: "module",
        label: "Module status snapshot",
        command: `/module-status${filter ? ` ${filter}` : ""}`,
        stdout: output,
        status: statusName,
      });
    }
    return done(output);
  }
  if (name === "history" || name === "activity") {
    const activity = await ctx.activityList();
    return done(activityLines(activity).join("\n") || "No activity recorded yet.");
  }
  if (name === "clear-history" || name === "activity-clear") {
    await ctx.clearActivity();
    return done("Activity cleared.");
  }
  if (name === "help" || name === "?") {
    return done(slashHelp());
  }
  const template = DEVICE_SLASH_TEMPLATES.find((item) => item.name === name || (item.aliases || []).includes(name));
  if (template) return runTemplate(ctx, template, args);
  throw new Error(`Unknown command /${name}. Try /help.`);
}

export async function runTerminalSlashCommand(session, { command, args = [] } = {}) {
  const ctx = createContext(session);
  const rawName = String(command || "").trim().replace(/^\/+/, "").toLowerCase();
  if (!rawName) throw new Error("Usage: /help");
  const list = Array.isArray(args) ? args.map((value) => String(value)) : [];
  return executeCommand(ctx, rawName, list);
}
