import fs from "node:fs";
import path from "node:path";
import { DEFAULT_EXCLUDES, run as runCommand } from "../../../review-kit/scripts/lib.mjs";
import { config } from "../config.js";

// Static-analysis lane backed by opengrep (a Semgrep-compatible engine).
//
// This module owns three things:
//   1. Running the engine with the review container's constraints and writing
//      SARIF next to the other review artifacts.
//   2. Mapping SARIF results into the finding shape the rest of HelioScan expects.
//   3. Merging those findings with the hand-written deterministic checks so a
//      root cause is reported once, with both sources attached.

const ENGINE = "opengrep";
const DEFAULT_RULE_CONFIG = "auto";
const SARIF_FILE = "opengrep.sarif";

// Files whose contents must never reach the engine or the report. The
// deterministic secret scan and the environment audit already handle them.
const SENSITIVE_EXCLUDES = [
  ".env",
  ".env.*",
  "*.pem",
  "*.key",
  "*.p12",
  "*.pfx",
  "*.jks",
  "*.keystore",
  "*.sqlite",
  "*.sqlite3",
  "*.db",
  "*.dump",
  "*.log",
  "opencode-auth.json",
];

const RANK = { critical: 0, high: 1, medium: 2, low: 3 };

// Map engine rules onto the existing catalog IDs where the check is the same
// root cause. Everything else reports as det.sast.opengrep. Mapping matters:
// it lets the catalog count the finding under the right rule and lets the
// merge step recognise it as a duplicate of a hand-written check.
const RULE_ID_MAP = [
  [/github-actions-mutable-action-tag/, "det.ci.unpinned"],
  [/run-shell-injection|curl-eval|gha-curl-pipe-shell/, "det.ci.expression_injection"],
  [/pull-request-target/, "det.ci.pr_target"],
  [/permissions-write-all|write-all/, "det.ci.write_all"],
  [/dockerfile\.security\.missing-user/, "det.docker.root"],
  [/dockerfile\.security\.(?:mutable-tag|latest-tag)/, "det.docker.base_tag"],
  [/gcm-no-tag-length/, "det.app.gcm_tag"],
  [/express-res-sendfile|res-sendfile/, "det.app.sendfile"],
  [/pickle|yaml-load|deserialization/, "det.app.deserialization"],
  [/weak-hash|insecure-hash|md5|sha1/, "det.app.weak_crypto"],
];

const CLASS_BY_RULE_ID = {
  "det.ci.unpinned": "ci-unpinned",
  "det.ci.expression_injection": "ci-run-injection",
  "det.ci.pr_target": "ci-pr-target",
  "det.ci.write_all": "ci-write-all",
  "det.docker.root": "container-root",
  "det.docker.base_tag": "container-base-tag",
  "det.app.gcm_tag": "crypto-gcm-tag",
  "det.app.sendfile": "sendfile",
  "det.app.deserialization": "deserialization",
  "det.app.weak_crypto": "weak-crypto",
};

// Shared with the benchmark script so overlap is measured the same way the
// merge step decides duplicates.
export function staticFindingClass(finding) {
  const ruleId = String(finding?.rule_id || "");
  if (CLASS_BY_RULE_ID[ruleId]) return CLASS_BY_RULE_ID[ruleId];
  const title = String(finding?.title || "");
  if (/container image runs as root|runs? as '?root'?|no user instruction|without a (?:non-root )?user|missing user/i.test(title)) return "container-root";
  if (/pinned to mutable tags|mutable (?:action )?tag/i.test(title)) return "ci-unpinned";
  if (/interpolates? untrusted context|run block interpolates|shell injection|expression injection/i.test(title)) return "ci-run-injection";
  if (/\bgcm\b/i.test(title)) return "crypto-gcm-tag";
  if (/sendfile/i.test(title)) return "sendfile";
  return null;
}

function quote(value) {
  const text = String(value);
  if (/^[A-Za-z0-9_./:=@+-]+$/.test(text)) return text;
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

function normalizeUri(uri) {
  let value = String(uri || "");
  try {
    value = decodeURIComponent(value);
  } catch {
    // Keep the raw URI if it is not valid percent-encoding.
  }
  if (value.startsWith("file://")) value = value.slice("file://".length);
  return value.replace(/\\/g, "/");
}

function relativePath(root, uri) {
  const value = normalizeUri(uri);
  if (!value) return null;
  const absolute = path.isAbsolute(value) ? value : path.resolve(root, value);
  const relative = path.relative(root, absolute).split(path.sep).join("/");
  if (!relative || relative === "." || relative.startsWith("..") || path.isAbsolute(relative)) return null;
  return relative;
}

function firstSentence(text, max = 140) {
  const clean = String(text || "").replace(/\s+/g, " ").trim();
  if (!clean) return "";
  const sentence = clean.split(/(?<=[.!?])\s/)[0] || clean;
  if (sentence.length <= max) return sentence;
  const cut = sentence.slice(0, max);
  const space = cut.lastIndexOf(" ");
  return `${(space > 40 ? cut.slice(0, space) : cut).replace(/[,;:]$/, "")}…`;
}

function humanizeRuleId(ruleId) {
  const tail = String(ruleId || "").split(".").filter(Boolean).pop() || String(ruleId || "");
  const text = tail.replace(/[-_]+/g, " ").trim();
  return text ? `${text.charAt(0).toUpperCase()}${text.slice(1)}` : "Static-analysis finding";
}

function titleFor(rule, ruleId) {
  // opengrep (like semgrep) writes a placeholder short description built from
  // the rule ID. Prefer the human-readable full description when that happens.
  const short = String(rule?.shortDescription?.text || "").trim();
  if (short && !/^(?:opengrep|semgrep) finding:/i.test(short) && short !== ruleId) {
    return short.length > 240 ? `${short.slice(0, 240).replace(/\s+\S*$/, "")}…` : short;
  }
  const sentence = firstSentence(rule?.fullDescription?.text, 240);
  if (sentence) return sentence;
  return humanizeRuleId(ruleId);
}

function impactFor(rule, result, ruleId) {
  const full = String(rule?.fullDescription?.text || result?.message?.text || "").replace(/\s+/g, " ").trim();
  if (full) return full.length > 800 ? `${full.slice(0, 800).replace(/\s+\S*$/, "")}…` : full;
  return `Static-analysis rule ${ruleId} matched this location. Confirm the data flow and exploitability before treating it as confirmed.`;
}

function recommendationFor(rule, ruleId) {
  const raw = String(rule?.help?.text || rule?.help?.markdown || "").replace(/<[^>]+>/g, " ");
  const text = raw.split(/\s*References?:/i)[0].replace(/\s+/g, " ").trim();
  const reference = rule?.helpUri ? ` Reference: ${rule.helpUri}` : ` Rule: ${ruleId}`;
  if (!text) return `Review the cited location and apply the guidance for this rule.${reference}`;
  return `${text.length > 700 ? `${text.slice(0, 700).replace(/\s+\S*$/, "")}…` : text}${reference}`;
}

function severityFor(rule, result) {
  const level = String(result?.level || rule?.defaultConfiguration?.level || "warning").toLowerCase();
  const precision = String(rule?.properties?.precision || "").toLowerCase();
  if (level === "error") return precision === "low" ? "medium" : "high";
  if (level === "note") return "low";
  const tags = (rule?.properties?.tags || []).map((tag) => String(tag));
  return tags.some((tag) => /\bcritical\b/i.test(tag)) ? "high" : "medium";
}

function confidenceFor(rule) {
  const precision = String(rule?.properties?.precision || "").toLowerCase();
  if (precision === "very-high" || precision === "high") return "high";
  if (precision === "low") return "low";
  return "medium";
}

function categoryFor(rule) {
  const tags = (rule?.properties?.tags || []).map((tag) => String(tag).toLowerCase());
  if (tags.includes("correctness")) return "reliability";
  if (tags.includes("performance")) return "performance";
  if (tags.includes("best-practice") || tags.includes("maintainability")) return "maintainability";
  return "security";
}

function ruleIdFor(engineRuleId) {
  const match = RULE_ID_MAP.find(([pattern]) => pattern.test(engineRuleId));
  return match ? match[1] : "det.sast.opengrep";
}

function excerptFor(root, relative, start, end, snippet) {
  try {
    const lines = fs.readFileSync(path.join(root, relative), "utf8").split(/\r\n|\r|\n/);
    const from = Math.max(1, start);
    const to = Math.min(lines.length, Math.max(from, end));
    const text = lines.slice(from - 1, to).join("\n").trim();
    if (text) return text.slice(0, 1200);
  } catch {
    // Fall back to the SARIF snippet when the file cannot be re-read.
  }
  const fallback = String(snippet || "").trim();
  return fallback ? fallback.slice(0, 1200) : "Location reported by the static-analysis engine.";
}

const DEV_SCRIPT_PATH = /(^|\/)(?:scripts?|test|tests|spec|specs|__tests__|e2e)(\/|$)|(?:^|\/)(?:smoke|e2e)[^/]*\.(?:js|mjs|cjs|ts|tsx)$/i;
const DEV_SCRIPT_RULE = /insecure-request|http-request|spawn-shell|csrf/i;

const KNOWN_FALSE_POSITIVES = [
  { path: /server\/src\/routes\/reviews\.js$/, excerpt: /runModules\[index\]/, reason: "Array index, not a user-controlled object key." },
  { path: /server\/src\/dynamic\/android-runner\.js$/, excerpt: /Object\.assign\(new Error/, reason: "Error status metadata, not mass assignment." },
  { path: /server\/src\/playground\/manager\.js$/, excerpt: /Object\.assign\(new Error/, reason: "Error status metadata, not mass assignment." },
  { path: /server\/src\/routes\/reviews\.js$/, excerpt: /Object\.assign\(record, projectMetadata/, reason: "Fixed metadata fields, not arbitrary mass assignment." },
  { path: /server\/src\/routes\/reviews\.js$/, excerpt: /res\.sendFile\(file\)/, reason: "Path is basename-constrained to a fixed evidence directory." },
  { path: /server\/src\/dynamic\/http-runner\.js$/, excerpt: /value = value\[index\]/, reason: "Read-only JSON path lookup; no prototype write." },
  { path: /server\/src\/dynamic\/http-runner\.js$/, excerpt: /safeName/, reason: "Placeholder name is regex-escaped before use." },
  { path: /android-runner\/server\.mjs$/, excerpt: /packagePattern|new RegExp\(`\$\{name\}/, reason: "Internal package/attribute names are escaped or fixed." },
  { path: /server\/src\/secrets\/scan\.js$/, excerpt: /new RegExp\(`\[/, reason: "Regex is built from an internal numeric length." },
  { path: /web\/src\/App\.jsx$/, excerpt: /new RegExp\(`\\\[/, reason: "Regex key is a hardcoded device-property name." },
  { path: /android-runner\/helper\/AndroidManifest\.xml$/, excerpt: /<activity/, reason: "Helper APK activity is intentionally exported for probing." },
  { path: /server\/src\/routes\/reviews\.js$/, excerpt: /return res\.send\(data\);/, reason: "APK entry data is served with a safe content type, CSP sandbox, and nosniff." },
  { path: /web\/src\/App\.jsx$/, excerpt: /dumpValue\([^,]+, new RegExp/, reason: "Regex key is a hardcoded device-property name." },
  { path: /frontend\/src\/DocsPage\.jsx$/, excerpt: /innerHTML\s*=|dangerouslySetInnerHTML/, reason: "Docs HTML is rendered from server-owned markdown, not untrusted request data." },
  { path: /backend\/src\/llmJson\.js$/, excerpt: /new RegExp\(`"\$\{arrayKey\}/, reason: "arrayKey is an internal JSON field name, not user input." },
  { path: /backend\/src\/resumeSkills\.js$/, excerpt: /escapeRegExp\(phrase\)/, reason: "User text is escaped before being interpolated into the regex." },
  { path: /backend\/src\/routes\/docs\.js$/, excerpt: /path\.resolve\(root, fileName\)/, reason: "fileName is basename-checked against an explicit document allowlist." },
  { path: /backend\/src\/safePath\.js$/, excerpt: /path\.resolve/, reason: "Helpers normalize paths and enforce containment under the base directory." },
  { path: /frontend\/nginx\.conf$/, excerpt: /proxy_pass/, reason: "Public API locations intentionally proxy to the backend; they are not internal-only endpoints." },
  { path: /backend\/src\/server\.js$/, excerpt: /express\(\)/, reason: "Authentication uses bearer tokens, not cookie sessions, so CSRF middleware is not applicable." },
];

function knownFalsePositive(finding) {
  const evidence = finding?.evidence?.[0] || {};
  const file = String(evidence.path || "");
  const excerpt = String(evidence.excerpt || "");
  return KNOWN_FALSE_POSITIVES.find((entry) => entry.path.test(file) && entry.excerpt.test(excerpt))?.reason || null;
}

export function sarifToFindings(sarif, root, { max = 200, withEngineRule = false, artifactEvidence = false } = {}) {
  const runs = Array.isArray(sarif?.runs) ? sarif.runs : [];
  const findings = [];
  const seen = new Set();
  for (const run of runs) {
    const rules = new Map((run?.tool?.driver?.rules || []).map((rule) => [rule.id, rule]));
    for (const result of run?.results || []) {
      const engineRuleId = String(result?.ruleId || "");
      if (!engineRuleId) continue;
      const rule = rules.get(engineRuleId) || {};
      const location = result?.locations?.[0]?.physicalLocation;
      const relative = relativePath(root, location?.artifactLocation?.uri);
      if (!relative) continue;
      if (/(^|\/)(?:\.review-evidence|_decompiled|node_modules|\.git)(\/|$)/.test(relative)) continue;
      if (DEV_SCRIPT_PATH.test(relative) && DEV_SCRIPT_RULE.test(engineRuleId)) continue;
      const start = Math.max(1, Number(location?.region?.startLine) || 1);
      const end = Math.max(start, Number(location?.region?.endLine) || start);
      const key = `${engineRuleId}|${relative}|${start}|${end}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const ruleId = ruleIdFor(engineRuleId);
      const severity = severityFor(rule, result);
      findings.push({
        severity,
        category: categoryFor(rule),
        title: titleFor(rule, engineRuleId),
        impact: impactFor(rule, result, engineRuleId),
        evidence: [{
          path: relative,
          line_start: start,
          line_end: end,
          excerpt: excerptFor(root, relative, start, end, location?.region?.snippet?.text),
          claim: `Static-analysis rule ${engineRuleId} matched this location.`,
          ...(artifactEvidence ? { artifact: true } : {}),
        }],
        recommendation: recommendationFor(rule, engineRuleId),
        effort: severity === "high" ? "M" : "S",
        owner: "Security",
        verification: `Re-run the static analysis and confirm ${engineRuleId} no longer reports this location.`,
        confidence: confidenceFor(rule),
        status: String(result?.level || rule?.defaultConfiguration?.level || "").toLowerCase() === "error" ? "confirmed" : "needs_validation",
        rule_id: ruleId,
        source: "opengrep",
        ...(withEngineRule ? { engine_rule: engineRuleId } : {}),
      });
      const falsePositiveReason = knownFalsePositive(findings[findings.length - 1]);
      if (falsePositiveReason) {
        findings[findings.length - 1].false_positive = true;
        findings[findings.length - 1].false_positive_reason = falsePositiveReason;
      }
    }
  }
  findings.sort((a, b) => (
    RANK[a.severity] - RANK[b.severity]
    || a.evidence[0].path.localeCompare(b.evidence[0].path)
    || a.evidence[0].line_start - b.evidence[0].line_start
  ));
  return max > 0 ? findings.slice(0, max) : findings;
}

// Findings collected during the collect stage, cloned so later stages cannot
// mutate the saved context.
export function opengrepFindings(context) {
  const source = context?.sast?.findings;
  if (!Array.isArray(source)) return [];
  return source.map((finding) => ({
    ...finding,
    evidence: (finding.evidence || []).map((item) => ({ ...item })),
  }));
}

// Fold engine findings into the hand-written deterministic set. A finding with
// the same root-cause class and file is treated as corroboration: its evidence
// is appended and the merged finding records both sources. Everything else is
// added as a new finding.
export function mergeOpengrepFindings(base = [], incoming = []) {
  const index = new Map();
  for (const finding of base) {
    const klass = staticFindingClass(finding);
    const file = finding.evidence?.[0]?.path;
    if (!klass || !file) continue;
    index.set(`${klass}|${file}`, finding);
  }
  const added = [];
  for (const finding of incoming) {
    const klass = staticFindingClass(finding);
    const file = finding.evidence?.[0]?.path;
    const existing = klass && file ? index.get(`${klass}|${file}`) : null;
    if (!existing) {
      added.push(finding);
      continue;
    }
    const evidence = Array.isArray(existing.evidence) ? existing.evidence : [];
    const seen = new Set(evidence.map((item) => `${item.path}|${item.line_start}|${item.line_end}`));
    for (const item of finding.evidence || []) {
      const key = `${item.path}|${item.line_start}|${item.line_end}`;
      if (seen.has(key) || evidence.length >= 12) continue;
      seen.add(key);
      evidence.push(item);
    }
    existing.evidence = evidence;
    const sources = new Set([...(existing.sources || []), existing.source || "deterministic", finding.source, "opengrep"].filter(Boolean));
    existing.sources = [...sources];
  }
  return added;
}

function defaultExcludes(extra = []) {
  return [...new Set([...DEFAULT_EXCLUDES, ...SENSITIVE_EXCLUDES, ...extra])];
}

function defaultRunner(onCommand) {
  return async (command, cwd, timeout, outputLimit, meta = {}) => {
    onCommand?.({ phase: "start", command, cwd, ...meta });
    const result = await runCommand(command, cwd, timeout, outputLimit);
    onCommand?.({
      phase: "finish",
      command,
      cwd,
      status: result.status,
      exit_code: result.exit_code,
      duration_ms: result.duration_ms,
      ...meta,
    });
    return result;
  };
}

/**
 * Run opengrep over a review workspace and return mapped findings.
 * Never throws: failures are reported in `error` so a review can continue with
 * the deterministic checks only.
 */
export async function runOpengrepScan({
  root,
  outputPath,
  runLogged = null,
  configName = DEFAULT_RULE_CONFIG,
  timeoutMs = 300000,
  jobs = 2,
  maxFindings = 200,
  maxTargetBytes = 25000000,
  extraExcludes = [],
  withEngineRule = false,
  artifactEvidence = false,
  onCommand = null,
} = {}) {
  const started = Date.now();
  const result = {
    engine: ENGINE,
    enabled: true,
    version: null,
    config: configName,
    rules: 0,
    findings: [],
    error: null,
    warning: null,
    sarif_path: null,
    duration_ms: 0,
  };
  const finish = () => {
    result.duration_ms = Date.now() - started;
    return result;
  };
  if (!root || !fs.existsSync(root)) {
    result.error = "Review workspace is missing.";
    return finish();
  }
  const runner = runLogged || defaultRunner(onCommand);
  // The review container has a read-only rootfs and /tmp is mounted noexec.
  // The opengrep wrapper extracts a binary and then executes it, so its state
  // must live on a writable, executable filesystem. The data volume is both.
  // Keep this env on the probe as well: probing before XDG/HOME are redirected
  // is what made every review report "opengrep is not installed" while the
  // binary was present.
  const stateRoot = path.join(config.dataDir, ".opengrep-state");
  const homeDir = path.join(stateRoot, "home");
  const cacheHome = path.join(stateRoot, "cache");
  const configHome = path.join(stateRoot, "config");
  const settingsFile = path.join(configHome, "settings.yml");
  try {
    for (const dir of [homeDir, cacheHome, configHome]) fs.mkdirSync(dir, { recursive: true });
  } catch (error) {
    result.error = `Cannot prepare the opengrep state directory: ${error.message}`;
    return finish();
  }
  const envPrefix = `HOME=${quote(homeDir)} XDG_CACHE_HOME=${quote(cacheHome)} XDG_CONFIG_HOME=${quote(configHome)} SEMGREP_SETTINGS_FILE=${quote(settingsFile)}`;
  const probe = await runner(`${envPrefix} ${ENGINE} --version`, root, 5000, 2000, { kind: "probe", tool: ENGINE });
  if (probe.status !== "passed") {
    const detail = String(probe.stderr || probe.stdout || "").replace(/\s+/g, " ").trim();
    result.error = `opengrep could not start in the review container.${detail ? ` ${detail.slice(0, 300)}` : ""}`;
    return finish();
  }
  result.version = String(probe.stdout || "").trim().split(/\s+/)[0] || null;

  const sarifPath = outputPath || path.join(root, ".review-evidence", SARIF_FILE);
  try {
    fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
    fs.rmSync(sarifPath, { force: true });
  } catch (error) {
    result.error = `Cannot prepare the SARIF output path: ${error.message}`;
    return finish();
  }
  result.sarif_path = sarifPath;

  const args = [
    ENGINE,
    "scan",
    "--config", quote(configName),
    "--sarif",
    "--sarif-output", quote(sarifPath),
    "--disable-version-check",
    "--no-git-ignore",
    `--max-target-bytes=${Math.max(1000, Number(maxTargetBytes) || 25000000)}`,
    "--timeout=120",
    `--jobs=${Math.max(1, Number(jobs) || 2)}`,
    ...defaultExcludes(extraExcludes).flatMap((pattern) => ["--exclude", quote(pattern)]),
    ".",
  ];
  const command = `${envPrefix} ${args.join(" ")}`;
  const scan = await runner(command, root, Math.max(30000, Number(timeoutMs) || 300000), 20000, { kind: "sast", tool: ENGINE });

  let sarif = null;
  try {
    sarif = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
  } catch {
    // Reported below with the command's stderr.
  }
  if (!sarif) {
    if (scan.status === "timeout") {
      result.error = `opengrep timed out after ${Math.round((Number(timeoutMs) || 300000) / 1000)}s.`;
    } else {
      const detail = String(scan.stderr || scan.stdout || "").replace(/\s+/g, " ").trim();
      result.error = `opengrep did not produce SARIF output.${detail ? ` ${detail.slice(0, 300)}` : ""}`;
    }
    return finish();
  }

  result.rules = sarif?.runs?.[0]?.tool?.driver?.rules?.length || 0;
  result.findings = sarifToFindings(sarif, root, { max: maxFindings, withEngineRule, artifactEvidence });
  if (scan.status === "timeout") {
    result.warning = "opengrep timed out; findings may be incomplete.";
  } else if (scan.status !== "passed") {
    result.warning = `opengrep exited with status ${scan.status}; findings may be incomplete.`;
  }
  return finish();
}
