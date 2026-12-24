import { CVSS20 } from "./cvss-lib/cvss20.mjs";
import { CVSS31 } from "./cvss-lib/cvss31.mjs";
import { CVSS40 } from "./cvss-lib/cvss40.mjs";

const VERSIONS = {
  v2: { id: "v2", label: "CVSS 2.0", short: "v2" },
  v31: { id: "v31", label: "CVSS 3.1", short: "v3.1" },
  v40: { id: "v40", label: "CVSS 4.0", short: "v4.0" },
};

function findingText(finding) {
  return [
    finding?.title,
    finding?.impact,
    finding?.description,
    finding?.recommendation,
    finding?.category,
    finding?.component,
    ...(Array.isArray(finding?.evidence) ? finding.evidence.map((item) => `${item?.claim || ""} ${item?.excerpt || ""}`) : []),
    finding?.proof_of_concept?.type,
    finding?.proof_of_concept?.title,
    finding?.proof_of_concept?.code,
    ...(Array.isArray(finding?.proof_of_concept?.steps) ? finding.proof_of_concept.steps : []),
  ].filter(Boolean).join(" ").toLowerCase();
}

function severityOf(finding) {
  const value = String(finding?.severity || "").toLowerCase();
  return ["critical", "high", "medium", "low", "info", "informational"].includes(value) ? value : "medium";
}

function has(text, pattern) {
  return pattern.test(text);
}

/**
 * Derive one coherent set of base metrics from the finding text. This is a
 * transparent heuristic that is refined by explicit vectors when a finding
 * already carries one; it never fabricates a high score out of a low-impact
 * finding because severity floors and impact detection both constrain it.
 */
function deriveMetrics(finding) {
  const text = findingText(finding);
  const severity = severityOf(finding);
  const adjacent = has(text, /bluetooth|wi-fi|wifi|nfc|adjacent|lan\b/);
  const remote = has(text, /network|remote|http|https|url\b|endpoint|\bapi\b|webview|deeplink|deep link|host\b|server\b|request\b|socket|grpc|mqtt|sms|email/);
  const local = has(text, /local\b|adb\b|shell|physical|device|emulator|apk\b|manifest|file\b|sdcard|backup|debuggable|logcat/);
  const av = adjacent ? "A" : remote ? "N" : local ? "L" : "N";
  const ac = has(text, /race|timing|brute|guess|obfuscat|\bheap\b|use.after.free|memory corruption|\baslr\b|bypass/) ? "H" : "L";
  const unauthenticated = has(text, /unauthenticated|unprotected|exported|without authentication|no auth|any app|shell|\badb\b|broadcast|deeplink|deep link|provider|content:\/\//);
  const privileged = has(text, /admin|root\b|system\b|privileged|authenticated|logged.in|login|account|permission/);
  const pr = unauthenticated ? "N" : privileged ? "L" : "N";
  const ui = has(text, /webview|click|tap|browse|open.*link|clipboard|share|notification|activity|user interaction|victim.*(?:open|visit|install)/) ? "R" : "N";
  const scope = has(text, /webview|javascript|bridge|cross.app|other app|system\b|provider|deep link|intent|exported (?:activity|service|receiver|provider)/) ? "C" : "U";
  const confidentiality = has(text, /secret|credential|password|token|\bpii\b|personal|sensitive|data leak|exfil|log\b|clipboard|database|file\b|read\b|disclos|privacy|tracking|location|contact/);
  const integrity = has(text, /install|update|\bwrite\b|modify|tamper|inject|command|execute|code execution|overwrite|arbitrary|upload|delete/);
  const availability = has(text, /crash|denial|\bdos\b|reboot|brick|destroy|wipe|resource exhaust|infinite loop/);
  const impact = (flag, fallback) => {
    if (flag) return ["critical", "high"].includes(severity) ? "H" : "L";
    return fallback;
  };
  // Severity gives a floor so a sparsely worded finding still scores in its band.
  const floor = severity === "critical" ? "H" : severity === "high" ? "L" : severity === "medium" ? "L" : "N";
  let c = impact(confidentiality, floor);
  let i = impact(integrity, floor);
  let a = impact(availability, floor);
  if (severity === "critical" && !confidentiality && !integrity && !availability) {
    c = "H";
    i = "H";
    a = "H";
  }
  if (![c, i, a].includes("H") && !["info", "informational"].includes(severity)) {
    if (severity === "high") i = "H";
    else c = c === "N" ? "L" : c;
  }
  return {
    av,
    ac,
    pr,
    ui,
    scope,
    c,
    i,
    a,
    severity,
    unauthorized: unauthenticated,
    privileged,
  };
}

function v2Metrics(metrics) {
  const av = metrics.av;
  const ac = metrics.ac === "H" ? "H" : "L";
  const au = metrics.pr === "N" ? "N" : metrics.pr === "L" ? "S" : "M";
  const impact = (value) => (value === "H" ? "C" : value === "L" ? "P" : "N");
  return {
    vector: `AV:${av}/AC:${ac}/Au:${au}/C:${impact(metrics.c)}/I:${impact(metrics.i)}/A:${impact(metrics.a)}`,
    version: "2.0",
  };
}

function v31Metrics(metrics) {
  return {
    vector: `CVSS:3.1/AV:${metrics.av}/AC:${metrics.ac}/PR:${metrics.pr}/UI:${metrics.ui}/S:${metrics.scope}/C:${metrics.c}/I:${metrics.i}/A:${metrics.a}`,
    version: "3.1",
  };
}

function v40Metrics(metrics) {
  const subsequent = metrics.scope === "C" ? "L" : "N";
  return {
    vector: `CVSS:4.0/AV:${metrics.av}/AC:${metrics.ac}/AT:${metrics.ac === "H" ? "P" : "N"}/PR:${metrics.pr}/UI:${metrics.ui === "R" ? "P" : "N"}/VC:${metrics.c}/VI:${metrics.i}/VA:${metrics.a}/SC:${subsequent}/SI:${subsequent}/SA:${subsequent}`,
    version: "4.0",
  };
}

function rating(score, version) {
  if (score == null) return null;
  if (score <= 0) return "none";
  if (score < 4) return "low";
  if (score < 7) return "medium";
  if (version === "2.0") return "high";
  if (score < 9) return "high";
  return "critical";
}

function vectorFor(version, metrics) {
  if (version === "2.0") return v2Metrics(metrics).vector;
  if (version === "3.1") return v31Metrics(metrics).vector;
  return v40Metrics(metrics).vector;
}

// The finding severity is authoritative: curated rules decide critical/high/
// medium/low, and the CVSS vector has to describe the same thing. These bands
// are the ones the product shows next to the severity label.
const SEVERITY_BANDS = {
  critical: { min: 9.0, max: 10.0 },
  high: { min: 7.0, max: 8.9 },
  medium: { min: 4.0, max: 6.9 },
  low: { min: 0.1, max: 3.9 },
  info: { min: 0.0, max: 0.0 },
  informational: { min: 0.0, max: 0.0 },
};

function bandFor(severity, version) {
  const band = SEVERITY_BANDS[severity] || SEVERITY_BANDS.medium;
  // CVSS 2.0 has no Critical rating, so critical and high share its 7.0-10.0
  // band rather than pretending v2 can express critical.
  if (version === "2.0" && (severity === "critical" || severity === "high")) {
    return { min: 7.0, max: 10.0 };
  }
  return band;
}

function inBand(score, band) {
  return score != null && score >= band.min - 0.001 && score <= band.max + 0.001;
}

const IMPACT_VALUES = ["H", "L", "N"];

function impactCombos() {
  const combos = [];
  for (const c of IMPACT_VALUES) {
    for (const i of IMPACT_VALUES) {
      for (const a of IMPACT_VALUES) combos.push([c, i, a]);
    }
  }
  return combos;
}

const IMPACT_COMBOS = impactCombos();

function changeCost(base, candidate) {
  let cost = 0;
  for (const key of ["c", "i", "a", "ui", "ac", "pr", "av", "scope"]) {
    if (base[key] !== candidate[key]) cost += key === "c" || key === "i" || key === "a" ? 1 : 2;
  }
  return cost;
}

// Search for the smallest metric change that puts the score inside the
// severity band: impact values first, then interaction/privileges, then the
// wider attack characteristics. Deterministic, and it never picks a score
// further from the original than another candidate of the same cost.
const calibrateCache = new Map();

function calibrate(version, baseMetrics, severity) {
  const cacheKey = `${version}|${severity}|${baseMetrics.av}|${baseMetrics.ac}|${baseMetrics.pr}|${baseMetrics.ui}|${baseMetrics.scope}|${baseMetrics.c}|${baseMetrics.i}|${baseMetrics.a}`;
  const cached = calibrateCache.get(cacheKey);
  if (cached) return cached;
  const result = calibrateUncached(version, baseMetrics, severity);
  if (calibrateCache.size > 1000) calibrateCache.clear();
  calibrateCache.set(cacheKey, result);
  return result;
}

function calibrateUncached(version, baseMetrics, severity) {
  const band = bandFor(severity, version);
  const baseVector = vectorFor(version, baseMetrics);
  const baseScore = scoreVector(version, baseVector);
  if (baseScore == null) return { metrics: baseMetrics, score: null, calibrated: false, band };
  if (inBand(baseScore, band)) return { metrics: baseMetrics, score: baseScore, calibrated: false, band };

  const flip = (value, options) => options.find((option) => option !== value) || value;
  const tiers = [
    { av: [baseMetrics.av], ac: [baseMetrics.ac], pr: [baseMetrics.pr], ui: [baseMetrics.ui], scope: [baseMetrics.scope] },
    {
      av: [baseMetrics.av],
      ac: [baseMetrics.ac, flip(baseMetrics.ac, ["L", "H"])],
      pr: [baseMetrics.pr, "N", "L", "H"],
      ui: [baseMetrics.ui, "N", "R"],
      scope: [baseMetrics.scope, flip(baseMetrics.scope, ["U", "C"])],
    },
    { av: ["N", "A", "L", "P"], ac: ["L", "H"], pr: ["N", "L", "H"], ui: ["N", "R"], scope: ["U", "C"] },
  ];

  let best = null;
  for (const tier of tiers) {
    for (const [c, i, a] of IMPACT_COMBOS) {
      for (const av of tier.av) {
        for (const ac of tier.ac) {
          for (const pr of tier.pr) {
            for (const ui of tier.ui) {
              for (const scope of tier.scope) {
                const candidate = { ...baseMetrics, av, ac, pr, ui, scope, c, i, a };
                const score = scoreVector(version, vectorFor(version, candidate));
                if (!inBand(score, band)) continue;
                const cost = changeCost(baseMetrics, candidate);
                const distance = Math.abs(score - baseScore);
                if (!best || cost < best.cost || (cost === best.cost && distance < best.distance)) {
                  best = { metrics: candidate, score, cost, distance };
                }
              }
            }
          }
        }
      }
    }
    if (best) break;
  }
  if (!best) return { metrics: baseMetrics, score: baseScore, calibrated: false, band };
  return { metrics: best.metrics, score: best.score, calibrated: true, band };
}

function scoreVector(version, vector) {
  try {
    if (version === "2.0") return Number(new CVSS20(vector).BaseScore().toFixed(1));
    if (version === "3.1") return Number(new CVSS31(vector).BaseScore().toFixed(1));
    if (version === "4.0") return Number(new CVSS40(vector).Score().toFixed(1));
  } catch {
    return null;
  }
  return null;
}

// Only an explicitly supplied vector counts as provided. A vector stored by a
// previous build of this module is our own derived value, so it must be
// recomputed (otherwise a legacy score can never be recalibrated).
function providedVector(finding, key) {
  const entry = finding?.cvss?.[key];
  if (entry?.provided === true && typeof entry.vector === "string" && entry.vector.trim()) {
    return entry.vector.trim();
  }
  const explicit = key === "v31"
    ? finding?.cvss_vector || finding?.cvss_vector_v31
    : key === "v40" ? finding?.cvss_vector_v4 : null;
  return typeof explicit === "string" && explicit.trim() ? explicit.trim() : null;
}

export function buildCvss(finding) {
  const baseMetrics = deriveMetrics(finding);
  const severity = baseMetrics.severity;
  const result = {};
  let provided = false;
  let calibrated = false;
  let calibratedMetrics = null;
  for (const key of ["v2", "v31", "v40"]) {
    const version = key === "v2" ? "2.0" : key === "v31" ? "3.1" : "4.0";
    const explicit = providedVector(finding, key);
    if (explicit) {
      const score = scoreVector(version, explicit);
      if (score != null) {
        provided = true;
        const band = bandFor(severity, version);
        result[key] = {
          version,
          vector: explicit,
          score,
          rating: rating(score, version),
          provided: true,
          calibrated: false,
          severity,
          band: [band.min, band.max],
          ...(inBand(score, band) ? {} : { band_mismatch: true, calibration_skipped: "explicit vector" }),
          ...(VERSIONS[key] || {}),
        };
        continue;
      }
    }
    const calibratedEntry = calibrate(version, baseMetrics, severity);
    if (calibratedEntry.calibrated) {
      calibrated = true;
      calibratedMetrics = calibratedEntry.metrics;
    }
    result[key] = {
      version,
      vector: vectorFor(version, calibratedEntry.metrics),
      score: calibratedEntry.score,
      rating: rating(calibratedEntry.score, version),
      calibrated: calibratedEntry.calibrated,
      severity,
      band: [calibratedEntry.band.min, calibratedEntry.band.max],
      ...(calibratedEntry.calibrated ? { original_score: scoreVector(version, vectorFor(version, baseMetrics)) } : {}),
      ...(VERSIONS[key] || {}),
    };
  }
  // The metrics block describes the calibrated vector when one exists, so the
  // displayed metrics and the displayed score agree.
  const metrics = calibrated && calibratedMetrics ? calibratedMetrics : baseMetrics;
  return {
    ...result,
    preferred: "v40",
    source: provided ? "provided" : calibrated ? "derived-calibrated" : "derived",
    severity,
    calibrated,
    metrics: {
      attack_vector: metrics.av,
      complexity: metrics.ac,
      privileges: metrics.pr,
      user_interaction: metrics.ui,
      scope: metrics.scope,
      confidentiality: metrics.c,
      integrity: metrics.i,
      availability: metrics.a,
    },
  };
}

// Bump when the derivation or calibration changes so stored findings are
// recomputed and rewritten instead of keeping an obsolete score forever.
export const CVSS_CALIBRATION_VERSION = 2;

export function attachCvssScores(findings = [], { refresh = false } = {}) {
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || typeof finding !== "object") continue;
    if (!refresh && finding.cvss?.calibration_version === CVSS_CALIBRATION_VERSION) continue;
    finding.cvss = { ...buildCvss(finding), calibration_version: CVSS_CALIBRATION_VERSION };
  }
  return findings;
}

export { VERSIONS };
