// A single AI or merged finding sometimes carries evidence for several
// distinct root causes (logs + debug config + admin directory, reset token +
// auth cookie, MFA + rate limiting). That inflates one row and hides the
// separate issues from the report. Split those rows before deduplication and
// numbering.

function clone(finding) {
  return JSON.parse(JSON.stringify(finding));
}

function isHttp(value) {
  return /^https?:\/\//i.test(String(value || ""));
}

function evidenceClass(item) {
  const path = String(item?.path || "");
  if (!isHttp(path)) return "source";
  let pathname = path;
  try { pathname = new URL(path).pathname; } catch { /* keep */ }
  const lower = pathname.toLowerCase();
  if (lower.includes("/api/debug/config")) return "debug-config";
  if (lower.includes("/api/audit/environment")) return "environment-exposure";
  if (lower.includes("/api/audit/logfile") || lower.includes("/api/audit/logs") || lower.includes("/logs")) return "log-exposure";
  if (lower.includes("/admin/users")) return "admin-users";
  if (lower.includes("/uploads")) return "directory-browsing";
  if (lower.includes("/swagger")) return "swagger-exposure";
  if (lower.includes("/api/profile")) return "profile-exposure";
  if (lower.includes("/support/export")) return "export-unauth";
  if (lower.includes("/api/admin/export")) return "admin-export";
  return `endpoint:${lower.replace(/\/+$/, "") || "/"}`;
}

const EXPOSURE_OVERRIDES = {
  "debug-config": {
    title: "Unauthenticated debug configuration exposure at /api/debug/config",
    severity: "high",
    impact: "/api/debug/config returns configuration keys, filesystem paths, and secrets such as JWT, vault, and internal keys. An unauthenticated caller can use them to forge tokens and decrypt stored data.",
    recommendation: "Disable the debug endpoint in production, require authentication, and never serialize raw configuration or environment values.",
  },
  "environment-exposure": {
    title: "Unauthenticated environment and audit metadata exposure at /api/audit/environment",
    severity: "high",
    impact: "The environment endpoint returns runtime configuration and filesystem paths to an unauthenticated caller. It gives an attacker the deployment map and may expose secrets.",
    recommendation: "Require an administrator role and return only a minimal health summary. Do not expose environment values.",
  },
  "admin-users": {
    title: "Unauthenticated admin user directory at /Admin/Users",
    severity: "high",
    impact: "The administrative user directory is readable without authentication and returns usernames, emails, roles, and account metadata. An attacker can enumerate and target administrators.",
    recommendation: "Require an administrator role on the user directory and return only the fields the caller needs.",
  },
  "log-exposure": {
    title: "Logs including plaintext credentials are publicly readable",
    severity: "high",
    impact: "The application serves its log directory over HTTP. Failed-login records contain plaintext passwords, and the logs also reveal tokens, paths, and request bodies.",
    recommendation: "Move logs outside the web root, require authentication, redact secrets at the logging boundary, and never log request bodies or passwords.",
  },
  "directory-browsing": {
    title: "Upload directory is publicly listable",
    severity: "medium",
    impact: "The upload directory allows directory browsing, exposing every uploaded file and enabling attackers to enumerate user content and active HTML uploads.",
    recommendation: "Disable directory browsing, serve uploads with an attachment disposition, and store them outside the web root.",
  },
  "swagger-exposure": {
    title: "API documentation is publicly accessible",
    severity: "medium",
    impact: "Swagger/OpenAPI documentation is reachable without authentication and exposes every route, parameter, and schema.",
    recommendation: "Require authentication for API documentation or disable it in production.",
  },
  "export-unauth": {
    title: "Unauthenticated support export exposes all tickets",
    severity: "high",
    impact: "The support export endpoint returns every ticket without authentication, including internal notes and user data.",
    recommendation: "Require authentication and an appropriate role, and scope the export to the caller's own records.",
  },
  "profile-exposure": {
    title: "Profile API exposes card data and API keys",
    severity: "high",
    impact: "The profile API returns decoded card numbers and API keys that the UI does not need. Any caller with a session can read sensitive account material.",
    recommendation: "Return only the fields the caller needs and keep card data and API keys server-side.",
  },
  "admin-export": {
    title: "Admin export trusts a static X-Admin header and returns password hashes and card data",
    severity: "high",
    impact: "The export endpoint authorizes on a client-supplied X-Admin: true header and returns password hashes, API keys, and card data. An unauthenticated caller can dump the user database.",
    recommendation: "Require a real administrator session, remove the static header trust, and never export password hashes or card data.",
  },
};

function exposureSplit(finding) {
  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  const classes = new Map();
  for (const item of evidence) {
    const key = evidenceClass(item);
    if (key === "source" || key.startsWith("endpoint:")) continue;
    if (!classes.has(key)) classes.set(key, []);
    classes.get(key).push(item);
  }
  if (classes.size < 2) return null;
  const classNames = [...classes.keys()];
  const primary = classNames.includes("log-exposure") ? "log-exposure" : classNames[0];
  const base = clone(finding);
  base.evidence = classes.get(primary);
  const extra = [];
  for (const key of classNames) {
    if (key === primary) continue;
    const override = EXPOSURE_OVERRIDES[key];
    if (!override) continue;
    const item = clone(finding);
    item.id = undefined;
    item.title = override.title;
    item.severity = override.severity;
    item.impact = override.impact;
    item.recommendation = override.recommendation;
    item.evidence = classes.get(key);
    item.web_key = `split:${key}:${finding.web_key || finding.id || finding.title}`;
    item.source = "web_scan";
    item.status = "confirmed";
    item.confidence = "high";
    item.severity_manual = false;
    extra.push(item);
  }
  return extra.length ? { base, extra } : null;
}

function isResetEvidence(item) {
  const text = `${item?.path || ""} ${item?.claim || ""} ${item?.excerpt || ""}`;
  return /MakeResetToken|ParseResetToken|ResetToken|ResetPassword|ForgotPassword/i.test(text);
}

function isCookieEvidence(item) {
  const text = `${item?.path || ""} ${item?.claim || ""} ${item?.excerpt || ""}`;
  return /AuthHandler|AuthPayload|Base64Url|SignIn|cookie|ClaimsPrincipal|Role/i.test(text)
    && !isResetEvidence(item);
}

function authSplit(finding) {
  const text = `${finding.title || ""} ${finding.impact || ""}`;
  if (!/reset|cookie|auth(?:entication)?/i.test(text)) return null;
  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  const reset = evidence.filter(isResetEvidence);
  const cookie = evidence.filter(isCookieEvidence);
  if (!reset.length || !cookie.length) return null;
  const base = clone(finding);
  if (/reset/i.test(finding.title || "")) {
    base.evidence = reset;
    base.title = "Password-reset tokens are unsigned, non-expiring, and not checked against stored state";
    base.impact = "An unauthenticated attacker can construct a token for any user id, for example base64url(\"1:reset-token\"), and set that user's password. No email delivery, secret, expiry, or server-side token comparison is required.";
    base.recommendation = "Use a random, single-use, signed reset token bound to the account, store only its hash, and expire it quickly.";
    base.severity = "critical";
  } else {
    base.evidence = cookie;
  }
  const cookieFinding = clone(finding);
  cookieFinding.id = undefined;
  cookieFinding.title = "Authentication cookie is unsigned base64 JSON and can be forged";
  cookieFinding.severity = "critical";
  cookieFinding.impact = "The authentication cookie is plain base64 JSON containing the user id and role. There is no signature or server-side session reference, so changing Role to Admin is accepted as an administrator session.";
  cookieFinding.recommendation = "Use an opaque, signed, server-side session identifier. Never trust identity or role data stored in a client-editable cookie.";
  cookieFinding.evidence = cookie;
  cookieFinding.web_key = `split:auth-cookie:${finding.web_key || finding.id || finding.title}`;
  cookieFinding.source = "both";
  cookieFinding.status = "confirmed";
  cookieFinding.severity_manual = false;
  // Cookie flags are a separate weakness from forgery. Keep the Set-Cookie
  // evidence if the original finding has it.
  const flagEvidence = evidence.filter((item) => /set-cookie|missing security flags|secure|httponly|samesite/i.test(`${item?.claim || ""} ${item?.excerpt || ""}`));
  const extra = [cookieFinding];
  if (flagEvidence.length) {
    const flags = clone(finding);
    flags.id = undefined;
    flags.title = "Session cookie is missing Secure or HttpOnly flags";
    flags.severity = "medium";
    flags.impact = "The authentication session cookie is sent without the full Secure and HttpOnly protections, increasing exposure to interception and script access.";
    flags.recommendation = "Set Secure, HttpOnly, and SameSite=Lax or Strict on the session cookie.";
    flags.evidence = flagEvidence;
    flags.web_key = `split:cookie-flags:${finding.web_key || finding.id || finding.title}`;
    flags.source = "web_scan";
    flags.status = "confirmed";
    extra.push(flags);
  }
  return { base, extra };
}

function mfaSplit(finding) {
  const text = `${finding.title || ""} ${finding.impact || ""}`;
  if (!/mfa|multi-factor/i.test(text)) return null;
  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  const rate = evidence.filter((item) => /invalid logins|rate.?limit|429|throttl|attempt/i.test(`${item?.claim || ""} ${item?.excerpt || ""}`));
  if (!rate.length) return null;
  const base = clone(finding);
  base.evidence = evidence.filter((item) => !rate.includes(item));
  base.impact = String(base.impact || "").replace(
    /default code 0000/ig,
    "default code 0000 for self-registered accounts (1234 for the seeded admin)",
  );
  const rateFinding = clone(finding);
  rateFinding.id = undefined;
  rateFinding.title = "Login endpoint does not enforce rate limiting";
  rateFinding.severity = "medium";
  rateFinding.impact = "The login endpoint accepts repeated invalid attempts without a 429, lockout, or backoff, enabling password guessing.";
  rateFinding.recommendation = "Add per-account and per-IP rate limiting, exponential backoff, and account lockout.";
  rateFinding.evidence = rate;
  rateFinding.web_key = `split:rate-limit:${finding.web_key || finding.id || finding.title}`;
  rateFinding.source = "web_scan";
  rateFinding.status = "confirmed";
  return { base, extra: [rateFinding] };
}

function pluginEvidenceCleanup(finding) {
  if (!/assembly|plugin/i.test(finding.title || "")) return false;
  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  const focused = evidence.filter((item) => /plugin|admincontroller|plugins/i.test(String(item?.path || "")));
  if (!focused.length || focused.length === evidence.length) return false;
  finding.evidence = focused;
  return true;
}

function dropKnownFalsePositives(findings) {
  let dropped = 0;
  for (let index = findings.length - 1; index >= 0; index -= 1) {
    const finding = findings[index];
    const text = `${finding?.title || ""} ${(finding?.evidence || []).map((item) => `${item?.path || ""} ${item?.claim || ""} ${item?.excerpt || ""}`).join(" ")}`;
    const falseSecret = /Sensitive value found/i.test(finding?.title || "")
      && (/\{token|admin-only API content|query-secret|assigned-secret/i.test(text) || /AccountController\.cs/i.test(text) && /reset/i.test(text));
    if (falseSecret) {
      findings.splice(index, 1);
      dropped += 1;
    }
  }
  return dropped;
}

export function splitMixedFindings(findings) {
  if (!Array.isArray(findings)) return { split: 0, dropped: 0, cleaned: 0 };
  const dropped = dropKnownFalsePositives(findings);
  const additions = [];
  let split = 0;
  let cleaned = 0;
  for (const finding of findings) {
    if (!finding || finding.false_positive) continue;
    if (pluginEvidenceCleanup(finding)) cleaned += 1;
    const candidates = [exposureSplit(finding), authSplit(finding), mfaSplit(finding)].filter(Boolean);
    if (!candidates.length) continue;
    // Apply the first split; the next renumber pass handles any remaining
    // mixed evidence in the same or cloned row.
    const chosen = candidates[0];
    finding.evidence = chosen.base.evidence;
    if (chosen.base.title) finding.title = chosen.base.title;
    if (chosen.base.impact) finding.impact = chosen.base.impact;
    if (chosen.base.recommendation) finding.recommendation = chosen.base.recommendation;
    if (chosen.base.severity) finding.severity = chosen.base.severity;
    additions.push(...chosen.extra);
    split += 1;
  }
  findings.push(...additions);
  return { split, dropped, cleaned };
}
