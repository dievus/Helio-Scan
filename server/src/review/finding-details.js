import { ensureBasicPocs } from "./enrich.js";
import { findingBackground } from "./background.js";

// Deterministic standards and explanation backfill. The report and the
// findings API must not show a finding with an empty "What this is", no CWE,
// no test reference, or no remediation at all. This runs after every merge so
// the live and final views stay consistent.

const STANDARDS = [
  { re: /sql injection|sqli|string-built query|sql error/i, cwe: ["CWE-89"], wstg: ["WSTG-INPV-05"], owasp: ["A03"] },
  { re: /cross-site scripting|\bxss\b|innerhtml|unescaped razor|html injection/i, cwe: ["CWE-79"], wstg: ["WSTG-INPV-01", "WSTG-INPV-02"], owasp: ["A03"] },
  { re: /csrf|cross-site request forgery|state-changing.*\bget\b/i, cwe: ["CWE-352"], wstg: ["WSTG-SESS-05"], owasp: ["A01"] },
  { re: /server-side request forgery|\bssrf\b|allowlist bypass/i, cwe: ["CWE-918"], wstg: ["WSTG-INPV-19"], owasp: ["A10"] },
  { re: /\bidor\b|object-level|ownership|unauthenticated access|authorization bypass|missing authorization/i, cwe: ["CWE-639", "CWE-862"], wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-04"], owasp: ["A01"] },
  { re: /\bxxe\b|external entity/i, cwe: ["CWE-611"], wstg: ["WSTG-INPV-07"], owasp: ["A05"] },
  { re: /command injection|os command|shell command|command execution/i, cwe: ["CWE-78"], wstg: ["WSTG-INPV-12"], owasp: ["A03"] },
  { re: /deserializ|typenamehandling|\$type/i, cwe: ["CWE-502"], wstg: ["WSTG-INPV-11"], owasp: ["A08"] },
  { re: /path traversal|directory traversal/i, cwe: ["CWE-22"], wstg: ["WSTG-ATHZ-01"], owasp: ["A01", "A05"] },
  { re: /open redirect/i, cwe: ["CWE-601"], wstg: ["WSTG-INPV-04"], owasp: ["A01"] },
  { re: /\bcors\b|access-control-allow-origin/i, cwe: ["CWE-942"], wstg: ["WSTG-CONF-07"], owasp: ["A01", "A05"] },
  { re: /security header|content-security-policy|hsts|frame-ancestors/i, cwe: ["CWE-693"], wstg: ["WSTG-CONF-07"], owasp: ["A05"] },
  { re: /cookie.*(missing|security flags)|missing security flags/i, cwe: ["CWE-614"], wstg: ["WSTG-SESS-02"], owasp: ["A05"] },
  { re: /default (admin|administrative|credential)|default credentials|admin\/admin/i, cwe: ["CWE-1392", "CWE-521"], wstg: ["WSTG-ATHN-01"], owasp: ["A05", "A07"] },
  { re: /jwt.*(alg.?none|none)|weak jwt|signing secret|unsigned.*cookie|auth.*cookie/i, cwe: ["CWE-347", "CWE-565"], wstg: ["WSTG-SESS-06"], owasp: ["A02", "A07"] },
  { re: /rate.?limit|lockout|brute.?force/i, cwe: ["CWE-307"], wstg: ["WSTG-ATHN-03"], owasp: ["A07"] },
  { re: /password policy|weak password/i, cwe: ["CWE-521"], wstg: ["WSTG-ATHN-01"], owasp: ["A07"] },
  { re: /log injection|written to logs|logs? without encoding/i, cwe: ["CWE-117"], wstg: ["WSTG-INPV-15"], owasp: ["A09"] },
  { re: /logs? .*exposed|log directory|audit logfile|plaintext passwords.*log|credentials.*logged/i, cwe: ["CWE-532", "CWE-200"], wstg: ["WSTG-CONF-02"], owasp: ["A09"] },
  { re: /debug.*config|configuration.*exposed|stack.?trace|verbose error|environment.*exposed/i, cwe: ["CWE-209", "CWE-215"], wstg: ["WSTG-ERRH-01", "WSTG-CONF-02"], owasp: ["A05"] },
  { re: /admin.*users|user directory/i, cwe: ["CWE-862"], wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02"], owasp: ["A01"] },
  { re: /swagger|openapi|api documentation/i, cwe: ["CWE-200"], wstg: ["WSTG-CONF-04"], owasp: ["A05"] },
  { re: /directory browsing|directory listing/i, cwe: ["CWE-548"], wstg: ["WSTG-CONF-04"], owasp: ["A05"] },
  { re: /container.*root|runs as root/i, cwe: ["CWE-250"], wstg: ["WSTG-CONF-01"], owasp: ["A05"] },
  { re: /cleartext|tls|https/i, cwe: ["CWE-319"], wstg: ["WSTG-CRYP-01"], owasp: ["A02"] },
  { re: /certificate validation|tls validation disabled/i, cwe: ["CWE-295"], wstg: ["WSTG-CRYP-01"], owasp: ["A02"] },
  { re: /unsalted md5|\bmd5\b/i, cwe: ["CWE-916"], wstg: ["WSTG-CRYP-04"], owasp: ["A02"] },
  { re: /aes.?ecb|ciphermode\.ecb/i, cwe: ["CWE-321"], wstg: ["WSTG-CRYP-04"], owasp: ["A02"] },
  { re: /csv formula|csv injection|csv export/i, cwe: ["CWE-1236"], wstg: ["WSTG-INPV-04"], owasp: ["A03"] },
  { re: /unrestricted.*upload|file upload|upload.*html/i, cwe: ["CWE-434"], wstg: ["WSTG-BUSL-09"], owasp: ["A05"] },
  { re: /coupon|price|quantity|refund|gift.?card|markpaid|business logic/i, cwe: ["CWE-840"], wstg: ["WSTG-BUSL-01", "WSTG-BUSL-02"], owasp: ["A04"] },
  { re: /host header|password.?reset poisoning/i, cwe: ["CWE-644"], wstg: ["WSTG-INPV-17"], owasp: ["A04"] },
  { re: /missing.*audit|not audited|no audit/i, cwe: ["CWE-778"], wstg: ["WSTG-ATHN-01"], owasp: ["A09"] },
  { re: /weak jwt|jwt signing secret|signing secret/i, cwe: ["CWE-321"], wstg: ["WSTG-SESS-06"], owasp: ["A02", "A07"] },
  { re: /unauthenticated destructive endpoint|destructive endpoint/i, cwe: ["CWE-862"], wstg: ["WSTG-ATHZ-01"], owasp: ["A01"] },
  { re: /url allowlist uses a substring|allowlist uses a substring/i, cwe: ["CWE-918"], wstg: ["WSTG-INPV-19"], owasp: ["A10"] },
  { re: /shell script|remote download.*shell|curl.*\|.*sh/i, cwe: ["CWE-494"], wstg: ["WSTG-CONF-02"], owasp: ["A08"] },
  { re: /mass assignment|over-posting|autobinding/i, cwe: ["CWE-915"], wstg: ["WSTG-BUSL-01"], owasp: ["A01", "A04"] },
  { re: /sensitive value found|hardcoded secret|query-secret|assigned-secret/i, cwe: ["CWE-798"], wstg: ["WSTG-CONF-04"], owasp: ["A05"] },
  { re: /vulnerable|outdated|dependency|cve-|subresource integrity|base image/i, cwe: ["CWE-1104"], wstg: ["WSTG-INFO-07"], owasp: ["A06"] },
];

function unique(list) {
  return [...new Set((Array.isArray(list) ? list : []).filter(Boolean))];
}

export function standardsForFinding(finding) {
  const text = `${finding?.title || ""} ${finding?.impact || ""} ${finding?.recommendation || ""}`;
  const match = STANDARDS.find((rule) => rule.re.test(text));
  return match || { cwe: [], wstg: [], owasp: [] };
}

export function backfillFindingDetails(document, context = {}) {
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  let changed = 0;
  for (const finding of findings) {
    if (!finding || finding.false_positive) continue;
    let touched = false;
    if (!finding.background) {
      finding.background = findingBackground(finding);
      touched = Boolean(finding.background);
    }
    // Deterministic source-backed findings and direct code-path classes are
    // confirmed code facts, not "requires validation" guesses.
    if (finding.status === "needs_validation" && Array.isArray(finding.evidence)
      && finding.evidence.some((item) => /\.(?:cs|cshtml|js|jsx|ts|tsx|py|rb|go|java|kt|php)$/i.test(String(item?.path || "")))
      && !(Array.isArray(finding.unsupported_claims) && finding.unsupported_claims.length)
      && !(Array.isArray(finding.unverified_claims) && finding.unverified_claims.length)
      && !["unsupported", "unverified"].includes(String(finding.claim_verdict || ""))
      && !(Array.isArray(finding.claims) && finding.claims.some((claim) => claim && claim.verdict && claim.verdict !== "supported"))) {
      const text = `${finding.title || ""} ${finding.impact || ""}`;
      if (["owasp-coverage", "deterministic"].includes(String(finding.source || ""))
        || /sql injection|command injection|\bssrf\b|\bxxe\b|deserializ|typenamehandling|cors|path traversal|unsigned assembly|authorization bypass/i.test(text)) {
        finding.status = "confirmed";
        touched = true;
      }
    }
    const standards = standardsForFinding(finding);
    if (!Array.isArray(finding.cwe) || !finding.cwe.length) {
      if (standards.cwe.length) { finding.cwe = standards.cwe; touched = true; }
    }
    if (!Array.isArray(finding.wstg) || !finding.wstg.length) {
      if (standards.wstg.length) { finding.wstg = standards.wstg; touched = true; }
    }
    if (!Array.isArray(finding.owasp) || !finding.owasp.length) {
      if (standards.owasp.length) { finding.owasp = standards.owasp; touched = true; }
    }
    if (!finding.remediation || !finding.remediation.summary) {
      finding.remediation = {
        kind: "manual",
        summary: String(finding.recommendation || "Review the affected code path and apply the recommended control.").slice(0, 2000),
        commands: [],
        tests: ["Add a regression test for the vulnerable behavior.", "Re-run the review or exploit probe and confirm the finding is no longer reproducible."],
        status: "needs_validation",
        validation: "Manual review required; no automated patch was generated.",
      };
      touched = true;
    } else if (!Array.isArray(finding.remediation.tests) || !finding.remediation.tests.length) {
      finding.remediation.tests = ["Add a regression test for the vulnerable behavior."];
      touched = true;
    }
    if (touched) changed += 1;
  }
  const pocs = ensureBasicPocs(findings, context);
  return { changed, pocs };
}

export function backfillFindingStandards(finding) {
  const standards = standardsForFinding(finding);
  if (!Array.isArray(finding.cwe) || !finding.cwe.length) finding.cwe = standards.cwe;
  if (!Array.isArray(finding.wstg) || !finding.wstg.length) finding.wstg = standards.wstg;
  if (!Array.isArray(finding.owasp) || !finding.owasp.length) finding.owasp = standards.owasp;
  return finding;
}
