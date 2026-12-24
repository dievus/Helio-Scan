// Class-based severity. Severity is a property of demonstrated impact, not of
// which lane happened to produce the finding. A rule/AI label is a starting
// point; this model gives the same class the same floor everywhere.

const RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

const CRITICAL = [
  /command injection|os command|shell command|command execution|arbitrary code execution|\brce\b/i,
  /deserializ.*(execute|rce|code execution)|typenamehandling/i,
  /sql injection|\bsqli\b/i,
  /ssrf.*(metadata|internal key|credential|admin)|server-side request forgery.*(metadata|internal key|credential|admin)/i,
  /jwt.*(alg.?none|none algorithm)|unsigned.*cookie|\bforged?\b.*\b(admin|token|jwt)\b|\bforging\b.*\b(admin|token|jwt)\b/i,
  /default (admin|administrative|credential)|default credentials|admin\/admin/i,
  /mfa.*(bypass|without|fixed)|multi-factor.*(bypass|without)/i,
  /\bxxe\b|external entity/i,
  /path traversal|arbitrary file (read|write)/i,
  /mass.?assign.*(admin|role)|role.*admin.*mass.?assign|over-posting.*(admin|role)/i,
  /unsigned assembly|assembly\.load/i,
  /password reset.*(unsigned|unbound|not bound|predictable|forge)/i,
  /x-original-url|x-rewrite-url|path rewrite|acl rewrite|admin authorization gate/i,
];

const HIGH = [
  /ssrf|server-side request forgery/i,
  /\bidor\b|object-level|object identifier|ownership|support tickets.*id|markpaid/i,
  /stored xss|reflected xss|dom.*xss|cross-site scripting|unescaped razor|html injection/i,
  /admin export|x-admin.*export|password hashes|api keys|card data/i,
  /plaintext passwords|credentials.*\blogs?\b|\blogs?\b.*exposed|log directory|audit logfile|exposed endpoint:\s*\/logs/i,
  /cors.*(credential|reflect)|reflects any origin/i,
  /host header|password.?reset poisoning/i,
  /price|unit price|negative total|bank transfer|gift.?card/i,
  /audit.*purge|destructive endpoint/i,
  /weak jwt|signing secret/i,
  /unsalted md5|aes.?ecb|ciphermode\.ecb|tls certificate validation/i,
  /csv formula|csv injection|csv export/i,
  /unrestricted (?:file )?upload|arbitrary file upload|upload(?:ed|s)? an? (?:html|webshell)|html file upload/i,
  /refund.*fail|fail.?open/i,
  /shell script|remote download|curl.*\|.*sh|unsigned update|downloaded script|remote script/i,
];

const MEDIUM = [
  /open redirect/i,
  /csrf|cross-site request forgery|anti-forgery/i,
  /coupon/i,
  /security header|content-security-policy|missing.*headers/i,
  /rate.?limit|lockout/i,
  /password policy|weak password/i,
  /missing.*audit|not audited|no audit/i,
  /log injection|written to logs|logs? without encoding/i,
  /container.*root|runs as root/i,
  /base image|vulnerable|outdated|dependency|subresource integrity|missing sri/i,
  /clickjacking|can be framed/i,
  /directory browsing|directory listing/i,
];

const LOW = [
  /banner disclosed|server or framework banner/i,
  /cleartext|served over http/i,
];

function matches(text, patterns) {
  return patterns.some((pattern) => pattern.test(text));
}

export function severityClassFor(finding = {}) {
  const text = `${finding.title || ""} ${finding.impact || ""} ${finding.recommendation || ""}`;
  // Blind/boolean/time-based SQLi proves data inference but not the same
  // direct read/write primitive as an error- or UNION-based injection.
  if (/\b(?:blind|boolean|time.?based)\b/i.test(text) && /sql/i.test(text)) return "high";
  if (matches(text, CRITICAL)) return "critical";
  // A vulnerable component or old base image is supply-chain inventory unless
  // the finding also proves execution or credential theft. Keep it medium even
  // when the advisory text mentions XSS.
  if (matches(text, [/vulnerable|outdated|dependency|base image|subresource integrity|missing sri/i])) return "medium";
  if (matches(text, HIGH)) return "high";
  if (matches(text, MEDIUM)) return "medium";
  if (matches(text, LOW)) return "low";
  return null;
}

export function applyClassSeverity(finding) {
  if (!finding || finding.false_positive || finding.status === "accepted") return null;
  if (finding.severity_manual) return null;
  // Effect-based adjudication already graded this finding from the artifact.
  // Do not let title/impact class regex re-raise (or otherwise override) that
  // verdict. Inventory-only floors are applied before adjudication when needed.
  if (finding.severity_adjudication || finding.severity_adjudicated) return null;
  // Validation can establish that the code fact is real while the claimed
  // impact is not. Do not re-inflate that deliberate downgrade from wording in
  // the original title or impact.
  if (finding.severity_downgraded || finding.ai_validation?.verdict === "downgraded") return null;
  // A class label is a hypothesis until the finding's own claims support it.
  // If validation rejected the claim, do not keep (or re-apply) a severity
  // that was inferred from wording in the impact/recommendation text.
  if (finding.claim_verdict === "unsupported") {
    if (finding.severity_class) {
      delete finding.severity_class;
      if (finding.severity_rule) finding.severity = finding.severity_rule;
    }
    return null;
  }
  const severityClass = severityClassFor(finding);
  if (!severityClass) {
    if (finding.severity_class && !finding.severity_manual && !finding.severity_adjudicated && !finding.severity_downgraded) {
      delete finding.severity_class;
      if (finding.severity_rule) finding.severity = finding.severity_rule;
    }
    return null;
  }
  finding.severity_class = severityClass;
  // The class is authoritative for both upgrades and downgrades. A finding
  // whose only impact is operational (cleartext HTTP, banner) must not stay
  // Critical just because a lane labelled it that way.
  if (String(finding.severity || "").toLowerCase() !== severityClass) {
    if (!finding.severity_rule) finding.severity_rule = String(finding.severity || "medium").toLowerCase();
    finding.severity = severityClass;
    delete finding.severity_original;
    finding.severity_capped = false;
  }
  return severityClass;
}
