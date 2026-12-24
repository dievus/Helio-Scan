import fs from "node:fs";
import path from "node:path";
import { walkFiles } from "../../../review-kit/scripts/lib.mjs";

// Deterministic coverage lane for classes the generic scanners miss:
// string-built SQL, Razor/DOM XSS, CSRF, unauthenticated destructive routes,
// vendored front-end libraries, missing SRI, weak JWT secrets, seeded admin
// credentials, and log injection. These are code-pattern findings, not
// inferences, so they are reported as confirmed with exact evidence.

const SKIP_DIR = /(^|\/)(node_modules|\.git|\.svn|bin|obj|dist|build|coverage|vendor|\.venv|__pycache__)\//i;
const SOURCE = /\.(cs|java|kt|kts|js|jsx|ts|tsx|mjs|cjs|py|rb|go|php|scala)$/i;
const VIEW = /\.(cshtml|razor|html?|vue|svelte)$/i;

function rel(repo, file) {
  return path.relative(repo, file).split(path.sep).join("/");
}

function readText(file) {
  try {
    if (fs.statSync(file).size > 1_500_000) return "";
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

function lineNumberAt(text, index) {
  return text.slice(0, Math.max(0, index)).split(/\r?\n/).length;
}

function excerpt(line) {
  return String(line || "").trim().slice(0, 240);
}

export function owaspCoverageFindings({ context = {}, repo = "" } = {}) {
  if (!repo || context?.apk || context?.ios) return [];
  let files = [];
  try {
    // Uploaded packages may contain the review target under vulnerable/. Keep the
    // deterministic lane inside the documented target and out of docs,
    // scoreboard, training, scripts, and verifier output.
    const targetRoot = fs.existsSync(path.join(repo, "vulnerable")) ? path.join(repo, "vulnerable") : repo;
    files = walkFiles(targetRoot, { maxFiles: 5000 }).filter((file) => !SKIP_DIR.test(rel(repo, file)));
  } catch {
    return [];
  }
  const findings = [];
  const seen = new Set();
  const push = (finding) => {
    const first = finding.evidence?.[0] || {};
    const key = `${finding.title}|${first.path || ""}|${first.line_start || 0}`;
    if (seen.has(key) || findings.length >= 200) return;
    seen.add(key);
    findings.push(finding);
  };
  const make = ({ severity, title, impact, file, line, claim, recommendation, rule, confidence = "high", status = "confirmed" }) => ({
    severity,
    category: "security",
    title,
    impact,
    evidence: [{
      path: file,
      line_start: line,
      line_end: line,
      excerpt: excerpt(claim),
      claim: claim ? String(claim).slice(0, 500) : undefined,
    }],
    recommendation,
    effort: "M",
    owner: "Security",
    verification: "The pattern is removed or replaced with a safe API and the regression test confirms it.",
    confidence,
    status,
    rule_id: rule,
    source: "owasp-coverage",
    remediation: { kind: "manual", summary: recommendation, status: "needs_validation" },
    proof_of_concept: null,
  });

  const programFile = files.find((file) => /(^|\/)Program\.(cs|java|kt|js|ts)$/i.test(rel(repo, file)));
  const programText = programFile ? readText(programFile) : "";
  const globalAuthz = /RequireAuthorization|AuthorizeFilter|FallbackPolicy|AddAuthorization\s*\([^)]*FallbackPolicy|AutoValidateAntiforgeryToken/i.test(programText);

  for (const filePath of files) {
    const file = rel(repo, filePath);
    const text = readText(filePath);
    if (!text) continue;

    const vendored = /\.min\.(js|css)$/i.test(file) || /(^|\/)(lib|vendor)\//i.test(file) || /wwwroot\/lib\//i.test(file);
    if (SOURCE.test(file) && !vendored) {
      const lines = text.split(/\r?\n/);

      // A03: string-built SQL.
      lines.forEach((line, index) => {
        const interpolated = /(\$\s*"[^"]*"|`[^`]*`)/.test(line)
          && /\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b/i.test(line)
          && /(\{[^}]+\}|\$\{[^}]+\})/.test(line);
        const concatenated = /["'][^"']*\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"']*["']\s*\+/i.test(line);
        if (!interpolated && !concatenated) return;
        push(make({
          severity: "high",
          title: `SQL injection through string-built query in ${path.basename(file)}`,
          impact: "The query text is assembled with interpolated or concatenated input. An attacker can change the SQL structure (for example UNION or boolean injection) instead of supplying a value.",
          file,
          line: index + 1,
          claim: line,
          recommendation: "Use parameterized queries or the ORM's bound-parameter API; never interpolate request values into SQL.",
          rule: "owasp.a03.sql_injection",
        }));
      });

      // A09: log injection.
      let logHits = 0;
      lines.forEach((line, index) => {
        if (logHits >= 10) return;
        if (!/(?:Log|Write|LogInformation|LogWarning|LogError|LogDebug|LogTrace)\s*\(\s*\$"/i.test(line)) return;
        const withoutDates = line.replace(/\{[^}]*DateTime[^}]*\}/gi, "");
        if (!/\{[A-Za-z_][^}]*\}/.test(withoutDates)) return;
        logHits += 1;
        push(make({
          severity: "medium",
          title: "User-controlled values are written to logs without encoding",
          impact: "Request-controlled values are interpolated into a log line. Newlines and log prefixes can be injected to forge entries, hide activity, or break log parsing.",
          file,
          line: index + 1,
          claim: line,
          recommendation: "Log structured fields instead of concatenated text; strip CR/LF and encode user input before writing.",
          rule: "owasp.a09.log_injection",
        }));
      });

      // A05: seeded default administrator credentials.
      if (/Md5Hex\s*\(\s*"admin"\s*\)/i.test(text) || (/(INSERT\s+INTO\s+Users)/i.test(text) && /"admin"/i.test(text) && /password/i.test(text))) {
        const index = text.search(/Md5Hex\s*\(\s*"admin"\s*\)/i);
        const line = index >= 0 ? lineNumberAt(text, index) : 1;
        push(make({
          severity: "high",
          title: "Default administrative credentials are seeded in code",
          impact: "A known administrator password is created at startup. Anyone who can reach the login form can sign in with the default credentials if they are not changed.",
          file,
          line,
          claim: "A built-in admin account is inserted with a fixed password.",
          recommendation: "Remove seeded production credentials; require first-run setup or an environment-provided, rotated secret.",
          rule: "owasp.a05.default_admin_credentials",
        }));
      }

      // A01: unauthenticated destructive endpoint.
      if (/Controller\.(cs|java|kt)$/i.test(path.basename(file)) && !/\[Authorize/i.test(text) && !globalAuthz) {
        const destructive = /\[Http(?:Delete|Post\s*\(\s*"purge"\s*\)|Post\s*\(\s*"delete"\s*\)|Post\s*\(\s*"clear"\s*\))/i;
        const lines2 = text.split(/\r?\n/);
        let hits = 0;
        lines2.forEach((line, index) => {
          if (hits >= 3 || !destructive.test(line)) return;
          const windowText = lines2.slice(index, index + 12).join("\n");
          const method = windowText.match(/public\s+[^\n]*\b([A-Za-z0-9_]+)\s*\(/);
          if (!method) return;
          hits += 1;
          push(make({
            severity: "high",
            title: `Unauthenticated destructive endpoint ${path.basename(file, path.extname(file))}.${method[1]}`,
            impact: "A state-changing or destructive action is reachable without an authorization attribute, so an unauthenticated caller can delete or modify data.",
            file,
            line: index + 1,
            claim: line,
            recommendation: "Require authentication and an authorization policy on the action or controller.",
            rule: "owasp.a01.unauthenticated_destructive_endpoint",
          }));
        });
      }

      // A01: object identifier used without an ownership check.
      const idorActions = [...text.matchAll(/public\s+(?:async\s+)?(?:Task<)?IActionResult>?\s+(Download|View|Details|Reveal)\s*\(\s*(?:long|int)\s+(\w*id\w*)/gi)];
      for (const match of idorActions.slice(0, 6)) {
        const block = text.slice(match.index, match.index + 1600);
        if (!/\[Authorize/i.test(text.slice(0, 500)) && !/\[Authorize/i.test(block)) continue;
        if (!/WHERE\s+Id\s*=\s*[$@]?(?:id|\$id)/i.test(block)) continue;
        const queryText = (block.match(/(?:QueryOne|Query)\s*\(\s*"([^"]+)"/i) || [])[1] || "";
        if (/WHERE[\s\S]{0,100}(?:OwnerId|UserId)/i.test(queryText)) continue;
        push(make({
          severity: "high",
          title: `Object identifier used without an ownership check in ${path.basename(file, path.extname(file))}.${match[1]}`,
          impact: "The action loads an object by its client-supplied id and returns it without comparing the object owner to the authenticated user. Any signed-in user can read another user's object by changing the id.",
          file,
          line: lineNumberAt(text, match.index),
          claim: excerpt(match[0]),
          recommendation: "Add the authenticated user's id to the lookup (WHERE Id=$id AND OwnerId=$user) and return 404 when the object is not owned by the caller.",
          rule: "owasp.a01.idor_object_lookup",
        }));
      }

      // A01: open redirect through a client-controlled return URL.
      const redirectMatch = text.match(/return\s+Redirect\s*\(\s*(?:returnUrl|redirect|next|continue)\b/i);
      if (redirectMatch) {
        push(make({
          severity: "medium",
          title: "Open redirect through a client-controlled return URL",
          impact: "After login the application redirects to an arbitrary client-supplied destination. An attacker can use the trusted origin for phishing or to carry a session into an attacker-controlled page.",
          file,
          line: lineNumberAt(text, redirectMatch.index),
          claim: excerpt(redirectMatch[0]),
          recommendation: "Allowlist relative return paths and reject absolute or protocol-relative destinations.",
          rule: "owasp.a01.open_redirect",
        }));
      }

      // A04: password-reset link built from the Host header.
      if (/Request\.Host/i.test(text) && /(reset|forgot|password|link)/i.test(text)) {
        const index = text.search(/Request\.Host/i);
        push(make({
          severity: "high",
          title: "Password-reset link trusts the Host header",
          impact: "The reset link is built from Request.Host. An attacker who controls the Host header can make the application send a reset link to an attacker-controlled host, stealing the token.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index - 80, index + 160)),
          recommendation: "Use a fixed canonical public base URL from configuration for security-sensitive links; reject unexpected Host headers at the proxy.",
          rule: "owasp.a04.host_header_reset",
        }));
      }

      // A07: registration accepts a password without a length/complexity check.
      if (/HttpPost\("Register"\)/i.test(text) && /string\s+password/i.test(text)) {
        const blockStart = text.search(/HttpPost\("Register"\)/i);
        const block = text.slice(blockStart, blockStart + 2200);
        if (!/(\bpassword\.Length\b|MinLength|RegularExpression|Regex\.|PasswordValidator|passwordPolicy)/i.test(block)) {
          push(make({
            severity: "medium",
            title: "Registration does not enforce a password policy",
            impact: "A new account can be created with a one-character or trivially guessable password. This increases the success of credential guessing and credential stuffing.",
            file,
            line: lineNumberAt(text, blockStart),
            claim: excerpt(block.split(/\r?\n/).find((line) => /password/i.test(line)) || "Registration accepts password"),
            recommendation: "Enforce a minimum length (for example 12), check against breached-password lists, and validate the policy server-side.",
            rule: "owasp.a07.weak_password_policy",
          }));
        }
      }

      // A03: CSV export writes user-controlled cells verbatim.
      if (/Http(?:Get|Post)\("Export"\)/i.test(text) && /(StringBuilder|\.Append\()/i.test(text) && /(Subject|Body|Name|Email|InternalNote)/i.test(text) && !/(StartsWith\("="\)|csvEscape|sanitizeCsv|EscapeCsv)/i.test(text)) {
        const index = text.search(/Http(?:Get|Post)\("Export"\)/i);
        push(make({
          severity: "high",
          title: "CSV export writes user-controlled cells without formula escaping",
          impact: "A cell beginning with =, +, -, or @ is preserved in the export. Opening the CSV in a spreadsheet can execute a formula and exfiltrate data.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index, index + 220)),
          recommendation: "Prefix cells that begin with =, +, -, or @ with a single quote and quote every CSV field.",
          rule: "owasp.a03.csv_injection",
        }));
      }

      // A04: coupon application does not check prior use.
      if (/ApplyCoupon/i.test(text) && /Coupons\.Add|DiscountPercent/i.test(text) && !/(Coupons\.Contains|already|single.?use|usedCount|redemption)/i.test(text)) {
        const index = text.search(/ApplyCoupon/i);
        push(make({
          severity: "medium",
          title: "Coupon application does not reject reuse",
          impact: "The same coupon can be added repeatedly and increases the discount each time. An attacker can stack a single-use coupon until the order total is zero or negative.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index, index + 220)),
          recommendation: "Persist coupon redemptions per account/order, reject duplicates, and recompute the discount server-side.",
          rule: "owasp.a04.coupon_reuse",
        }));
      }

      // A10: substring allowlist bypass.
      if (/url\.Contains\s*\(\s*"([^"]+)"/i.test(text) && /(GetAsync|HttpClient|WebRequest)/i.test(text)) {
        const index = text.search(/url\.Contains\s*\(/i);
        push(make({
          severity: "high",
          title: "URL allowlist uses a substring match",
          impact: "An attacker can satisfy the substring check with a host such as images.example.local.attacker.test or include the approved string in the path, then direct the server to an arbitrary destination.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index, index + 160)),
          recommendation: "Parse the URL, compare the exact hostname against an allowlist, and block private, loopback, link-local, and metadata addresses.",
          rule: "owasp.a10.ssrf_allowlist_bypass",
        }));
      }

      // A02: unsalted MD5 password hashing.
      if (/MD5\.(?:HashData|Create)|Md5Hex/i.test(text)) {
        const index = text.search(/MD5\.(?:HashData|Create)|Md5Hex/i);
        push(make({
          severity: "high",
          title: "Unsalted MD5 is used for password hashing",
          impact: "MD5 is fast and unsalted, so an attacker who reads the user table can crack passwords with precomputed tables or commodity GPUs.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index, index + 160)),
          recommendation: "Use a memory-hard password hash such as Argon2id, scrypt, or bcrypt with a unique salt and appropriate work factor.",
          rule: "owasp.a02.md5_password_hash",
        }));
      }

      // A02: AES-ECB with a static key.
      if (/CipherMode\.ECB/i.test(text)) {
        const index = text.search(/CipherMode\.ECB/i);
        push(make({
          severity: "high",
          title: "AES-ECB is used with a static key",
          impact: "ECB encrypts identical plaintext blocks to identical ciphertext blocks and leaks structure. A static key in source compromises every deployment.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index, index + 180)),
          recommendation: "Use AES-GCM with a random nonce and a key from a secret manager; never embed the key in source.",
          rule: "owasp.a02.aes_ecb_static_key",
        }));
      }

      // A02: TLS certificate validation disabled.
      if (/ServerCertificateCustomValidationCallback[\s\S]{0,120}=>\s*true/i.test(text)) {
        const index = text.search(/ServerCertificateCustomValidationCallback/i);
        push(make({
          severity: "high",
          title: "TLS certificate validation is disabled",
          impact: "Every certificate is accepted, including an attacker's. Any outbound or inbound TLS connection using this client is exposed to man-in-the-middle interception.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index, index + 180)),
          recommendation: "Remove the custom callback and let the platform validate certificates; pin a CA only when the trust model requires it.",
          rule: "owasp.a02.tls_validation_disabled",
        }));
      }

      // A03: command injection through a shell string.
      const commandLine = text.match(/"[^"\n]*"\s*\+\s*\w+[^;\n]*;[\s\S]{0,200}(?:ShellRunner\.Run|Process\.Start)/i)
        || text.match(/(?:ShellRunner\.Run|Process\.Start)\s*\([^\n]*\+[^\n]*\)/i);
      if (commandLine) {
        push(make({
          severity: "high",
          title: "Command injection through a concatenated shell command",
          impact: "User-controlled input is concatenated into a command passed to a shell. An attacker can append shell metacharacters and execute arbitrary operating-system commands.",
          file,
          line: lineNumberAt(text, commandLine.index),
          claim: excerpt(commandLine[0]),
          recommendation: "Use an argument array and a fixed executable; never concatenate input into a shell string.",
          rule: "owasp.a03.command_injection",
        }));
      }

      // A08: unsigned assembly loading.
      if (/Assembly\.Load\s*\(/i.test(text) && /(IFormFile|Request\.|ReadAllBytes|byte\[\])/i.test(text)) {
        const index = text.search(/Assembly\.Load\s*\(/i);
        push(make({
          severity: "high",
          title: "Unsigned assembly is loaded from uploaded bytes",
          impact: "The application loads an arbitrary assembly supplied by the caller. There is no signature, hash, allowlist, or publisher check, so uploaded code runs in the application process.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index - 120, index + 160)),
          recommendation: "Sign plugins, verify a trusted publisher and hash, and load only from a controlled directory. Prefer a separate process with least privilege.",
          rule: "owasp.a08.unsigned_assembly_load",
        }));
      }

      // A08: downloaded script executed without integrity verification.
      if (/(GetBytesAsync|DownloadData|ReadAsByteArrayAsync)\s*\(/i.test(text) && /(ProcessStartInfo|Process\.Start|File\.WriteAllBytes)/i.test(text)) {
        const index = text.search(/(GetBytesAsync|DownloadData|ReadAsByteArrayAsync)\s*\(/i);
        push(make({
          severity: "high",
          title: "Downloaded update is executed without signature or checksum verification",
          impact: "The application downloads a file from a client-supplied URL, writes it, and executes it. An attacker who controls the URL can run arbitrary code as the application user.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index - 80, index + 220)),
          recommendation: "Require a signed package, verify the signature and checksum against a trusted key, use HTTPS with certificate validation, and execute in a sandboxed updater.",
          rule: "owasp.a08.unsigned_update_execution",
        }));
      }

      // A05: XML external entity processing.
      if (/DtdProcessing\s*=\s*DtdProcessing\.Parse/i.test(text) && /XmlResolver|XmlUrlResolver|XmlReader/i.test(text)) {
        const index = text.search(/DtdProcessing\s*=\s*DtdProcessing\.Parse/i);
        push(make({
          severity: "high",
          title: "XML parser enables DTD and external entity resolution",
          impact: "The XML reader accepts a DOCTYPE and resolves external entities. An attacker can read local files or make server-side requests through the parser.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index - 100, index + 220)),
          recommendation: "Set DtdProcessing to Prohibit, disable XmlResolver, and reject documents that contain a DOCTYPE.",
          rule: "owasp.a05.xxe",
        }));
      }

      // A09: authentication failures are logged but not audited.
      if (/login failed/i.test(text) && !/Audit/i.test(text)) {
        const index = text.search(/login failed/i);
        push(make({
          severity: "medium",
          title: "Failed authentication is logged but not audited",
          impact: "Failed logins are written to a text log but not recorded as structured audit events. Detection, alerting, and investigations cannot reliably query failed authentication or administrative actions.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index - 60, index + 120)),
          recommendation: "Write structured audit records for successful and failed authentication and privileged actions, with actor, source, target, and outcome.",
          rule: "owasp.a09.missing_auth_audit",
        }));
      }
    }

    if (path.basename(file) === "Dockerfile") {
      const lines = text.split(/\r?\n/);
      lines.forEach((line, index) => {
        const match = line.match(/^\s*FROM\s+\S+:([0-9]+\.[0-9]+\.[0-9]+)/i);
        if (!match) return;
        push(make({
          severity: "medium",
          title: `Container base image is pinned to an old patch tag (${match[1]})`,
          impact: "A fixed patch tag does not receive security updates. The image can drift behind the vendor's patched release and carry known vulnerabilities.",
          file,
          line: index + 1,
          claim: excerpt(line),
          recommendation: "Track a maintained patch stream, rebuild regularly, and pin the resulting image by digest.",
          rule: "owasp.a06.outdated_base_image",
        }));
      });
    }

    if (VIEW.test(file)) {
      const lines = text.split(/\r?\n/);
      // A03: unescaped Razor output.
      lines.forEach((line, index) => {
        if (!/@Html\.Raw\s*\(/i.test(line)) return;
        const dynamic = /\b(ViewBag|Model|Request|Query|Form|ticket|item|result)\b/i.test(line);
        push(make({
          severity: dynamic ? "high" : "medium",
          title: "Unescaped Razor output enables cross-site scripting",
          impact: "Values rendered with Html.Raw bypass Razor's HTML encoding. A reflected or stored value can execute script in a victim's session.",
          file,
          line: index + 1,
          claim: line,
          recommendation: "Render with the default encoded output (@Model.Value) or sanitize with a strict allow-list before Html.Raw.",
          rule: "owasp.a03.razor_xss",
          status: "confirmed",
        }));
      });
      // A03: DOM XSS through innerHTML fed by URL/input.
      if (/\.innerHTML\s*=/i.test(text) && /(location\.(?:hash|search)|decodeURIComponent\s*\(\s*location|getElementById\s*\(\s*['"]message['"]\s*\)\.value)/i.test(text)) {
        const index = text.search(/\.innerHTML\s*=/i);
        push(make({
          severity: "high",
          title: "DOM cross-site scripting through unsanitized innerHTML",
          impact: "URL or input-controlled text is written to innerHTML, so a crafted link or message executes script in the page origin.",
          file,
          line: lineNumberAt(text, index),
          claim: excerpt(text.slice(index, index + 200)),
          recommendation: "Use textContent or sanitize with a strict HTML policy before assigning innerHTML.",
          rule: "owasp.a03.dom_xss",
        }));
      }
      // A06: missing SRI for local library includes.
      const sriTags = [];
      lines.forEach((line, index) => {
        const script = /<script\b[^>]*\bsrc\s*=\s*["'][^"']*(?:~\/lib\/|\/lib\/)/i.test(line);
        const css = /<link\b[^>]*\bhref\s*=\s*["'][^"']*(?:~\/lib\/|\/lib\/)/i.test(line);
        if (!script && !css) return;
        if (/\bintegrity\s*=/i.test(line)) return;
        sriTags.push({ line: index + 1, text: excerpt(line) });
      });
      if (sriTags.length) {
        push(make({
          severity: "medium",
          title: "Static library includes lack Subresource Integrity",
          impact: "A tampered or replaced library file executes in every user's browser. SRI pins the expected content hash.",
          file,
          line: sriTags[0].line,
          claim: sriTags.map((tag) => `line ${tag.line}: ${tag.text}`).join(" | ").slice(0, 800),
          recommendation: "Add integrity and crossorigin attributes to every static script and stylesheet include.",
          rule: "owasp.a06.missing_sri",
        }));
      }
      // A01: POST form without an anti-forgery token.
      const formRegex = /<form\b[^>]*>/gi;
      let formMatch;
      let csrfHits = 0;
      while ((formMatch = formRegex.exec(text)) && csrfHits < 5) {
        const tag = formMatch[0];
        if (!/method\s*=\s*["']?post/i.test(tag) && !/method\s*=\s*["']?post/i.test(text.slice(formMatch.index, formMatch.index + 400))) continue;
        const block = text.slice(formMatch.index, formMatch.index + 2000);
        if (/@Html\.AntiForgeryToken\s*\(/i.test(block) || /asp-antiforgery\s*=\s*["']?true/i.test(tag)) continue;
        const action = (tag.match(/action\s*=\s*["']([^"']+)/i) || [])[1] || "";
        const parts = action.replace(/^~\//, "/").replace(/^\//, "").split("/").filter(Boolean);
        const controller = parts[0] || path.basename(path.dirname(file));
        const actionName = parts[1] || path.basename(file, path.extname(file));
        const controllerFile = files.find((candidate) => new RegExp(`(^|/)${controller}Controller\\.(cs|java|kt)$`, "i").test(rel(repo, candidate)));
        const controllerText = controllerFile ? readText(controllerFile) : "";
        const actionBlock = controllerText ? controllerText.slice(controllerText.indexOf(actionName)) : "";
        if (!controllerText || /\[(?:ValidateAntiForgeryToken|AutoValidateAntiforgeryToken)/i.test(actionBlock) || /\[AutoValidateAntiforgeryToken/i.test(controllerText) || globalAuthz) continue;
        csrfHits += 1;
        push(make({
          severity: "high",
          title: `Missing anti-forgery token on ${controller}/${actionName} form`,
          impact: "The state-changing form can be submitted cross-site with the victim's session (CSRF), for example to transfer funds.",
          file,
          line: lineNumberAt(text, formMatch.index),
          claim: tag,
          recommendation: "Add @Html.AntiForgeryToken() and validate it, or apply [AutoValidateAntiforgeryToken] to the controller.",
          rule: "owasp.a01.csrf_form",
        }));
      }
    }

    // A06: vendored front-end libraries with known advisories.
    if (/\.(?:min\.)?(?:js|css)$/i.test(file) && /(?:^|\/)(?:lib|vendor|wwwroot)\//i.test(file)) {
      const name = path.basename(file).toLowerCase();
      const version = name.match(/(jquery|bootstrap|lodash)[-.](\d+)\.(\d+)\.(\d+)/i);
      if (version) {
        const [, lib, major, minor, patch] = version;
        const v = [Number(major), Number(minor), Number(patch)];
        const below = (a, b, c) => v[0] < a || (v[0] === a && (v[1] < b || (v[1] === b && v[2] < c)));
        if (lib === "jquery" && below(3, 5, 0)) {
          push(make({
            severity: "medium",
            title: `Vulnerable jQuery ${version[2]}.${version[3]}.${version[4]} is bundled`,
            impact: "jQuery before 3.5.0 is affected by cross-site scripting advisories (CVE-2020-11022, CVE-2020-11023) when processing untrusted HTML.",
            file,
            line: 1,
            claim: `Bundled ${path.basename(file)}`,
            recommendation: "Upgrade to jQuery 3.5.0 or later and add SRI.",
            rule: "owasp.a06.vulnerable_jquery",
          }));
        } else if (lib === "bootstrap" && below(3, 4, 1)) {
          push(make({
            severity: "medium",
            title: `Vulnerable Bootstrap ${version[2]}.${version[3]}.${version[4]} is bundled`,
            impact: "Bootstrap before 3.4.1 is affected by cross-site scripting in tooltip/data-attribute handling (CVE-2019-8331).",
            file,
            line: 1,
            claim: `Bundled ${path.basename(file)}`,
            recommendation: "Upgrade to Bootstrap 3.4.1 or 4.3.1+ and add SRI.",
            rule: "owasp.a06.vulnerable_bootstrap",
          }));
        } else if (lib === "lodash" && below(4, 17, 19)) {
          push(make({
            severity: "high",
            title: `Vulnerable lodash ${version[2]}.${version[3]}.${version[4]} is bundled`,
            impact: "lodash before 4.17.19 is affected by prototype pollution (CVE-2020-8203), which can alter object behaviour across the app.",
            file,
            line: 1,
            claim: `Bundled ${path.basename(file)}`,
            recommendation: "Upgrade to lodash 4.17.21 and add SRI.",
            rule: "owasp.a06.vulnerable_lodash",
          }));
        }
      }
    }

    // A07: weak JWT signing secret.
    if (/(^|\/)appsettings[^/]*\.json$/i.test(file)) {
      try {
        const parsed = JSON.parse(text);
        const jwt = parsed?.Jwt || parsed?.jwt || parsed?.JWT || null;
        const secret = jwt?.Secret || jwt?.secret || null;
        if (typeof secret === "string" && secret.length > 0 && secret.length < 32) {
          const index = text.search(/"Secret"\s*:/i);
          push(make({
            severity: "high",
            title: "Weak JWT signing secret",
            impact: "A short signing secret can be brute-forced or guessed, allowing an attacker to forge tokens with arbitrary roles and impersonate administrators.",
            file,
            line: index >= 0 ? lineNumberAt(text, index) : 1,
            claim: "<redacted> The configured JWT secret is shorter than 32 characters.",
            recommendation: "Use a randomly generated secret of at least 32 bytes from a secret manager.",
            rule: "owasp.a07.weak_jwt_secret",
          }));
        }
      } catch { /* not JSON */ }
    }
  }

  return findings;
}
