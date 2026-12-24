import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { walkFiles } from "../../../review-kit/scripts/lib.mjs";

const CI_ADVISORY_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../review-kit/data/ci-advisories.json",
);

let ciAdvisoryCache = null;

function ciAdvisories() {
  if (ciAdvisoryCache) return ciAdvisoryCache;
  try {
    const parsed = JSON.parse(fs.readFileSync(CI_ADVISORY_PATH, "utf8"));
    ciAdvisoryCache = Array.isArray(parsed.actions) ? parsed.actions : [];
  } catch {
    ciAdvisoryCache = [];
  }
  return ciAdvisoryCache;
}

function parseActionVersion(ref) {
  const match = String(ref || "").match(/^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!match) return null;
  return { major: Number(match[1]), minor: Number(match[2] || 0), patch: Number(match[3] || 0) };
}

function compareActionVersions(left, right) {
  for (const key of ["major", "minor", "patch"]) {
    if (left[key] !== right[key]) return left[key] < right[key] ? -1 : 1;
  }
  return 0;
}

function actionVersionInRange(version, range) {
  return String(range || "")
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean)
    .every((part) => {
      const match = part.match(/^(<=|>=|<|>|=)?\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
      if (!match) return true;
      const target = { major: Number(match[2]), minor: Number(match[3] || 0), patch: Number(match[4] || 0) };
      const comparison = compareActionVersions(version, target);
      switch (match[1] || "=") {
        case "<": return comparison < 0;
        case "<=": return comparison <= 0;
        case ">": return comparison > 0;
        case ">=": return comparison >= 0;
        default: return comparison === 0;
      }
    });
}

function actionAdvisoryFindings(rel, lines) {
  const findings = [];
  const advisories = ciAdvisories();
  if (!advisories.length) return findings;
  for (let index = 0; index < lines.length; index += 1) {
    const match = lines[index].match(/^\s*(?:-\s*)?uses:\s*([^\s#]+)/);
    if (!match) continue;
    const value = match[1];
    if (value.startsWith("./") || value.startsWith("../") || value.startsWith("${{") || /^docker:\/\//i.test(value)) continue;
    const at = value.lastIndexOf("@");
    if (at < 0) continue;
    const action = value.slice(0, at);
    const ref = value.slice(at + 1);
    if (/^[0-9a-f]{40}$/i.test(ref)) continue;
    const version = parseActionVersion(ref);
    if (!version) continue;
    for (const advisory of advisories) {
      if (String(advisory.action).toLowerCase() !== action.toLowerCase()) continue;
      if (!actionVersionInRange(version, advisory.affected)) continue;
      findings.push(finding({
        severity: advisory.severity || "high",
        title: `Vulnerable CI action: ${action}@${ref} (${advisory.id})`,
        impact: advisory.impact,
        evidence: [{
          path: rel,
          line_start: index + 1,
          line_end: index + 1,
          excerpt: lines[index].trim().slice(0, 300),
          claim: `${action}@${ref} matches ${advisory.id} (${advisory.affected}).`,
        }],
        recommendation: advisory.recommendation,
        verification: `The workflow pins ${action} to a commit SHA at or after ${advisory.fixed}, and exposed secrets have been rotated.`,
        confidence: "high",
        status: "needs_validation",
      }));
    }
  }
  return findings;
}

function relative(repo, file) {
  return path.relative(repo, file).split(path.sep).join("/");
}

function readLines(file) {
  try {
    const stat = fs.statSync(file);
    if (stat.size > 1024 * 1024) return null;
    const text = fs.readFileSync(file, "utf8");
    if (text.includes("\0")) return null;
    return text.split(/\r\n|\r|\n/);
  } catch {
    return null;
  }
}

function finding({ severity, title, impact, evidence, recommendation, effort = "S", owner = "Security", verification, confidence = "high", status = "confirmed" }) {
  return {
    severity,
    category: "security",
    title,
    impact,
    evidence,
    recommendation,
    effort,
    owner,
    verification,
    confidence,
    status,
  };
}

const UNTRUSTED_CONTEXT = /\$\{\{\s*(?:github\.event|inputs\.|github\.head_ref|github\.ref_name)/;

function workflowEvents(workflow) {
  const value = workflow?.on;
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.map(String);
  if (value && typeof value === "object") return Object.keys(value);
  return [];
}

function jobConcurrency(job) {
  const value = job?.concurrency;
  if (!value) return null;
  if (typeof value === "string") return { group: value, cancel: false };
  if (typeof value === "object") {
    return {
      group: String(value.group || ""),
      cancel: value["cancel-in-progress"] === true || /true/i.test(String(value["cancel-in-progress"] || "")),
    };
  }
  return null;
}

function lineFor(lines, pattern) {
  const index = lines.findIndex((line) => pattern.test(line));
  return index >= 0 ? index + 1 : 1;
}

function workflowStateMachineFindings(rel, text) {
  let workflow;
  try {
    workflow = parseYaml(text);
  } catch {
    return [];
  }
  if (!workflow || typeof workflow !== "object") return [];
  const lines = text.split(/\r?\n/);
  const events = workflowEvents(workflow);
  const forkEvent = events.some((event) => /^pull_request(?:_target)?$/i.test(event));
  const workflowRun = events.some((event) => /^workflow_run$/i.test(event));
  const findings = [];

  if (events.some((event) => /^pull_request_target$/i.test(event)) && !workflow.permissions) {
    findings.push(finding({
      severity: "medium",
      title: "pull_request_target workflow does not declare token permissions",
      impact: "Without an explicit permissions block, the workflow receives the repository default token permissions. A compromised step in a privileged fork-PR workflow can inherit broader write access than intended.",
      evidence: [{
        path: rel,
        line_start: lineFor(lines, /^\s*on\s*:/i),
        line_end: lineFor(lines, /^\s*on\s*:/i),
        excerpt: lines[lineFor(lines, /^\s*on\s*:/i) - 1]?.trim().slice(0, 300) || "",
        claim: "The workflow uses pull_request_target without a permissions block.",
      }],
      recommendation: "Add an explicit least-privilege permissions block, for example contents: read, and grant write scopes only to the job that needs them.",
      verification: "The workflow declares explicit permissions and does not inherit the repository default.",
      confidence: "high",
      status: "needs_validation",
    }));
  }

  const jobs = workflow.jobs && typeof workflow.jobs === "object" ? Object.entries(workflow.jobs) : [];
  for (const [jobName, job] of jobs) {
    if (!job || typeof job !== "object") continue;
    const concurrency = jobConcurrency(job);
    if (concurrency && forkEvent) {
      const line = lineFor(lines, new RegExp(`^\\s*${jobName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*:`));
      findings.push(finding({
        severity: "high",
        title: `Job-level concurrency on a fork pull request: ${jobName}`,
        impact: "A fork pull request job can be cancelled by another run in the same concurrency group. Cancellation can re-emit or advance sibling jobs. If approval is represented as job state, the re-emitted job can reach a runner without the approval decision being re-checked.",
        evidence: [{
          path: rel,
          line_start: line,
          line_end: line,
          excerpt: lines[line - 1]?.trim().slice(0, 300) || jobName,
          claim: "The job uses concurrency in a workflow triggered by a fork pull request.",
        }],
        recommendation: "Do not use cancel-in-progress job concurrency for fork pull request workflows, or re-check the approval decision on every job transition before runner pickup.",
        verification: "A second run in the same concurrency group cannot advance a job from an unapproved fork pull request to a runner.",
        confidence: "medium",
        status: "needs_validation",
      }));
    }
    if (workflowRun && (job.secrets || /write/i.test(JSON.stringify(job.permissions || {})))) {
      const line = lineFor(lines, new RegExp(`^\\s*${jobName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*:`));
      findings.push(finding({
        severity: "high",
        title: `workflow_run job with secrets or write permissions: ${jobName}`,
        impact: "workflow_run can consume artifacts or metadata produced by an untrusted pull request workflow. If the job then runs PR-controlled content with secrets or a write token, the trust boundary is bypassed.",
        evidence: [{
          path: rel,
          line_start: line,
          line_end: line,
          excerpt: lines[line - 1]?.trim().slice(0, 300) || jobName,
          claim: "The workflow_run job has secrets or write permissions.",
        }],
        recommendation: "Treat workflow_run inputs as untrusted. Validate artifact provenance, avoid executing PR-controlled code, and scope secrets and token permissions to the minimum required.",
        verification: "The workflow_run job cannot execute pull-request-controlled code with secrets or write permissions.",
        confidence: "medium",
        status: "needs_validation",
      }));
    }
  }
  return findings;
}

function workflowFindings(rel, lines) {
  const findings = [];
  let runIndent = null;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = line.match(/^\s*/)[0].length;
    const run = line.match(/^(\s*)run:\s*(.*)$/);
    if (run) {
      const inline = run[2];
      if (inline && UNTRUSTED_CONTEXT.test(inline)) {
        findings.push(finding({
          severity: "high",
          title: "GitHub Actions run step interpolates untrusted context into a shell command",
          impact: "A workflow dispatcher or event author can place shell metacharacters in the interpolated value. Because the value is substituted before the shell runs, it can execute arbitrary commands on the runner, including runners with production cloud credentials.",
          evidence: [{
            path: rel,
            line_start: index + 1,
            line_end: index + 1,
            excerpt: trimmed.slice(0, 300),
            claim: "An untrusted github.event/inputs/ref value is interpolated directly inside run:.",
          }],
          recommendation: "Pass the value through an env: entry and quote the environment variable in run:. Never interpolate event context directly into a shell command.",
          verification: "The run step contains no ${{ github.event }}, ${{ inputs. }}, ${{ github.head_ref }}, or ${{ github.ref_name }} expressions; values are passed through env: and quoted.",
        }));
      }
      runIndent = indent;
      continue;
    }
    if (runIndent !== null) {
      if (indent > runIndent || !trimmed) {
        if (UNTRUSTED_CONTEXT.test(line)) {
          findings.push(finding({
            severity: "high",
            title: "GitHub Actions run block interpolates untrusted context into a shell command",
            impact: "A workflow dispatcher or event author can place shell metacharacters in the interpolated value. Because the value is substituted before the shell runs, it can execute arbitrary commands on the runner, including runners with production cloud credentials.",
            evidence: [{
              path: rel,
              line_start: index + 1,
              line_end: index + 1,
              excerpt: trimmed.slice(0, 300),
              claim: "An untrusted github.event/inputs/ref value is interpolated directly inside a run: block.",
            }],
            recommendation: "Pass the value through an env: entry and quote the environment variable in the run block. Never interpolate event context directly into a shell command.",
            verification: "The run block contains no ${{ github.event }}, ${{ inputs. }}, ${{ github.head_ref }}, or ${{ github.ref_name }} expressions; values are passed through env: and quoted.",
          }));
        }
        continue;
      }
      runIndent = null;
    }
  }

  const unpinned = [];
  for (let index = 0; index < lines.length; index += 1) {
    // Steps are commonly written as "- uses: owner/action@v1". Accept both the
    // list-item form and a bare key, and ignore local/docker/expression uses
    // that do not resolve to a remote action ref.
    const match = lines[index].match(/^\s*(?:-\s*)?uses:\s*([^\s#]+)/);
    if (!match) continue;
    const value = match[1];
    if (value.startsWith("./") || value.startsWith("../") || value.startsWith("${{") || /^docker:\/\//i.test(value)) continue;
    const ref = value.includes("@") ? value.slice(value.lastIndexOf("@") + 1) : "";
    if (!/^[0-9a-f]{40}$/i.test(ref)) {
      unpinned.push({
        path: rel,
        line_start: index + 1,
        line_end: index + 1,
        excerpt: lines[index].trim().slice(0, 300),
        claim: `${value} is pinned to a mutable tag or branch, not a full commit SHA.`,
      });
    }
  }
  if (unpinned.length) {
    findings.push(finding({
      severity: "low",
      title: "GitHub Actions are pinned to mutable tags instead of commit SHAs",
      impact: "A mutable action tag can be moved by the action owner or compromised upstream. A workflow run then executes different code without a repository change.",
      evidence: unpinned.slice(0, 10),
      recommendation: "Pin every third-party action to a full 40-character commit SHA. Keep the human-readable version in a comment and update it through Dependabot or Renovate.",
      verification: "Every uses: entry resolves to a 40-character commit SHA.",
      confidence: "high",
      status: "needs_validation",
    }));
  }

  const text = lines.join("\n");
  findings.push(...workflowStateMachineFindings(rel, text));
  findings.push(...actionAdvisoryFindings(rel, lines));
  if (/pull_request_target/i.test(text)) {
    const checkout = lines.findIndex((line) => /uses:\s*actions\/checkout/i.test(line));
    const prHead = lines.findIndex((line) => /github\.event\.pull_request\.head/i.test(line));
    if (checkout >= 0 && prHead >= 0) {
      findings.push(finding({
        severity: "high",
        title: "pull_request_target workflow checks out untrusted pull request code",
        impact: "pull_request_target runs with repository secrets and a write token. Checking out the pull request head lets a fork author run arbitrary code with those privileges.",
        evidence: [{
          path: rel,
          line_start: Math.min(checkout, prHead) + 1,
          line_end: Math.max(checkout, prHead) + 1,
          excerpt: lines[Math.min(checkout, prHead)].trim().slice(0, 300),
          claim: "The workflow uses pull_request_target and checks out the pull request head.",
        }],
        recommendation: "Do not check out or execute untrusted PR code under pull_request_target. Use pull_request with read-only permissions, or split the privileged follow-up into a separate workflow_run job with strict artifact validation.",
        verification: "pull_request_target workflows do not execute code from the pull request head.",
      }));
    }
  }
  const writeAll = lines.findIndex((line) => /permissions:\s*write-all/i.test(line));
  if (writeAll >= 0) {
    findings.push(finding({
      severity: "medium",
      title: "GitHub Actions workflow requests write-all permissions",
      impact: "A compromised or injected workflow step receives write access to every repository scope, including contents, packages, and actions.",
      evidence: [{
        path: rel,
        line_start: writeAll + 1,
        line_end: writeAll + 1,
        excerpt: lines[writeAll].trim().slice(0, 300),
        claim: "The workflow grants write-all token permissions.",
      }],
      recommendation: "Declare the minimum required permissions per job or workflow, for example contents: read and packages: write only where needed.",
      verification: "The workflow does not use permissions: write-all.",
      confidence: "high",
      status: "needs_validation",
    }));
  }
  return findings;
}

function dockerfileFindings(rel, lines) {
  const findings = [];
  const instructions = lines
    .map((line, index) => ({ line, index, trimmed: line.trim() }))
    .filter((item) => item.trimmed && !item.trimmed.startsWith("#"));
  const users = instructions.filter((item) => /^USER\s+/i.test(item.trimmed));
  const lastUser = users[users.length - 1];
  const rootUser = !lastUser || /^USER\s+(?:root|0)(?::|\s|$)/i.test(lastUser.trimmed);
  if (rootUser) {
    const evidenceLine = lastUser || instructions.find((item) => /^FROM\s+/i.test(item.trimmed)) || instructions[0];
    if (evidenceLine) {
      findings.push(finding({
        severity: "medium",
        title: "Container image runs as root",
        impact: "A container without a non-root USER runs its process as root. If the service is compromised, the attacker has root inside the container and a larger blast radius against mounted volumes, the container runtime, and any misconfigured host integration.",
        evidence: [{
          path: rel,
          line_start: evidenceLine.index + 1,
          line_end: evidenceLine.index + 1,
          excerpt: evidenceLine.trimmed.slice(0, 300),
          claim: lastUser ? "The final USER instruction is root." : "No USER instruction is present, so the image runs as root.",
        }],
        recommendation: "Create a dedicated unprivileged user, chown only the files it needs, and add a final USER instruction.",
        verification: "The final image runs as a non-root user, and the service starts without root-only capabilities.",
        confidence: "high",
      }));
    }
  }
  for (const item of instructions) {
    const line = item.trimmed;
    const from = line.match(/^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?$/i);
    if (from && from[1] !== "scratch" && !from[1].includes(":") && !from[1].includes("@")) {
      findings.push(finding({
        severity: "low",
        title: "Container base image has no explicit tag",
        impact: "An untagged base image resolves to the registry's current default, so builds are not reproducible and can silently pick up a compromised or incompatible image.",
        evidence: [{ path: rel, line_start: item.index + 1, line_end: item.index + 1, excerpt: line.slice(0, 300), claim: "The FROM instruction has no tag or digest." }],
        recommendation: "Pin the base image to a specific version or digest.",
        verification: "Every FROM instruction includes a version tag or digest.",
        confidence: "high",
        status: "needs_validation",
      }));
    }
    if (from && /:latest$/i.test(from[1])) {
      findings.push(finding({
        severity: "low",
        title: "Container base image uses the mutable latest tag",
        impact: "The latest tag can move without a repository change, so builds are not reproducible and may unexpectedly include a vulnerable or incompatible base image.",
        evidence: [{ path: rel, line_start: item.index + 1, line_end: item.index + 1, excerpt: line.slice(0, 300), claim: "The FROM instruction uses the latest tag." }],
        recommendation: "Pin the base image to a specific version or digest.",
        verification: "No FROM instruction uses the latest tag.",
        confidence: "high",
        status: "needs_validation",
      }));
    }
    if (/^ADD\s+https?:\/\//i.test(line)) {
      findings.push(finding({
        severity: "medium",
        title: "Docker ADD downloads a remote URL",
        impact: "ADD with a remote URL fetches content at build time without integrity verification. A compromised or redirected URL can inject files into the image.",
        evidence: [{ path: rel, line_start: item.index + 1, line_end: item.index + 1, excerpt: line.slice(0, 300), claim: "ADD fetches a remote URL." }],
        recommendation: "Use COPY for local files. If a download is required, use curl/wget with a pinned checksum and verify it before use.",
        verification: "The Dockerfile does not use ADD with a remote URL.",
        confidence: "high",
        status: "needs_validation",
      }));
    }
    if (/\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b/i.test(line)) {
      findings.push(finding({
        severity: "high",
        title: "Dockerfile pipes a remote download directly into a shell",
        impact: "A remote script is executed without integrity verification. A compromised endpoint, DNS hijack, or proxy can run arbitrary commands during the build.",
        evidence: [{ path: rel, line_start: item.index + 1, line_end: item.index + 1, excerpt: line.slice(0, 300), claim: "A remote download is piped into a shell." }],
        recommendation: "Download to a file, verify a pinned checksum or signature, then execute the verified file.",
        verification: "No curl/wget output is piped directly into a shell.",
        confidence: "high",
      }));
    }
    if (/^(?:ENV|ARG)\s+[^=]*(?:SECRET|TOKEN|PASSWORD|PASS|API_KEY|PRIVATE_KEY)[^=]*=\s*\S+/i.test(line)) {
      findings.push(finding({
        severity: "high",
        title: "Dockerfile stores a secret-like value in ENV or ARG",
        impact: "ENV values persist in image layers and are visible to anyone who can pull the image. ARG values can also appear in build history.",
        evidence: [{ path: rel, line_start: item.index + 1, line_end: item.index + 1, excerpt: line.slice(0, 300), claim: "A secret-like ENV/ARG value is set in the image." }],
        recommendation: "Pass secrets at runtime through the orchestrator or a secret manager. Use BuildKit secret mounts for build-time secrets and never bake them into layers.",
        verification: "The image contains no secret-like ENV or ARG values.",
        confidence: "high",
      }));
    }
    if (/chmod\s+777\b/i.test(line)) {
      findings.push(finding({
        severity: "medium",
        title: "Dockerfile grants world-writable permissions",
        impact: "chmod 777 makes files writable by every user in the container, weakening least privilege and enabling tampering after compromise.",
        evidence: [{ path: rel, line_start: item.index + 1, line_end: item.index + 1, excerpt: line.slice(0, 300), claim: "A chmod 777 instruction grants world-writable permissions." }],
        recommendation: "Grant the minimum required ownership and mode, for example chown app:app and chmod 750.",
        verification: "No chmod 777 instruction remains.",
        confidence: "high",
        status: "needs_validation",
      }));
    }
  }
  return findings;
}

function nginxFindings(rel, lines) {
  if (!/(?:^|\/)nginx(?:\.[^/]*)?$|\.conf$/i.test(rel)) return [];
  const text = lines.join("\n");
  const findings = [];
  const weakTls = lines.findIndex((line) => {
    const match = line.match(/ssl_protocols\s+([^;]+);/i);
    if (!match) return false;
    return match[1].split(/\s+/).some((token) => /^TLSv1(?:\.1)?$/i.test(token));
  });
  if (weakTls >= 0) {
    findings.push(finding({
      severity: "high",
      title: "Nginx allows obsolete TLS protocol versions",
      impact: "TLS 1.0 and 1.1 are deprecated and expose clients to known protocol weaknesses and downgrade attacks.",
      evidence: [{ path: rel, line_start: weakTls + 1, line_end: weakTls + 1, excerpt: lines[weakTls].trim().slice(0, 300), claim: "ssl_protocols enables TLS 1.0 or 1.1." }],
      recommendation: "Use only TLSv1.2 and TLSv1.3, and prefer a modern cipher suite.",
      verification: "ssl_protocols contains only TLSv1.2 and TLSv1.3.",
      confidence: "high",
    }));
  }
  const serverTokens = lines.findIndex((line) => /server_tokens\s+on/i.test(line));
  if (serverTokens >= 0) {
    findings.push(finding({
      severity: "low",
      title: "Nginx exposes the server version",
      impact: "Version banners help an attacker map the deployment to known nginx vulnerabilities.",
      evidence: [{ path: rel, line_start: serverTokens + 1, line_end: serverTokens + 1, excerpt: lines[serverTokens].trim().slice(0, 300), claim: "server_tokens is explicitly enabled." }],
      recommendation: "Set server_tokens off.",
      verification: "server_tokens is off.",
      confidence: "high",
      status: "needs_validation",
    }));
  }
  const tls = /(?:listen\s+[^;]*443|ssl_certificate)/i.test(text);
  if (tls && !/Strict-Transport-Security/i.test(text)) {
    findings.push(finding({
      severity: "medium",
      title: "Nginx TLS server does not set HSTS",
      impact: "Without Strict-Transport-Security, browsers can be downgraded to HTTP and remain vulnerable to interception on the first request.",
      evidence: [{ path: rel, line_start: 1, line_end: 1, excerpt: lines.find((line) => line.trim())?.trim().slice(0, 300) || "nginx TLS configuration", claim: "A TLS listener is configured without a Strict-Transport-Security header." }],
      recommendation: "Add Strict-Transport-Security with a suitable max-age after confirming HTTPS is permanent for the host.",
      verification: "TLS responses include Strict-Transport-Security.",
      confidence: "medium",
      status: "needs_validation",
    }));
  }
  return findings;
}

const LINE_RULES = [
  {
    id: "js-jwt-decode",
    files: /\.(?:js|mjs|cjs|ts|tsx)$/i,
    re: /\bjwt\.decode\s*\(/,
    not: /\bverify\s*\(/,
    severity: "high",
    title: "JWT is decoded without signature verification",
    impact: "jwt.decode parses claims but does not verify the signature. An attacker can forge claims and bypass authentication or authorization if the decoded values are trusted.",
    recommendation: "Use jwt.verify with an explicit algorithm allowlist and validate issuer, audience, expiry, and token type.",
    verification: "Every JWT used for authorization is verified with jwt.verify and an algorithm allowlist.",
  },
  {
    id: "js-weak-hash",
    files: /\.(?:js|mjs|cjs|ts|tsx)$/i,
    re: /createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)/i,
    context: /password|signature|hmac|integrity|certificate|token|secret|auth|session/i,
    severity: "medium",
    title: "Weak hash algorithm is used",
    impact: "MD5 and SHA-1 are not collision-resistant and are unsuitable for signatures, integrity checks, or password storage.",
    recommendation: "Use SHA-256 or stronger for integrity, and a password KDF such as scrypt, Argon2, or PBKDF2 for passwords.",
    verification: "No MD5 or SHA-1 hashing remains in security-sensitive paths.",
  },
  {
    id: "js-sendfile-user-path",
    files: /\.(?:js|mjs|cjs|ts|tsx)$/i,
    re: /res\.sendFile\s*\([^)]*\breq\./,
    severity: "high",
    title: "res.sendFile uses a request-controlled path",
    impact: "If the path includes request data, an attacker may traverse outside the intended directory and read arbitrary files.",
    recommendation: "Resolve the path against a fixed root, reject absolute paths and traversal segments, and authorize the requested file before sending it.",
    verification: "res.sendFile receives only a server-controlled path under a fixed root.",
  },
  {
    id: "js-cors-wildcard-credentials",
    files: /\.(?:js|mjs|cjs|ts|tsx)$/i,
    re: /origin\s*:\s*["']\*["'][\s\S]{0,120}?credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,120}?origin\s*:\s*["']\*["']/i,
    severity: "high",
    title: "CORS allows any origin with credentials",
    impact: "A wildcard origin combined with credentials lets arbitrary sites make authenticated cross-origin requests and read the responses.",
    recommendation: "Use an explicit allowlist of trusted origins and never combine credentials with a wildcard origin.",
    verification: "CORS uses an explicit origin allowlist when credentials are enabled.",
  },
  {
    id: "js-shell-template",
    files: /\.(?:js|mjs|cjs|ts|tsx)$/i,
    re: /(?<!db\.)(?<!database\.)(?<!conn\.)(?<!connection\.)(?<!stmt\.)(?<!statement\.)(?<!sqlite\.)\b(?:exec|execSync|spawn|spawnSync)\s*\([^)]*`[^`]*\$\{/,
    severity: "high",
    title: "Shell command is built from an interpolated template",
    impact: "If any interpolated value is attacker-controlled, shell metacharacters can escape the intended command and execute arbitrary code.",
    recommendation: "Use execFile/spawn with an argument array, or strictly allowlist and quote every interpolated value.",
    verification: "Shell commands use argument arrays and do not interpolate untrusted values.",
  },
  {
    id: "py-shell-true",
    files: /\.py$/i,
    re: /subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True/i,
    severity: "high",
    title: "Python subprocess runs with shell=True",
    impact: "shell=True passes the command through a shell, so untrusted input can inject additional commands.",
    recommendation: "Pass an argument list without shell=True and allowlist executable paths.",
    verification: "No subprocess call uses shell=True with untrusted input.",
  },
  {
    id: "py-pickle",
    files: /\.py$/i,
    re: /\bpickle\.loads?\s*\(/,
    severity: "medium",
    title: "Python pickle is used on potentially untrusted data",
    impact: "Unpickling attacker-controlled data can execute arbitrary code during object reconstruction.",
    recommendation: "Use a safe serialization format such as JSON, or an allowlisted unpickler that rejects arbitrary classes.",
    verification: "Untrusted data is never passed to pickle.load or pickle.loads.",
  },
  {
    id: "py-yaml-unsafe",
    files: /\.py$/i,
    re: /\byaml\.load\s*\(/,
    not: /SafeLoader|safe_load/,
    severity: "medium",
    title: "Python YAML loader is not restricted to a safe loader",
    impact: "yaml.load without SafeLoader can construct arbitrary Python objects and execute code from crafted YAML.",
    recommendation: "Use yaml.safe_load or pass Loader=yaml.SafeLoader.",
    verification: "All YAML parsing uses a safe loader.",
  },
  {
    id: "py-verify-false",
    files: /\.py$/i,
    re: /verify\s*=\s*False/i,
    severity: "high",
    title: "Python HTTP client disables TLS verification",
    impact: "Disabling certificate verification allows a man-in-the-middle attacker to intercept or modify requests.",
    recommendation: "Remove verify=False and use the system trust store or a pinned CA bundle.",
    verification: "No HTTP client disables TLS verification.",
  },
  {
    id: "py-flask-debug",
    files: /\.py$/i,
    re: /\bdebug\s*=\s*True\b/,
    severity: "medium",
    title: "Python web application enables debug mode",
    impact: "Debug mode can expose stack traces, configuration, and an interactive debugger in production.",
    recommendation: "Disable debug mode in production and control it through a non-production configuration.",
    verification: "Debug mode is disabled in the production configuration.",
  },
  {
    id: "bash-curl-pipe-shell",
    files: /\.(?:sh|bash)$/i,
    re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b/i,
    severity: "high",
    title: "Shell script pipes a remote download into a shell",
    impact: "A remote script is executed without integrity verification. A compromised endpoint or proxy can run arbitrary commands.",
    recommendation: "Download to a file, verify a pinned checksum or signature, then execute the verified file.",
    verification: "No remote download is piped directly into a shell.",
  },
  {
    id: "bash-eval",
    files: /\.(?:sh|bash)$/i,
    re: /\beval\s+/,
    severity: "high",
    title: "Shell script uses eval",
    impact: "eval executes dynamically constructed text. If any part is attacker-controlled, it becomes arbitrary command execution.",
    recommendation: "Avoid eval; use arrays and explicit commands, and allowlist any dynamic values.",
    verification: "The script contains no eval of untrusted data.",
  },
  {
    id: "bash-chmod-777",
    files: /\.(?:sh|bash)$/i,
    re: /chmod\s+777\b/i,
    severity: "medium",
    title: "Shell script grants world-writable permissions",
    impact: "chmod 777 lets any local user modify the target, weakening least privilege and enabling tampering.",
    recommendation: "Grant the minimum ownership and mode, for example chmod 750.",
    verification: "No chmod 777 remains.",
  },
  {
    id: "k8s-privileged",
    files: /\.(?:ya?ml)$/i,
    re: /^\s*privileged\s*:\s*true\b/i,
    severity: "high",
    title: "Kubernetes workload runs a privileged container",
    impact: "A privileged container has broad access to the host kernel and devices, greatly increasing the blast radius of a compromise.",
    recommendation: "Remove privileged: true. Grant only the specific capabilities required.",
    verification: "No workload sets privileged: true.",
  },
  {
    id: "k8s-host-namespace",
    files: /\.(?:ya?ml)$/i,
    re: /^\s*(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i,
    severity: "high",
    title: "Kubernetes workload shares a host namespace",
    impact: "hostNetwork, hostPID, or hostIPC exposes host-level networking or process visibility and can enable lateral movement.",
    recommendation: "Disable host namespace sharing unless there is a documented, narrowly scoped requirement.",
    verification: "No workload enables hostNetwork, hostPID, or hostIPC.",
  },
  {
    id: "k8s-run-as-root",
    files: /\.(?:ya?ml)$/i,
    re: /^\s*(?:runAsUser\s*:\s*0|runAsNonRoot\s*:\s*false)\b/i,
    severity: "high",
    title: "Kubernetes workload explicitly runs as root",
    impact: "Running as root inside the container increases the impact of a compromise and may allow access to mounted host resources.",
    recommendation: "Set runAsNonRoot: true and a non-zero runAsUser.",
    verification: "No workload runs as UID 0.",
  },
  {
    id: "k8s-hostpath",
    files: /\.(?:ya?ml)$/i,
    re: /^\s*hostPath\s*:/i,
    severity: "medium",
    title: "Kubernetes workload mounts a host path",
    impact: "A hostPath mount can expose host files or sockets to the container and weaken isolation.",
    recommendation: "Avoid hostPath. Use a managed volume or a narrowly scoped CSI driver.",
    verification: "No workload uses hostPath.",
  },
  {
    id: "tf-public-acl",
    files: /\.tf$/i,
    re: /^\s*acl\s*=\s*["']public-read(?:-write)?["']/i,
    severity: "high",
    title: "Terraform configures public object storage access",
    impact: "Public ACLs can expose stored objects, backups, or customer data to anyone on the internet.",
    recommendation: "Use private ACLs, block public access, and serve content through an authorized endpoint.",
    verification: "No storage resource grants public ACL access.",
  },
  {
    id: "tf-open-ingress",
    files: /\.tf$/i,
    re: /cidr_blocks\s*=\s*\[[^\]]*["']0\.0\.0\.0\/0["']/i,
    severity: "high",
    title: "Terraform security group allows ingress from the entire internet",
    impact: "An open ingress rule exposes the service to scanning and exploitation from any source address.",
    recommendation: "Restrict ingress to known CIDRs or a bastion/load-balancer security group.",
    verification: "No security group allows 0.0.0.0/0 ingress unless explicitly required and documented.",
  },
  {
    id: "tf-public-database",
    files: /\.tf$/i,
    re: /publicly_accessible\s*=\s*true/i,
    severity: "high",
    title: "Terraform makes a database publicly accessible",
    impact: "A public database endpoint increases exposure to credential attacks and direct exploitation.",
    recommendation: "Place the database in a private subnet and set publicly_accessible to false.",
    verification: "No database resource is publicly accessible.",
  },
];

function scanLineRules(rel, lines) {
  const findings = [];
  for (const rule of LINE_RULES) {
    if (!rule.files.test(rel)) continue;
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      if (!rule.re.test(line)) continue;
      if (rule.context && !rule.context.test(line)) continue;
      if (rule.not && rule.not.test(line)) continue;
      findings.push(finding({
        severity: rule.severity,
        title: rule.title,
        impact: rule.impact,
        evidence: [{
          path: rel,
          line_start: index + 1,
          line_end: index + 1,
          excerpt: line.trim().slice(0, 300),
          claim: "The line matches an infrastructure security rule.",
        }],
        recommendation: rule.recommendation,
        verification: rule.verification,
        confidence: "high",
        status: rule.severity === "high" ? "confirmed" : "needs_validation",
      }));
      break;
    }
  }
  return findings;
}

function decipherFindings(rel, lines) {
  const findings = [];
  for (let index = 0; index < lines.length; index += 1) {
    if (!/createDecipheriv\s*\(/.test(lines[index])) continue;
    let call = lines[index];
    let end = index;
    while (!/\)\s*;?\s*$/.test(call) && end < Math.min(lines.length - 1, index + 8)) {
      end += 1;
      call += `\n${lines[end]}`;
    }
    if (!/gcm/i.test(call)) continue;
    if (/authTagLength\s*:/.test(call)) continue;
    findings.push(finding({
      severity: "low",
      title: "GCM decipher does not pin the authentication tag length",
      impact: "Node defaults AES-GCM authentication tags to 16 bytes, so this is not currently exploitable. Explicitly pinning authTagLength prevents a future runtime or algorithm change from accepting a truncated tag.",
      evidence: [{
        path: rel,
        line_start: index + 1,
        line_end: end + 1,
        excerpt: lines[index].trim().slice(0, 300),
        claim: "createDecipheriv is used with GCM without an authTagLength option.",
      }],
      recommendation: "Pass { authTagLength: 16 } to createDecipheriv and reject tags that are not exactly 16 bytes.",
      verification: "Every GCM createDecipheriv call includes authTagLength: 16.",
      confidence: "high",
      status: "needs_validation",
    }));
  }
  return findings;
}

/**
 * Deterministic checks for infrastructure files that the application-code
 * baseline does not model: GitHub Actions, Dockerfiles, nginx, JavaScript,
 * Python, shell, Kubernetes, and Terraform.
 */
export function infrastructureFindings(context, repo) {
  const findings = [];
  let files = [];
  try {
    files = walkFiles(repo, { maxFiles: Number.MAX_SAFE_INTEGER });
  } catch {
    return findings;
  }
  for (const file of files) {
    const rel = relative(repo, file);
    const base = path.basename(file).toLowerCase();
    const isWorkflow = /(^|\/)\.github\/workflows\/.+\.ya?ml$/i.test(rel);
    const isDockerfile = /(^|\/)(Dockerfile|Dockerfile\.[^/]+|[^/]+\.Dockerfile)$/i.test(rel);
    const isNginx = /(?:^|\/)nginx(?:\.[^/]*)?$|\.conf$/i.test(rel);
    const isJs = /\.(?:js|mjs|cjs|ts|tsx)$/i.test(base);
    const isK8s = /\.(?:ya?ml)$/i.test(base) && !isWorkflow;
    const isTerraform = /\.tf$/i.test(base);
    const isShell = /\.(?:sh|bash)$/i.test(base);
    const isPython = /\.py$/i.test(base);
    if (!isWorkflow && !isDockerfile && !isNginx && !isJs && !isK8s && !isTerraform && !isShell && !isPython) continue;
    const lines = readLines(file);
    if (!lines) continue;
    if (isWorkflow) findings.push(...workflowFindings(rel, lines));
    if (isDockerfile) findings.push(...dockerfileFindings(rel, lines));
    if (isNginx) findings.push(...nginxFindings(rel, lines));
    if (isJs) {
      findings.push(...scanLineRules(rel, lines));
      findings.push(...decipherFindings(rel, lines));
    } else if (!isWorkflow && !isDockerfile && !isNginx) {
      findings.push(...scanLineRules(rel, lines));
    }
    if (findings.length >= 50) break;
  }
  return findings.slice(0, 50);
}
