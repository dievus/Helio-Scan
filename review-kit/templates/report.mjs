/**
 * Deterministic HTML report template for review-kit.
 * The renderer only formats validated findings; it never invents content.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const CSS = fs.readFileSync(path.join(here, "styles.css"), "utf8");
const FILTER_JS = fs.readFileSync(path.join(here, "filter.js"), "utf8");

const SEVERITIES = ["critical", "high", "medium", "low"];
const CATEGORY_LABELS = {
  security: "Security",
  reliability: "Reliability",
  privacy: "Privacy",
  performance: "Performance",
  maintainability: "Maintainability",
  dependencies: "Dependencies",
  build: "Build / Deployment",
  testing: "Testing",
  other: "Other",
};

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[character]));
}

const VAULT_MARKER_RE = /\[VAULT:SEC-[A-Za-z0-9-]+\]/g;

function escMarked(value) {
  return esc(value).replace(VAULT_MARKER_RE, (marker) => `<mark class="vault-marker">${marker}</mark>`);
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function plural(value, singular, pluralForm = `${singular}s`) {
  return Number(value) === 1 ? singular : pluralForm;
}

function severityLabel(severity) {
  return String(severity || "").charAt(0).toUpperCase() + String(severity || "").slice(1);
}

function badge(severity, label = null) {
  const safe = SEVERITIES.includes(severity) ? severity : "low";
  return `<span class="badge ${safe}">${esc(label || severityLabel(safe))}</span>`;
}

function auditBadge(severity, label = null) {
  const mapped = severity === "moderate" ? "medium" : severity;
  return badge(mapped, label || severityLabel(severity));
}

function countFindings(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, accepted: 0 };
  for (const finding of findings) {
    if (finding.false_positive) continue;
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
    if (finding.status === "accepted") counts.accepted += 1;
  }
  return counts;
}

function isValidationRequired(finding) {
  return Boolean(finding && !finding.false_positive
    && finding.status && finding.status !== "confirmed" && finding.status !== "accepted");
}

function findingRows(findings) {
  if (!findings.length) {
    return `<tr><td colspan="7">No findings were recorded.</td></tr>`;
  }
  return findings.map((finding) => {
    const severity = SEVERITIES.includes(finding.severity) ? finding.severity : "low";
    return `<tr class="finding-row" data-severity="${severity}">
      <td class="id"><a href="#${esc(finding.id)}">${esc(finding.id)}</a></td>
      <td>${badge(severity)}</td>
      <td>${esc(finding.title)}</td>
      <td>${esc(CATEGORY_LABELS[finding.category] || finding.category)}</td>
      <td>${isValidationRequired(finding) ? "Requires validation" : "Confirmed"}</td>
      <td>${esc(finding.impact)}</td>
      <td>${esc(finding.effort || "—")}</td>
    </tr>`;
  }).join("");
}

function normalizeEvidence(item) {
  if (!item || typeof item !== "object") return item;
  const pathValue = String(item.path || "");
  const excerpt = String(item.excerpt || "");
  if (/^(?:\.review-evidence|apk-facts)\/dex-strings\.txt$/i.test(pathValue)) {
    const match = excerpt.match(/^(\S+)\s+#(\d+)\s+(.*)$/);
    if (match) {
      const index = Number(match[2]) || 1;
      return { ...item, path: match[1], line_start: index, line_end: index, location: `string #${index}`, artifact: true };
    }
  }
  if (/^apk-facts\/AndroidManifest\.xml$/i.test(pathValue) || /\.review-evidence\/manifest\.xml$/i.test(pathValue)) {
    return { ...item, path: "AndroidManifest.xml", artifact: true, location: `line ${item.line_start || 1}` };
  }
  if (/^apk-facts\/certificates\.txt$/i.test(pathValue) || /\.review-evidence\/certificates\.txt$/i.test(pathValue)) {
    return { ...item, path: "META-INF signing certificate", artifact: true, location: `entry ${item.line_start || 1}` };
  }
  if (/^apk-facts\/(?:apk-facts\.json|apk-assessment\.txt|secret-hits\.txt)(?:#.*)?$/i.test(pathValue) || /\.review-evidence\/apk-assessment\.txt$/i.test(pathValue)) {
    return { ...item, path: "uploaded APK", artifact: true, location: `assessment line ${item.line_start || 1}` };
  }
  if (/^apk-facts\/res\/values\/strings\.xml$/i.test(pathValue) || /\.review-evidence\/strings\.xml$/i.test(pathValue)) {
    return { ...item, path: "uploaded APK", artifact: true, location: `resource line ${item.line_start || 1}` };
  }
  if (/\.review-evidence\/sensitive-artifacts\.txt$/i.test(pathValue)) {
    const actual = excerpt.split(" — ")[0].trim();
    if (actual) return { ...item, path: actual, artifact: true, location: "uploaded artifact" };
  }
  if (/\.review-evidence\/env-defaults\.txt$/i.test(pathValue)) {
    const match = excerpt.match(/^([^:]+):(\d+)\s/);
    if (match) {
      const line = Number(match[2]) || 1;
      return { ...item, path: match[1], line_start: line, line_end: line, location: `line ${line}`, artifact: true };
    }
  }
  if (/\.review-evidence\/apk-assessment\.txt$/i.test(pathValue)) {
    return { ...item, path: "uploaded APK", artifact: true, location: `assessment line ${item.line_start || 1}` };
  }
  if (/\.review-evidence\/ios-assessment\.txt$/i.test(pathValue)) {
    return { ...item, path: "uploaded iOS package", artifact: true, location: `assessment line ${item.line_start || 1}` };
  }
  return item;
}

function evidenceLocation(item) {
  if (item.location) return String(item.location);
  return item.line_end && item.line_end !== item.line_start
    ? `${item.line_start}-${item.line_end}`
    : String(item.line_start);
}

let reportReviewId = null;

function evidenceList(evidence, findingId = null) {
  return asArray(evidence).map((raw) => {
    const item = normalizeEvidence(raw);
    const line = Number(item.line_start) || 1;
    // Artifact evidence (manifest/DEX/APK facts) is not a source file; keep it
    // as a label instead of generating a dead source-viewer link.
    const canLink = reportReviewId && item.path && !item.artifact && !/^(?:https?:|android-scan\/|runtime:)/i.test(item.path);
    const location = `${esc(item.path)}:${esc(evidenceLocation(item))}`;
    const linked = canLink
      ? `<a href="/?view=source&review=${encodeURIComponent(reportReviewId)}&path=${encodeURIComponent(item.path)}&line=${line}&finding=${encodeURIComponent(findingId || "")}" target="_blank" rel="noreferrer"><code>${location}</code></a>`
      : `<code>${location}</code>`;
    return `<li>${linked} — ${esc(item.claim)}</li>`;
  }).join("");
}

function evidenceSnippets(evidence) {
  return asArray(evidence).slice(0, 4).map((raw) => {
    const item = normalizeEvidence(raw);
    return `<pre><code>${escMarked(item.excerpt)}\n\n// ${esc(item.path)}:${esc(evidenceLocation(item))}</code></pre>`;
  }).join("");
}

function statusBadge(label, tone) {
  const safeTone = ["ok", "warn", "danger", "info", "muted"].includes(tone) ? tone : "muted";
  return `<span class="status-badge ${safeTone}">${esc(label)}</span>`;
}

function remediationStatusBadge(status) {
  if (status === "validated") return statusBadge("Validated", "ok");
  if (status === "advisory") return statusBadge("Advisory", "info");
  if (status === "not_applicable") return statusBadge("Not applicable", "muted");
  return statusBadge("Needs validation", "warn");
}

function pocStatusBadge(status) {
  if (status === "ready_for_manual_validation") return statusBadge("Ready for manual validation", "ok");
  if (status === "omitted_for_safety") return statusBadge("Omitted for safety", "danger");
  return statusBadge("Needs environment details", "warn");
}

function safetyBadge(safety) {
  if (safety === "read_only") return statusBadge("Read-only", "ok");
  if (safety === "destructive") return statusBadge("Destructive", "danger");
  return statusBadge("State-changing", "warn");
}

function renderCode(code, language = "bash") {
  return `<div class="code-wrap"><button type="button" class="copy-btn" data-copy>Copy</button><pre data-language="${esc(language)}"><code>${escMarked(code)}</code></pre></div>`;
}

function renderDiff(diff) {
  const lines = String(diff || "").split(/\r?\n/).map((line) => {
    let className = "diff-context";
    if (line.startsWith("diff --git") || line.startsWith("---") || line.startsWith("+++")) className = "diff-head";
    else if (line.startsWith("@@")) className = "diff-hunk";
    else if (line.startsWith("+")) className = "diff-add";
    else if (line.startsWith("-")) className = "diff-del";
    return `<span class="diff-line ${className}">${esc(line)}</span>`;
  }).join("\n");
  return `<div class="code-wrap"><button type="button" class="copy-btn" data-copy>Copy</button><pre class="diff"><code>${lines}</code></pre></div>`;
}

function remediationBlock(finding) {
  const remediation = finding.remediation;
  if (!remediation || !remediation.summary) return "";
  const isPatch = remediation.kind === "patch";
  const sections = [];
  sections.push(`<div class="finding-extra remediation">
    <div class="extra-head"><h4>${isPatch ? "Suggested code change" : "Recommended fix"}</h4><div class="extra-badges">${remediationStatusBadge(remediation.status)}</div></div>
    <p>${esc(remediation.summary)}</p>`);
  if (isPatch && remediation.diff) {
    sections.push(`<h5>Patch</h5>${renderDiff(remediation.diff)}`);
  }
  if (isPatch && !remediation.diff && remediation.validation) {
    sections.push(`<div class="callout warn"><strong>Patch not applied.</strong> ${esc(remediation.validation)}</div>`);
  }
  if (asArray(remediation.commands).length) {
    sections.push(`<h5>Commands</h5>${renderCode(asArray(remediation.commands).join("\n"))}`);
  }
  if (asArray(remediation.tests).length) {
    sections.push(`<h5>Tests to add</h5><ul class="clean-list">${asArray(remediation.tests).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>`);
  }
  if (!isPatch && remediation.validation) {
    sections.push(`<p class="note">${esc(remediation.validation)}</p>`);
  }
  if (isPatch) {
    sections.push(`<p class="note">Patches are applied to a copy of the reviewed source and syntax-checked. They are not built, executed, or behaviorally tested.</p>`);
  }
  sections.push("</div>");
  return sections.join("");
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function pocRequestCode(poc) {
  if (poc?.code) return poc.code;
  if (Array.isArray(poc?.commands) && poc.commands.length) return poc.commands.join("\n");
  const request = poc?.request;
  if (!request || !request.path) return null;
  const rawPath = String(request.path);
  const base = "<BASE_URL>";
  const url = /^https?:\/\//i.test(rawPath) ? rawPath : `${base}${rawPath.startsWith("/") ? "" : "/"}${rawPath}`;
  const method = String(request.method || "GET").toUpperCase();
  const lines = [`curl -sS -i -X ${method} ${shellQuote(url)}`];
  for (const [name, value] of Object.entries(request.headers || {})) {
    if (value === undefined || value === null) continue;
    lines.push(`  -H ${shellQuote(`${name}: ${value}`)}`);
  }
  if (request.body != null && !["GET", "HEAD"].includes(method)) {
    const body = typeof request.body === "string" ? request.body : JSON.stringify(request.body);
    lines.push(`  --data ${shellQuote(body)}`);
  }
  return lines.join(" \\\n");
}

function isSyntheticPoc(poc) {
  if (!poc || typeof poc !== "object") return false;
  if (poc.synthetic === true) return true;
  return poc.type === "manual"
    && String(poc.title || "").startsWith("Validate:")
    && (Array.isArray(poc.notes) ? poc.notes : []).some((note) => /no runner execution is offered/i.test(String(note || "")));
}

function pocBlock(finding) {
  const poc = finding.proof_of_concept;
  if (!poc || !poc.title || isSyntheticPoc(poc)) return "";
  const dynamic = finding.dynamic_validation;
  let executionNote;
  if (dynamic?.status === "confirmed") {
    executionNote = `<strong>Dynamically confirmed.</strong> This proof of concept was executed against the authorized target and produced the expected vulnerable behavior. See the Dynamic verification result below.`;
  } else if (dynamic?.status === "not_reproduced") {
    executionNote = `<strong>Dynamically tested.</strong> The vulnerable behavior was not reproduced against the authorized target.`;
  } else if (dynamic?.status === "inconclusive") {
    executionNote = `<strong>Dynamically tested.</strong> The result was inconclusive; review the runtime evidence below.`;
  } else if (dynamic?.status === "skipped") {
    executionNote = `<strong>Not executed dynamically.</strong> ${esc(dynamic.reason || "The probe was skipped.")}`;
  } else if (dynamic?.status === "failed") {
    executionNote = `<strong>Dynamic probe failed.</strong> ${esc(dynamic.reason || "The request could not be completed.")}`;
  } else {
    executionNote = `<strong>Authorized testing only.</strong> This proof of concept was generated from static analysis and was <strong>not executed</strong> by this review. Use it only against systems you own or have written permission to test.`;
  }
  const sections = [];
  sections.push(`<div class="finding-extra poc">
    <div class="extra-head"><h4>Proof of concept</h4><div class="extra-badges">${safetyBadge(poc.safety)}${pocStatusBadge(poc.status)}</div></div>
    <div class="poc-warning">${executionNote}</div>
    <p><strong>${esc(poc.title)}</strong></p>`);
  if (asArray(poc.preconditions).length) {
    sections.push(`<h5>Preconditions</h5><ul class="clean-list">${asArray(poc.preconditions).map((item) => `<li>${escMarked(item)}</li>`).join("")}</ul>`);
  }
  if (asArray(poc.steps).length) {
    sections.push(`<h5>Steps</h5><ol class="clean-list">${asArray(poc.steps).map((item) => `<li>${escMarked(item)}</li>`).join("")}</ol>`);
  }
  const requestCode = pocRequestCode(poc);
  if (requestCode) {
    sections.push(`<h5>Request</h5>${renderCode(requestCode, poc.language || "bash")}`);
  } else {
    sections.push(`<p class="note">No executable request was generated for this finding.${poc.status === "omitted_for_safety" ? " A destructive action would be required to demonstrate the impact, so the command was omitted." : ""}</p>`);
  }
  if (poc.expected_vulnerable) sections.push(`<h5>Expected vulnerable behavior</h5><p>${esc(poc.expected_vulnerable)}</p>`);
  if (poc.expected_fixed) sections.push(`<h5>Expected fixed behavior</h5><p>${esc(poc.expected_fixed)}</p>`);
  if (poc.impact) sections.push(`<p><strong>Impact:</strong> ${esc(poc.impact)}</p>`);
  if (asArray(poc.cleanup).length) {
    sections.push(`<h5>Cleanup</h5><ul class="clean-list">${asArray(poc.cleanup).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>`);
  }
  if (asArray(poc.notes).length) {
    sections.push(`<ul class="poc-notes">${asArray(poc.notes).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>`);
  }
  sections.push("</div>");
  return sections.join("");
}

function dynamicStatusBadge(status) {
  if (status === "confirmed") return statusBadge("Runtime confirmed", "danger");
  if (status === "not_reproduced") return statusBadge("Not reproduced", "ok");
  if (status === "inconclusive") return statusBadge("Inconclusive", "warn");
  if (status === "failed") return statusBadge("Request failed", "danger");
  if (status === "skipped") return statusBadge("Skipped", "muted");
  return statusBadge(status || "Unknown", "muted");
}

function dynamicBlock(finding) {
  const dynamic = finding.dynamic_validation;
  if (!dynamic || !dynamic.status) return "";
  const isScan = dynamic.kind === "android_scan";
  const sections = [];
  sections.push(`<div class="finding-extra dynamic">
    <div class="extra-head"><h4>${isScan ? "Dynamic Android Scanning" : "Dynamic verification"}</h4><div class="extra-badges">${dynamicStatusBadge(dynamic.status)}</div></div>`);
  if (dynamic.reason) sections.push(`<p>${esc(dynamic.reason)}</p>`);
  if (asArray(finding.impact_evidence).length) {
    sections.push(`<h5>Impact demonstrated</h5><ul>${asArray(finding.impact_evidence).map((impact) => `<li>${esc(impact.statement)}${impact.url ? ` <code>${esc(impact.method || "GET")} ${esc(impact.url)}</code> returned HTTP ${esc(impact.authenticated_status)} with the captured credential and HTTP ${esc(impact.unauthenticated_status)} without it.` : ""}${impact.response_excerpt ? `<br /><span class="note">${escMarked(String(impact.response_excerpt).slice(0, 300))}</span>` : ""}</li>`).join("")}</ul>`);
  }
  if (dynamic.runner) {
    sections.push(`<p class="note">Runner: ${esc(dynamic.runner)}${dynamic.device ? ` · ${esc(dynamic.device)}` : ""}${dynamic.api_level ? ` · API ${esc(dynamic.api_level)}` : ""}${dynamic.duration_ms ? ` · ${esc(dynamic.duration_ms)}ms` : ""}</p>`);
  }
  if (finding.test_environment?.modified) {
    sections.push(`<p class="note"><strong>Test build modified:</strong> ${esc(finding.test_environment.summary || "See Test environment and modifications.")}</p>`);
  }
  if (dynamic.method || dynamic.path) {
    sections.push(`<p class="note">${esc(dynamic.method || "GET")} ${esc(dynamic.path || "")}${dynamic.response_status ? ` · HTTP ${esc(dynamic.response_status)}` : ""}${dynamic.duration_ms ? ` · ${esc(dynamic.duration_ms)}ms` : ""}</p>`);
  }
  if (asArray(dynamic.steps).length) {
    sections.push(`<h5>Request steps</h5><div class="table-wrap"><table class="small-table"><thead><tr><th>Step</th><th>Request</th><th>Status</th><th>Evidence</th><th>Duration</th></tr></thead><tbody>${asArray(dynamic.steps).map((step) => `<tr><td>${esc(step.id || "—")}${step.impact ? `<br /><span class="note">${esc(step.impact)}</span>` : ""}</td><td><code>${esc(step.method || "GET")} ${esc(step.target || step.path || "")}</code></td><td>${esc(step.canary_hit ? "canary hit" : step.credentials_returned ? "credential document returned (redacted)" : step.validation === "rejected" ? "rejected" : step.response_status ?? step.status ?? step.error ?? "—")}</td><td><code>${escMarked(String(step.response_excerpt || step.error || "").slice(0, 300))}</code></td><td>${esc(step.duration_ms ?? "—")} ms</td></tr>`).join("")}</tbody></table></div>`);
  }
  if (asArray(dynamic.commands).length) {
    sections.push(`<h5>adb commands</h5>${renderCode(asArray(dynamic.commands).map((command) => {
      const argv = asArray(command.argv).join(" ");
      return `$ adb ${argv}\n# exit ${command.exit_code ?? "—"}${command.stdout ? `\n${String(command.stdout).trim().slice(0, 1200)}` : ""}${command.stderr ? `\n[stderr] ${String(command.stderr).trim().slice(0, 600)}` : ""}`;
    }).join("\n\n"))}`);
  }
  if (asArray(dynamic.browser_steps).length) {
    sections.push(`<h5>Browser steps</h5><div class="table-wrap"><table class="small-table"><thead><tr><th>Step</th><th>Action</th><th>Target</th><th>Result</th></tr></thead><tbody>${asArray(dynamic.browser_steps).map((step) => `<tr><td>${esc(step.id || "—")}</td><td>${esc(step.action || "—")}</td><td><code>${esc(step.selector || step.url || "—")}</code></td><td>${esc(step.error || step.status || step.url || "ok")}</td></tr>`).join("")}</tbody></table></div>`);
  }
  if (asArray(dynamic.console).length) {
    sections.push(`<details><summary>Browser console</summary>${renderCode(asArray(dynamic.console).map((item) => `[${item.type}] ${item.text}`).join("\n"))}</details>`);
  }
  if (dynamic.screenshot_path) {
    const parts = String(dynamic.screenshot_path).split("/");
    const folder = parts.includes("browser-evidence") ? "browser-evidence" : "android-evidence";
    const name = parts[parts.length - 1];
    sections.push(`<p class="note"><a href="${folder}/${encodeURIComponent(name)}">Download runtime screenshot</a></p>`);
  }
  if (dynamic.crash_excerpt) {
    sections.push(`<h5>Crash excerpt</h5>${renderCode(String(dynamic.crash_excerpt))}`);
  }
  if (asArray(dynamic.logcat_candidates).length) {
    sections.push(`<h5>Runtime log candidates</h5><ul class="clean-list">${asArray(dynamic.logcat_candidates).map((candidate) => `<li><code>${esc(candidate.value)}</code> ${esc(candidate.reason)} <span class="note">[${esc(candidate.tag)}]</span></li>`).join("")}</ul><p class="note">Values found in app-originated log lines. Validate before treating them as secrets.</p>`);
  }
  if (dynamic.logcat_excerpt) {
    sections.push(`<details><summary>Logcat excerpt${dynamic.logcat_scope === "app-process" ? " (app process)" : ""}</summary>${renderCode(String(dynamic.logcat_excerpt))}</details>`);
  }
  const hasRequestHeaders = dynamic.request_headers && Object.keys(dynamic.request_headers).length;
  if (hasRequestHeaders || dynamic.request_body || dynamic.response_excerpt) {
    sections.push(`<details><summary>Request and response evidence</summary>`);
    if (hasRequestHeaders) sections.push(`<h5>Request headers</h5>${renderCode(JSON.stringify(dynamic.request_headers, null, 2), "json")}`);
    if (dynamic.request_body) sections.push(`<h5>Request body</h5>${renderCode(dynamic.request_body)}`);
    if (dynamic.response_excerpt) sections.push(`<h5>Response excerpt</h5>${renderCode(dynamic.response_excerpt)}`);
    sections.push("</details>");
  }
  if (dynamic.status === "confirmed") {
    sections.push(`<p class="note">Runtime confirmation shows that the request or command produced the expected vulnerable behavior. It is not a complete exploit chain or a full dynamic assessment.</p>`);
  }
  sections.push("</div>");
  return sections.join("");
}

function dynamicSummary(findings) {
  const rows = findings.filter((finding) => finding.dynamic_validation);
  if (!rows.length) return "";
  const counts = { confirmed: 0, not_reproduced: 0, inconclusive: 0, skipped: 0, failed: 0 };
  for (const finding of rows) {
    const status = finding.dynamic_validation.status;
    if (counts[status] != null) counts[status] += 1;
  }
  const target = rows.find((finding) => finding.dynamic_validation.target)?.dynamic_validation.target || "—";
  const checkedAt = rows
    .map((finding) => finding.dynamic_validation.checked_at)
    .filter(Boolean)
    .sort()
    .pop();
  return `<section id="dynamic-verification">
    <div class="section-head">
      <div>
        <h2>Dynamic verification</h2>
        <p>Finding-driven HTTP, browser, or local-emulator checks against an authorized target. This is not a full DAST scan or a complete dynamic assessment.</p>
      </div>
    </div>
    <div class="callout info">
      <strong>Target:</strong> <code>${esc(target)}</code>${checkedAt ? ` · Checked ${esc(checkedAt)}` : ""} · No destructive probes were executed.
    </div>
    <div class="dashboard">
      <div class="stat high"><div class="label">Confirmed</div><div class="num">${counts.confirmed}</div><div class="note">Expected vulnerable response</div></div>
      <div class="stat medium"><div class="label">Inconclusive</div><div class="num">${counts.inconclusive}</div><div class="note">Manual review required</div></div>
      <div class="stat"><div class="label">Not reproduced</div><div class="num">${counts.not_reproduced}</div><div class="note">Fixed behavior observed</div></div>
      <div class="stat"><div class="label">Skipped / failed</div><div class="num">${counts.skipped + counts.failed}</div><div class="note">Not executed or request failed</div></div>
    </div>
    <div class="table-wrap">
      <table class="small-table" aria-label="Dynamic verification results">
        <thead><tr><th>Finding</th><th>Result</th><th>Runner</th><th>Output</th><th>Reason</th></tr></thead>
        <tbody>${rows.map((finding) => {
          const dynamic = finding.dynamic_validation;
          return `<tr><td><a href="#${esc(finding.id)}">${esc(finding.id)}</a> ${esc(finding.title)}</td><td>${dynamicStatusBadge(dynamic.status)}</td><td>${esc(dynamic.runner || "http")}</td><td>${esc(dynamic.runner === "android" ? "adb" : dynamic.response_status ?? "—")}</td><td>${esc(dynamic.reason || "—")}</td></tr>`;
        }).join("")}</tbody>
      </table>
    </div>
  </section>`;
}

function testEnvironmentSection(testEnvironment) {
  if (!testEnvironment || testEnvironment.ran !== true) return "";
  const actions = asArray(testEnvironment.actions).filter(Boolean);
  const caveats = asArray(testEnvironment.caveats).filter(Boolean);
  if (!actions.length && !caveats.length && !testEnvironment.modified) return "";
  const facts = [
    ["Device", testEnvironment.device_mode
      ? `${testEnvironment.device_mode}${testEnvironment.api_level ? ` · API ${testEnvironment.api_level}` : ""}`
      : null],
    ["Install method", testEnvironment.install_method],
    ["Rooted", testEnvironment.rooted ? "Yes" : "No"],
    ["Frida", testEnvironment.frida ? "Loaded" : "Not loaded"],
    ["Authentication phase", testEnvironment.auth_coverage],
  ].filter(([, value]) => value);
  return `<section id="test-environment">
    <div class="section-head">
      <div>
        <h2>Test environment and modifications</h2>
        <p>What the harness changed so the application could be installed, launched, and observed. These are test-environment actions, not vulnerabilities.</p>
      </div>
    </div>
    <div class="callout warn">
      <strong>Dynamic findings were produced against a modified test build.</strong> Read this section before relying on signature, installer, anti-tamper, or TLS-pinning conclusions.
    </div>
    ${facts.length ? `<div class="table-wrap"><table class="small-table" aria-label="Test environment"><tbody>${facts.map(([label, value]) => `<tr><th style="width:220px">${esc(label)}</th><td>${esc(value)}</td></tr>`).join("")}</tbody></table></div>` : ""}
    ${asArray(testEnvironment.modifications).length ? `<div class="panel" style="margin-top:18px"><h3>Required APK modifications (manual)</h3><p class="note">The production build does not contain these changes. Reproduce them on an authorized copy to run the same dynamic tests.</p><ul class="clean-list">${asArray(testEnvironment.modifications).map((item) => `<li>${esc(item)}</li>`).join("")}</ul></div>` : ""}
    ${asArray(testEnvironment.reproduction).length ? `<div class="panel" style="margin-top:18px"><h3>Reproduction steps</h3><ol class="clean-list">${asArray(testEnvironment.reproduction).map((item) => `<li><code>${esc(item)}</code></li>`).join("")}</ol></div>` : ""}
    ${actions.length ? `<div class="panel" style="margin-top:18px"><h3>Actions taken during the scan</h3><ul class="clean-list">${actions.map((action) => `<li>${esc(action)}</li>`).join("")}</ul></div>` : ""}
    ${caveats.length ? `<div class="panel" style="margin-top:18px"><h3>Effect on the findings</h3><ul class="clean-list">${caveats.map((caveat) => `<li>${esc(caveat)}</li>`).join("")}</ul></div>` : ""}
    <p class="note" style="margin-top:14px">If a finding depends on a control that was modified here, re-test with an unmodified, production-signed build on a rooted test device without hooks before treating the behavior as confirmed or as absent.</p>
  </section>`;
}

function claimBlock(finding) {
  const claims = asArray(finding.claims);
  const scope = asArray(finding.scope_notes);
  const related = asArray(finding.related_findings);
  const strengthening = asArray(finding.strengthening);
  if (!claims.length && !scope.length && !related.length && !strengthening.length) return "";
  const claimItem = (claim) => {
    const verdict = String(claim?.verdict || "unverified").replace(/[^a-z_]/gi, "");
    return `<li><span class="tag claim-${esc(verdict)}">${esc(verdict)}</span> <strong>${esc(claim?.statement || "Claim")}</strong>${claim?.reason ? ` — ${esc(claim.reason)}` : ""}${claim?.upgrade ? `<div class="note">To strengthen: ${esc(claim.upgrade)}</div>` : ""}</li>`;
  };
  const supported = claims.filter((claim) => claim?.verdict === "supported");
  const rejected = claims.filter((claim) => claim?.verdict !== "supported");
  const verdictLabel = finding.claim_verdict === "partial" && !isValidationRequired(finding)
    ? "confirmed (narrowed)"
    : (finding.claim_verdict ? String(finding.claim_verdict).replace(/_/g, " ") : "");
  return `<div class="claim-check">
    <h4>Claim validation${verdictLabel ? ` · ${esc(verdictLabel)}` : ""}</h4>
    ${supported.length ? `<ul class="claim-list">${supported.map(claimItem).join("")}</ul>` : ""}
    ${rejected.length ? `<details class="claim-rejected"><summary>Rejected or unverified claims (${rejected.length})</summary><ul class="claim-list">${rejected.map(claimItem).join("")}</ul></details>` : ""}
    ${scope.length ? `<p class="note"><strong>Scope:</strong> ${scope.map((item) => esc(item)).join(" ")}</p>` : ""}
    ${related.length ? `<p class="note"><strong>Related finding:</strong> ${related.map((item) => `<a href="#${esc(item.id || "")}">${esc(item.id || "")}</a> ${esc(item.title || "")}${item.reason ? ` — ${esc(item.reason)}` : ""}`).join("; ")}</p>` : ""}
    ${strengthening.length ? `<p class="note"><strong>Next evidence:</strong> ${strengthening.map((item) => esc(item)).join(" ")}</p>` : ""}
  </div>`;
}

function findingCard(finding) {
  const severity = SEVERITIES.includes(finding.severity) ? finding.severity : "low";
  const category = CATEGORY_LABELS[finding.category] || finding.category || "Other";
  const sourceLabels = {
    deterministic: "Pre-scan",
    llm: "AI",
    opengrep: "Static analysis",
    both: "Pre-scan + AI",
  };
  const listed = Array.isArray(finding.sources) && finding.sources.length > 1
    ? finding.sources
    : [finding.source];
  const source = [...new Set(listed.map((item) => sourceLabels[item]).filter(Boolean))].join(" + ");
  const sourceTag = source ? `<span class="tag source">${esc(source)}</span>` : "";
  const status = isValidationRequired(finding)
    ? `<span class="tag">requires validation${finding.status && finding.status !== "needs_validation" ? ` · ${esc(String(finding.status).replace(/_/g, " "))}` : ""}</span>`
    : "";
  return `<article class="finding" data-severity="${severity}" id="${esc(finding.id)}">
    <div class="finding-head">
      <div class="badges">${badge(severity)}<span class="id">${esc(finding.id)}</span><span class="tag">${esc(category)}</span>${sourceTag}${status}</div>
      <h3>${esc(finding.title)}</h3>
      <div class="cat">${esc(category)}</div>
    </div>
    <div class="finding-body">
      ${finding.background ? `<div class="finding-background"><strong>What this is:</strong> ${esc(finding.background)}</div>` : ""}
      ${finding.description ? `<h4>Description</h4><p class="finding-description">${esc(finding.description)}</p>` : ""}
      <div class="impact"><strong>Impact:</strong> ${esc(finding.impact)}</div>
      ${finding.severity_adjudication ? `<div class="finding-severity-basis"><strong>Severity basis:</strong> ${esc(finding.severity_adjudication.previous)} to ${esc(finding.severity_adjudication.severity)}. ${esc(finding.severity_adjudication.basis || "")}</div>` : ""}
      ${claimBlock(finding)}
      ${finding.validation_plan
        ? `<p class="note"><strong>Validation plan:</strong> ${
          finding.validation_plan.state === "manual"
            ? esc(finding.validation_plan.reason || "Manual validation required.")
            : `run ${esc((finding.validation_plan.modules || []).join(", "))} with ${esc((finding.validation_plan.preconditions || []).join(", ") || "device access")}.`
        }</p>`
        : ""}
      <h4>Evidence</h4>
      <ul class="evidence">${evidenceList(finding.evidence, finding.id)}</ul>
      ${evidenceSnippets(finding.evidence)}
      ${asArray(finding.manual_evidence).length
        ? `<h4>Additional evidence</h4><ul class="evidence">${asArray(finding.manual_evidence).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>`
        : ""}
      ${asArray(finding.screenshots).length
        ? `<h4>Screenshots</h4><div class="finding-screenshots">${asArray(finding.screenshots).map((shot) => {
          const name = shot?.name || path.basename(String(shot?.path || ""));
          if (!name) return "";
          const src = `evidence/${encodeURIComponent(name)}`;
          return `<figure><a href="${src}"><img src="${src}" alt="${esc(shot?.caption || `Screenshot for ${finding.id}`)}" loading="lazy" /></a>${shot?.caption ? `<figcaption>${esc(shot.caption)}</figcaption>` : ""}</figure>`;
        }).join("")}</div>`
        : ""}
      <h4>Recommendation</h4>
      <p>${esc(finding.recommendation)}</p>
      ${remediationBlock(finding)}
      ${dynamicBlock(finding)}
      ${finding.android_scan_validation && finding.dynamic_validation?.kind !== "android_scan"
        ? dynamicBlock({ ...finding, dynamic_validation: finding.android_scan_validation })
        : ""}
      ${pocBlock(finding)}
      <div class="chips">
        <span class="chip">Effort: ${esc(finding.effort || "—")}</span>
        <span class="chip">Owner: ${esc(finding.owner || "—")}</span>
        <span class="chip">Confidence: ${esc(finding.confidence || "—")}</span>
        <span class="chip">Verify: ${esc(finding.verification || "—")}</span>
        ${asArray(finding.mastg).length ? `<span class="chip">MASTG: ${esc(asArray(finding.mastg).map((item) => item.id || item).join(", "))}</span>` : ""}
        ${asArray(finding.owasp).length ? `<span class="chip">OWASP: ${esc(asArray(finding.owasp).map((item) => item.id || item).join(", "))}</span>` : ""}
      </div>
    </div>
  </article>`;
}

function severityGroup(findings, severity, prefix = "", labelSuffix = "") {
  const group = findings.filter((finding) => finding.severity === severity);
  if (!group.length) return "";
  return `<div class="severity-head" id="${prefix}${severity}-head">
    ${badge(severity)}<h2>${esc(severityLabel(severity))} findings${esc(labelSuffix)}</h2>
    <span class="rule"></span><span class="n">${group.length} ${plural(group.length, "finding")}</span>
  </div>
  ${group.map(findingCard).join("")}`;
}

function finalQaSection(qa) {
  const rows = Array.isArray(qa?.findings) ? qa.findings : [];
  if (!rows.length) return "";
  const flagLabels = {
    "inventory-only": "Inventory or reference only",
    "negative-claim": "Negative claim (absence not proven)",
    "effect-unproven": "Effect not traced",
    "permission-or-api-only": "Permission/API presence only",
    "claim-evidence-contradiction": "Claim/evidence contradiction",
    "pinning-polarity-mismatch": "Pinning claim polarity",
    "resource-unresolved": "Resource not decoded",
    "proof-empty": "Empty proof",
    "permission-protection-unknown": "Permission level unknown",
    "permission-signature": "Signature-protected",
    "inventory-evidence-for-effect": "Inventory evidence for an effect",
  };
  const label = (flag) => flagLabels[flag] || flag;
  return `<section id="final-qa">
    <div class="section-head">
      <div>
        <h2>Final QA</h2>
        <p>Deterministic checks applied after validation and enrichment. These findings were downgraded or flagged because the evidence does not support the stated effect.</p>
      </div>
    </div>
    <div class="callout warn">
      <strong>${rows.length} finding${rows.length === 1 ? "" : "s"} flagged.</strong>
      ${Number(qa.downgraded) ? `${qa.downgraded} changed status; ` : ""}${Number(qa.informational) ? `${qa.informational} marked informational.` : ""}
    </div>
    <div class="table-wrap">
      <table class="small-table" aria-label="Final QA findings">
        <thead><tr><th>ID</th><th>Finding</th><th>QA flag</th><th>Status</th><th>Reason</th></tr></thead>
        <tbody>${rows.map((row) => `<tr>
          <td><code>${esc(row.id || "—")}</code></td>
          <td>${esc(row.title || "Untitled")}</td>
          <td>${esc((row.flags || []).map(label).join("; ") || "—")}</td>
          <td>${esc(row.status || "—")}${row.severity ? ` · ${esc(row.severity)}` : ""}</td>
          <td>${esc(row.reason || "—")}</td>
        </tr>`).join("")}</tbody>
      </table>
    </div>
  </section>`;
}

function dismissedSection(findings) {
  if (!findings.length) return "";
  return `<section id="dismissed">
    <div class="section-head">
      <div>
        <h2>Dismissed as false positives</h2>
        <p>These findings were reviewed by an operator and excluded from counts, roadmap, patches, PoCs, and dynamic verification.</p>
      </div>
    </div>
    <div class="table-wrap">
      <table aria-label="Dismissed findings">
        <thead>
          <tr><th>ID</th><th>Severity</th><th>Finding</th><th>Reason</th><th>Dismissed by</th></tr>
        </thead>
        <tbody>
          ${findings.map((finding) => `<tr class="finding-row" data-severity="${esc(finding.severity)}">
            <td class="id">${esc(finding.id)}</td>
            <td>${badge(finding.severity)}</td>
            <td>${esc(finding.title)}</td>
            <td>${esc(finding.false_positive_reason || "No reason provided")}</td>
            <td>${esc(finding.false_positive_by || "—")}</td>
          </tr>`).join("")}
        </tbody>
      </table>
    </div>
  </section>`;
}

function attackPathConfirmed(path) {
  if (path.status === "succeeded" || path.last_run?.status === "succeeded") return true;
  if (path.status === "completed" || path.last_run?.status === "completed") {
    const steps = Array.isArray(path.last_run?.steps) ? path.last_run.steps : [];
    return steps.length > 0 && steps.every((step) => step.status === "succeeded");
  }
  return false;
}

function attackPathsSection(paths) {
  if (!paths.length) return "";
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  const confidenceOrder = { high: 0, medium: 1, low: 2 };
  const sorted = [...paths].sort((left, right) => (
    (severityOrder[left.severity_if_successful] ?? 9) - (severityOrder[right.severity_if_successful] ?? 9)
    || (confidenceOrder[left.confidence] ?? 9) - (confidenceOrder[right.confidence] ?? 9)
    || String(left.id).localeCompare(String(right.id))
  ));
  return `<section id="attack-paths">
    <div class="section-head">
      <div>
        <h2>Confirmed attack paths</h2>
        <p>These paths completed every executable step against the authorized target. They are evidence-backed chains, not proposed tests.</p>
      </div>
    </div>
    <div class="table-wrap">
      <table aria-label="Confirmed attack paths">
        <thead>
          <tr><th>ID</th><th>Severity</th><th>Confidence</th><th>Attack path</th><th>Impact</th><th>Steps</th><th>Confirmed</th></tr>
        </thead>
        <tbody>
          ${sorted.map((path) => {
            const steps = Array.isArray(path.last_run?.steps) ? path.last_run.steps : [];
            const confirmedAt = String(path.confirmed_at || path.last_run?.completed_at || "").slice(0, 10);
            return `<tr>
              <td class="id">${esc(path.id)}</td>
              <td>${badge(path.severity_if_successful || "high")}</td>
              <td>${esc(path.confidence || "—")}</td>
              <td><strong>${esc(path.title)}</strong><br /><span class="note">${esc(path.goal || "")}</span>${path.success_criteria ? `<br /><span class="note">Success: ${esc(path.success_criteria)}</span>` : ""}</td>
              <td>${esc(path.impact || "—")}</td>
              <td>${steps.length}</td>
              <td>${esc(confirmedAt || "—")}</td>
            </tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
  </section>`;
}

function auditTable(audit) {
  const counts = audit.counts || {};
  const packages = asArray(audit.packages);
  const rows = packages.length
    ? packages.map((item) => `<tr>
        <td><code>${esc(item.name)}</code></td>
        <td>${esc(item.version || "—")}</td>
        <td>${auditBadge(item.severity || "low")}</td>
        <td>${esc((item.via && item.via[0]) || item.note || "—")}</td>
        <td>${item.fix_available === false ? "No fix" : (item.fix_available ? "Available" : "Unknown")}</td>
      </tr>`).join("")
    : `<tr><td colspan="5">No package-level details were collected.</td></tr>`;

  const headline = ["critical", "high", "moderate", "low", "unknown"]
    .filter((severity) => Number(counts[severity]) > 0)
    .map((severity) => auditBadge(severity, `${counts[severity]} ${severity}`))
    .join(" ");

  return `<div class="audit-block">
    <div class="severity-head" style="margin-top:0">
      <h3 style="margin:0">${esc(audit.name || audit.path || "Dependency audit")}</h3>
      <span class="rule"></span>
      <span class="n">${audit.total != null ? `${esc(audit.total)} total` : ""}</span>
    </div>
    <div style="margin:0 0 10px">${headline || badge("low", "No vulnerabilities reported")}</div>
    ${audit.error ? `<div class="callout warn">${esc(audit.error)}</div>` : ""}
    <div class="table-wrap">
      <table class="small-table">
        <thead><tr><th>Package</th><th>Version</th><th>Severity</th><th>Advisory / note</th><th>Fix</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    ${audit.production_counts ? `<p class="note" style="margin-top:8px">Production-only audit: ${["critical", "high", "moderate", "low", "unknown"].map((s) => `${Number(audit.production_counts[s] || 0)} ${s}`).join(", ")}.</p>` : ""}
  </div>`;
}

function apkSection(apk, runtime = false) {
  if (!apk) return "";
  const components = apk.components || {};
  const singular = { activities: "Activity", services: "Service", receivers: "Receiver", providers: "Provider" };
  const exported = [];
  for (const [kind, items] of Object.entries(components)) {
    for (const item of asArray(items)) {
      if (item.exported && !item.permission) exported.push({ kind: singular[kind] || kind, ...item });
    }
  }
  const flags = apk.flags || {};
  const signing = apk.signing || {};
  const dex = apk.dex || {};
  const certificates = asArray(signing.certificates);
  const permissions = asArray(apk.permissions).map((permission) => permission.name || permission).filter(Boolean);
  const httpUrls = asArray(dex.urls).filter((url) => String(url.scheme || "").toLowerCase() === "http");
  const secrets = asArray(dex.secret_hits);
  const componentCount = (kind) => asArray(components[kind]).length;
  const errors = asArray(apk.errors);
  const format = String(apk.format || "apk").toUpperCase();
  const signingLabel = signing.aab
    ? "AAB publishing format"
    : `${signing.v1 ? "v1 " : ""}${signing.v2 ? "v2 " : ""}${signing.v3 ? "v3" : ""}`.trim() || "unsigned/unknown";
  const apiHits = dex.api_hits || {};
  const pinning = apk.pinning ?? (Boolean(apiHits.certificate_pinning) || Boolean(flags.network_security_config));
  const trackers = asArray(apk.trackers).length ? asArray(apk.trackers) : asArray(apiHits.trackers);
  const ipAddresses = asArray(apk.ip_addresses).length ? asArray(apk.ip_addresses) : asArray(apiHits.ip_addresses);
  const framework = apk.framework_profile || null;
  return `<section id="apk">
    <div class="section-head">
      <div>
        <h2>APK assessment</h2>
        <p>Static manifest, signing, DEX-string, and native-library assessment. ${runtime ? "Runtime results for the installed package are reported in the Android scanning and dynamic validation sections." : "The package was not installed or executed."}</p>
      </div>
    </div>

    <div class="dashboard" aria-label="APK summary">
      <div class="stat"><div class="label">Package</div><div class="num" style="font-size:16px;overflow-wrap:anywhere">${esc(apk.package || "Unknown")}</div><div class="note">${esc(format)}${apk.app_name ? ` · ${esc(apk.app_name)}` : ""}</div></div>
      <div class="stat"><div class="label">Version</div><div class="num" style="font-size:16px">${esc(apk.version_name || "—")}</div><div class="note">code ${esc(apk.version_code || "—")}</div></div>
      <div class="stat"><div class="label">SDK</div><div class="num" style="font-size:16px">${esc(apk.min_sdk || "—")} → ${esc(apk.target_sdk || "—")}</div><div class="note">min / target</div></div>
      <div class="stat"><div class="label">Components</div><div class="num">${componentCount("activities") + componentCount("services") + componentCount("receivers") + componentCount("providers")}</div><div class="note">${exported.length} exported without permission</div></div>
    </div>

    ${framework?.primary ? `<div class="panel" style="margin-top:14px">
      <h3>Framework profile: ${esc(framework.primary.label)}</h3>
      <p>${esc(framework.primary.summary || "")}</p>
      ${asArray(framework.frameworks).length > 1 ? `<p class="note">Signals: ${esc(asArray(framework.frameworks).map((item) => item.label).join(", "))}</p>` : ""}
      <div class="two-col">
        <div>
          <h4>Static focus</h4>
          <ul class="clean-list">${asArray(framework.primary.staticFocus).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>
        </div>
        <div>
          <h4>Dynamic focus</h4>
          <ul class="clean-list">${asArray(framework.primary.dynamicFocus).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>
        </div>
      </div>
      ${asArray(framework.primary.limitations).length ? `<p class="note"><strong>Limits:</strong> ${esc(asArray(framework.primary.limitations).join(" "))}</p>` : ""}
      <p class="note"><strong>Evidence:</strong> ${esc(asArray(framework.primary.evidence).join(", "))}</p>
    </div>` : ""}

    <div class="two-col">
      <div class="panel blue">
        <h3>Manifest posture</h3>
        <table class="small-table">
          <tbody>
            <tr><th>Debuggable</th><td>${flags.debuggable ? badge("high", "true") : "false"}</td></tr>
            <tr><th>Allow backup</th><td>${flags.allow_backup ? badge("medium", "enabled") : "disabled"}</td></tr>
            <tr><th>Cleartext traffic</th><td>${flags.uses_cleartext_traffic ? badge("medium", "allowed") : "blocked / not requested"}</td></tr>
            <tr><th>Shared user ID</th><td>${flags.shared_user_id ? badge("high", flags.shared_user_id) : "none"}</td></tr>
            <tr><th>Signing</th><td>${esc(signingLabel)}${signing.debug_certificate ? ` ${badge("high", "debug certificate")}` : ""}</td></tr>
            <tr><th>Certificate pinning</th><td>${pinning ? "indicators present" : "not detected"}</td></tr>
            <tr><th>Permissions</th><td>${permissions.length}</td></tr>
            <tr><th>Third-party SDKs</th><td>${trackers.length}</td></tr>
            <tr><th>Hardcoded IPs</th><td>${ipAddresses.length}</td></tr>
            <tr><th>Native libraries</th><td>${asArray(apk.native_libraries).length}</td></tr>
            <tr><th>DEX strings</th><td>${esc(dex.strings_scanned || dex.strings || 0)}</td></tr>
          </tbody>
        </table>
      </div>
      <div class="panel warn">
        <h3>Signing certificates</h3>
        ${certificates.length ? `<ul class="clean-list">${certificates.map((cert) => `<li><strong>${esc(cert.subject || "—")}</strong><br><span class="note">Valid ${esc(cert.valid_from || "—")} to ${esc(cert.valid_to || "—")} · ${esc(cert.hash_algorithm || "unknown")} digest · SHA-256 ${esc(cert.sha256 || "—")}</span></li>`).join("")}</ul>` : `<p class="note">${signing.aab ? "AAB signing is applied when the bundle is converted to APKs." : "No signing certificate metadata was available."}</p>`}
      </div>
    </div>

    <div class="panel" style="margin-top:14px">
      <h3>Exported components without a permission</h3>
      ${exported.length ? `<div class="table-wrap"><table class="small-table">
        <thead><tr><th>Type</th><th>Component</th><th>Deep link</th><th>Authorities</th></tr></thead>
        <tbody>${exported.slice(0, 20).map((item) => `<tr><td>${esc(item.kind)}</td><td><code>${esc(item.name)}</code></td><td>${item.deep_link ? "yes" : "—"}</td><td>${esc((item.authorities || []).join(", ") || "—")}</td></tr>`).join("")}</tbody>
      </table></div>${exported.length > 20 ? `<p class="note">${exported.length - 20} additional exported component(s) not shown.</p>` : ""}` : `<p class="note">No exported components without a component-level permission were found.</p>`}
    </div>

    ${trackers.length ? `<div class="panel" style="margin-top:14px"><h3>Third-party SDK / telemetry indicators</h3><p class="note">${esc(trackers.join(", "))}</p></div>` : ""}

    ${(() => {
      if (!apk.defenses) {
        return `<div class="panel" style="margin-top:14px"><h3>Application defenses</h3><p class="note">Application-defense inventory was not collected for this review. Re-run the scan to populate packer, anti-debug, anti-VM, root, pinning, and obfuscation signals.</p></div>`;
      }
      const defenses = apk.defenses || {};
      const items = [];
      if (defenses.anti_debug || apiHits.debugger_check) items.push(["Anti-debug", "Debugger and tracing checks"]);
      if (defenses.anti_vm || apiHits.emulator_detection) items.push(["Anti-VM", "Emulator and virtual-device checks"]);
      if (defenses.root_detection || apiHits.root_detection) items.push(["Root detection", "Rooted-device checks"]);
      if (defenses.certificate_pinning || pinning) items.push(["Certificate pinning", "TLS pinning indicators"]);
      if (defenses.anti_tamper) items.push(["Anti-tamper", "Signature, integrity, or repackaging checks"]);
      if (defenses.frida_detection) items.push(["Instrumentation detection", "Frida, Cycript, or injection checks"]);
      if (defenses.pairip) items.push(["PairIP", "Google Play PairIP license/integrity gate"]);
      if (defenses.play_integrity) items.push(["Play Integrity", "Google Play Integrity attestation"]);
      if (defenses.play_installer) items.push(["Play installer", "Installer package checked against Google Play"]);
      if (defenses.play_licensing) items.push(["Play licensing", "Google Play licensing (LVL) check"]);
      if (defenses.play_signature) items.push(["Play signature", "Signing-certificate / Play signature check"]);
      for (const packer of asArray(defenses.packers)) items.push(["Packer", packer]);
      for (const compiler of asArray(defenses.compilers)) items.push(["Compiler", compiler]);
      const obfuscators = [...new Set([...asArray(defenses.obfuscators), ...(defenses.obfuscator ? [defenses.obfuscator] : [])])];
      if (obfuscators.length) items.push(["Obfuscator", obfuscators.join(", ")]);
      if (items.length) {
        return `<div class="panel" style="margin-top:14px">
          <h3>Application defenses</h3>
          <p class="note">Analysis-resistance controls observed in the package. These raise the cost of reverse engineering and instrumentation; they are not vulnerabilities and do not replace server-side controls.</p>
          <div class="table-wrap"><table class="small-table">
            <thead><tr><th>Control</th><th>Observation</th></tr></thead>
            <tbody>${items.map(([label, value]) => `<tr><td>${esc(label)}</td><td>${esc(value)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
      }
      return `<div class="panel" style="margin-top:14px"><h3>Application defenses</h3><p class="note">No packer, anti-debug, anti-VM, root, pinning, or obfuscation indicators were detected in the package.</p></div>`;
    })()}

    ${ipAddresses.length ? `<div class="panel" style="margin-top:14px"><h3>Hardcoded IP addresses</h3><div class="table-wrap"><table class="small-table" aria-label="Hardcoded IP addresses"><thead><tr><th>Address</th></tr></thead><tbody>${ipAddresses.slice(0, 20).map((address) => `<tr><td><code>${esc(address)}</code></td></tr>`).join("")}</tbody></table></div>${ipAddresses.length > 20 ? `<p class="note">${ipAddresses.length - 20} additional address(es) not shown.</p>` : ""}</div>` : ""}

    ${permissions.length ? `<div class="panel" style="margin-top:14px"><h3>Requested permissions</h3><div class="table-wrap"><table class="small-table" aria-label="Requested permissions"><thead><tr><th>Permission</th><th>Scope</th></tr></thead><tbody>${permissions.slice(0, 60).map((permission) => {
      const scope = String(permission).startsWith("android.permission.")
        ? "Android platform"
        : /^com\.(google|android)\./i.test(String(permission)) ? "Google / third-party" : "App-defined";
      return `<tr><td><code>${esc(permission)}</code></td><td>${esc(scope)}</td></tr>`;
    }).join("")}</tbody></table></div>${permissions.length > 60 ? `<p class="note">${permissions.length - 60} additional permission(s) not shown.</p>` : ""}</div>` : ""}

    ${httpUrls.length ? `<div class="panel" style="margin-top:14px"><h3>Cleartext endpoints observed in DEX strings</h3><div class="table-wrap"><table class="small-table"><thead><tr><th>Endpoint</th></tr></thead><tbody>${httpUrls.slice(0, 12).map((url) => `<tr><td><code>http://${esc(url.host)}${esc(url.path || "/")}</code></td></tr>`).join("")}</tbody></table></div>${httpUrls.length > 12 ? `<p class="note">${httpUrls.length - 12} additional cleartext endpoint(s) not shown.</p>` : ""}</div>` : ""}

    ${secrets.length ? `<div class="panel" style="margin-top:14px"><h3>Potential embedded credentials</h3><div class="table-wrap"><table class="small-table"><thead><tr><th>Type</th><th>Source</th><th>Value</th></tr></thead><tbody>${secrets.slice(0, 10).map((secret) => `<tr><td>${esc(secret.type)}</td><td>${esc(secret.source || "DEX")}</td><td><code>${esc(secret.redacted || "redacted")}</code></td></tr>`).join("")}</tbody></table></div><p class="note">Values are redacted. Validate the finding before rotating credentials.</p></div>` : ""}

    ${errors.length ? `<div class="callout warn"><strong>APK assessment limitations.</strong> ${esc(errors.slice(0, 4).join("; "))}${errors.length > 4 ? ` and ${errors.length - 4} more` : ""}</div>` : ""}
  </section>`;
}

function dependenciesSection(audits) {
  if (!audits.length) {
    return `<div class="callout info"><strong>Dependency audit not collected.</strong> Run <code>npm audit --json</code> in each package directory and merge the results into <code>context.json</code>.</div>`;
  }
  const withDetails = audits.filter((audit) => !audit.error || asArray(audit.packages).length);
  const unavailable = audits.filter((audit) => audit.error && !asArray(audit.packages).length);
  const parts = withDetails.map(auditTable);
  if (unavailable.length) {
    const names = unavailable.slice(0, 6).map((audit) => audit.name || audit.path).filter(Boolean);
    parts.push(`<div class="audit-block">
      <div class="severity-head" style="margin-top:0">
        <h3 style="margin:0">Unavailable dependency audits</h3>
        <span class="rule"></span>
        <span class="n">${unavailable.length} source${unavailable.length === 1 ? "" : "s"}</span>
      </div>
      <div class="callout warn">
        <strong>${unavailable.length} package source${unavailable.length === 1 ? "" : "s"} could not be audited.</strong>
        ${names.length ? ` ${esc(names.join(", "))}${unavailable.length > names.length ? ` and ${unavailable.length - names.length} more` : ""}.` : ""}
        Check that the detected manifests are real dependency files and that the audit tool supports them.
      </div>
    </div>`);
  }
  return parts.join("");
}


function iosSection(ios, runtime = false) {
  if (!ios) return "";
  const app = ios.app || {};
  const summary = ios.summary || {};
  const signing = ios.signing || {};
  const entitlements = ios.entitlements || {};
  const ats = app.ats || {};
  const privacy = ios.privacy || null;
  const frameworks = asArray(ios.frameworks);
  const extensions = asArray(ios.extensions);
  const binaries = asArray(ios.binaries);
  const managedAssemblies = asArray(ios.managed_assemblies);
  const configHits = asArray(ios.config_hits);
  const profiles = asArray(signing.profiles);
  const defenses = ios.defenses || {};
  const urls = asArray(app.url_schemes);
  const associated = asArray(entitlements.associated_domains);
  const appGroups = asArray(entitlements.app_groups);
  const keychainGroups = asArray(entitlements.keychain_groups);
  const format = String(ios.format || "ipa").toUpperCase();
  const profileType = [...new Set(profiles.map((item) => item.type).filter(Boolean))].join(", ") || "—";
  const expires = profiles.find((item) => item.expires)?.expires || "—";
  const binaryRows = binaries.slice(0, 20).map((binary) => `<tr>
    <td><code>${esc(binary.path || "—")}</code></td>
    <td>${esc((binary.architectures || []).join(", ") || "—")}</td>
    <td>${binary.pie == null ? "—" : binary.pie ? "PIE" : badge("medium", "no PIE")}</td>
    <td>${binary.stack_canary == null ? "—" : binary.stack_canary ? "canary" : badge("medium", "no canary")}</td>
    <td>${binary.arc == null ? "—" : binary.arc ? "ARC" : badge("medium", "no ARC")}</td>
    <td>${binary.encrypted ? badge("medium", "encrypted") : "decrypted / unknown"}</td>
    <td>${esc(binary.parse_error || "—")}</td>
  </tr>`).join("");
  return `<section id="ios">
    <div class="section-head">
      <div>
        <h2>iOS assessment</h2>
        <p>Static bundle, Info.plist, entitlement, provisioning-profile, Mach-O, framework, extension, and privacy-manifest assessment. ${runtime ? "Runtime results for the installed package are reported in the dynamic validation sections." : "The package was not installed or executed."}</p>
      </div>
    </div>

    <div class="dashboard" aria-label="iOS summary">
      <div class="stat"><div class="label">Bundle</div><div class="num" style="font-size:16px;overflow-wrap:anywhere">${esc(app.bundle_id || summary.bundle_id || "Unknown")}</div><div class="note">${esc(format)}${app.name ? ` · ${esc(app.name)}` : ""}</div></div>
      <div class="stat"><div class="label">Version</div><div class="num" style="font-size:16px">${esc(app.version || "—")}</div><div class="note">build ${esc(app.build || "—")}</div></div>
      <div class="stat"><div class="label">Minimum OS</div><div class="num" style="font-size:16px">${esc(app.min_os || "—")}</div><div class="note">${esc(app.platform || "iOS")}</div></div>
      <div class="stat"><div class="label">Frameworks / extensions</div><div class="num">${frameworks.length} / ${extensions.length}</div><div class="note">${profiles.length} profile${profiles.length === 1 ? "" : "s"}</div></div>
    </div>

    <div class="two-col">
      <div class="panel blue">
        <h3>Bundle posture</h3>
        <table class="small-table"><tbody>
          <tr><th>URL schemes</th><td>${esc(urls.join(", ") || "none")}</td></tr>
          <tr><th>Associated domains</th><td>${esc(associated.join(", ") || "none")}</td></tr>
          <tr><th>App groups</th><td>${esc(appGroups.join(", ") || "none")}</td></tr>
          <tr><th>Keychain groups</th><td>${esc(keychainGroups.join(", ") || "none")}</td></tr>
          <tr><th>File sharing</th><td>${app.file_sharing ? badge("medium", "enabled") : "disabled"}</td></tr>
          <tr><th>Open documents in place</th><td>${app.open_documents_in_place ? badge("medium", "enabled") : "disabled"}</td></tr>
          <tr><th>Background modes</th><td>${esc(asArray(app.background_modes).join(", ") || "none")}</td></tr>
          <tr><th>Privacy manifest</th><td>${privacy ? `present${privacy.tracking ? ` ${badge("medium", "tracking")}` : ""}` : "not found"}</td></tr>
        </tbody></table>
      </div>
      <div class="panel warn">
        <h3>Signing and profile</h3>
        <table class="small-table"><tbody>
          <tr><th>Profile type</th><td>${esc(profileType)}</td></tr>
          <tr><th>Expires</th><td>${esc(expires)}</td></tr>
          <tr><th>get-task-allow</th><td>${entitlements.get_task_allow || signing.get_task_allow ? badge("medium", "true") : "false"}</td></tr>
          <tr><th>Push environment</th><td>${esc(entitlements.aps_environment || "—")}</td></tr>
          <tr><th>Code signature files</th><td>${signing.code_signature ? "present" : badge("medium", "not found")}</td></tr>
          <tr><th>FairPlay encryption</th><td>${signing.encrypted ? badge("medium", "encrypted") : "not detected"}</td></tr>
          <tr><th>Team IDs</th><td>${esc(asArray(signing.team_ids).join(", ") || "—")}</td></tr>
        </tbody></table>
      </div>
    </div>

    <div class="panel" style="margin-top:14px">
      <h3>App Transport Security</h3>
      <table class="small-table"><tbody>
        <tr><th>Arbitrary loads</th><td>${ats.allows_arbitrary_loads ? badge("high", "allowed") : "disabled"}</td></tr>
        <tr><th>Arbitrary loads in WebView</th><td>${ats.allows_arbitrary_loads_in_web_content ? badge("medium", "allowed") : "disabled"}</td></tr>
        <tr><th>Local networking</th><td>${ats.allows_local_networking ? "allowed" : "disabled"}</td></tr>
        <tr><th>Insecure exception domains</th><td>${esc(asArray(ats.insecure_exception_domains).join(", ") || "none")}</td></tr>
        <tr><th>Minimum TLS overrides</th><td>${esc(asArray(ats.minimum_tls).join(", ") || "none")}</td></tr>
      </tbody></table>
    </div>

    ${extensions.length ? `<div class="panel" style="margin-top:14px"><h3>App extensions</h3><div class="table-wrap"><table class="small-table"><thead><tr><th>Extension</th><th>Bundle ID</th><th>Extension point</th><th>Principal class</th></tr></thead><tbody>${extensions.slice(0, 20).map((extension) => `<tr><td>${esc(extension.name || "—")}</td><td><code>${esc(extension.bundle_id || "—")}</code></td><td>${esc(extension.extension_point || "—")}</td><td>${esc(extension.principal_class || "—")}</td></tr>`).join("")}</tbody></table></div></div>` : ""}

    ${frameworks.length ? `<div class="panel" style="margin-top:14px"><h3>Frameworks</h3><p class="note">${esc(frameworks.slice(0, 40).map((framework) => `${framework.name}${framework.version ? ` ${framework.version}` : ""}`).join(", "))}</p></div>` : ""}

    <div class="panel" style="margin-top:14px">
      <h3>Mach-O hardening</h3>
      ${binaryRows ? `<div class="table-wrap"><table class="small-table"><thead><tr><th>Binary</th><th>Arch</th><th>PIE</th><th>Stack canary</th><th>ARC</th><th>Encryption</th><th>Parse note</th></tr></thead><tbody>${binaryRows}</tbody></table></div>` : `<p class="note">No Mach-O binaries were parsed.</p>`}
    </div>

    ${managedAssemblies.length ? `<div class="panel" style="margin-top:14px">
      <h3>Managed assemblies</h3>
      <p class="note">${managedAssemblies.length} .NET/MAUI assembly(s), ${esc(String(ios.managed_bytes || 0))} bytes scanned. Strings from PE metadata and string heaps were checked for credentials, endpoints, and configuration identifiers.</p>
      <div class="table-wrap"><table class="small-table"><thead><tr><th>Assembly</th><th>Size</th><th>Strings</th><th>Secrets</th><th>Config</th></tr></thead><tbody>${managedAssemblies.slice(0, 80).map((assembly) => `<tr><td><code>${esc(assembly.path || "—")}</code></td><td>${esc(String(assembly.size || 0))}</td><td>${esc(String(assembly.strings_scanned || 0))}</td><td>${esc(String(assembly.secret_hits || 0))}</td><td>${esc(String(assembly.config_hits || 0))}</td></tr>`).join("")}</tbody></table></div>
      ${configHits.length ? `<h4>Embedded configuration values</h4><div class="table-wrap"><table class="small-table"><thead><tr><th>Type</th><th>Assembly</th><th>Redacted value</th></tr></thead><tbody>${configHits.slice(0, 40).map((hit) => `<tr><td>${esc(hit.type || "configuration")}</td><td><code>${esc(hit.source || "—")}</code></td><td><code>${esc(hit.redacted || "—")}</code></td></tr>`).join("")}</tbody></table></div>` : ""}
    </div>` : ""}

    ${defenses.signals?.length ? `<div class="panel" style="margin-top:14px"><h3>Application defenses</h3><p class="note">Analysis-resistance controls observed in the package. These are not vulnerabilities.</p><p>${esc(defenses.signals.join(", "))}</p></div>` : ""}

    ${asArray(ios.errors).length ? `<div class="callout warn"><strong>iOS assessment limitations.</strong> ${esc(asArray(ios.errors).slice(0, 4).join("; "))}</div>` : ""}
  </section>`;
}

function checkList(checks) {
  if (!checks.length) {
    return `<li>No automated checks were recorded in <code>findings.json</code> or <code>context.json</code>.</li>`;
  }
  return checks.map((check) => {
    const status = String(check.status || "unknown").toLowerCase();
    return `<li><strong>${esc(check.name)}</strong> <span class="check-status ${esc(status)}">${esc(check.status || "unknown")}</span>${check.summary ? ` — ${esc(check.summary)}` : ""}${check.duration_ms != null ? ` <span class="note">(${esc(check.duration_ms)} ms)</span>` : ""}</li>`;
  }).join("");
}

function buildRoadmap(findings) {
  const active = findings.filter((finding) => finding.status !== "accepted");
  const titlesFor = (severities) => active
    .filter((finding) => severities.includes(finding.severity))
    .map((finding) => `${finding.id}: ${finding.title}`);
  return [
    {
      when: "Immediate",
      title: "Release gate",
      items: titlesFor(["critical", "high"]).length
        ? titlesFor(["critical", "high"])
        : ["No critical or high findings are active."],
    },
    {
      when: "30 days",
      title: "Contain and clarify",
      items: titlesFor(["medium"]).length
        ? titlesFor(["medium"])
        : ["No medium findings are active."],
    },
    {
      when: "90 days",
      title: "Harden and maintain",
      items: titlesFor(["low"]).length
        ? titlesFor(["low"])
        : ["No low findings are active."],
    },
  ];
}

function roadmapSection(roadmap) {
  const steps = asArray(roadmap);
  if (!steps.length) return "";
  return `<div class="roadmap">${steps.map((step) => `<div class="step">
    <div class="when">${esc(step.when)}</div>
    <h3>${esc(step.title)}</h3>
    <ul>${asArray(step.items).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>
  </div>`).join("")}</div>`;
}

function listBlock(items, fallback) {
  const list = asArray(items).filter(Boolean);
  if (!list.length) return `<p class="note">${esc(fallback)}</p>`;
  return `<ul class="clean-list">${list.map((item) => `<li>${esc(item)}</li>`).join("")}</ul>`;
}

function patchStatusLabel(finding) {
  const remediation = finding.remediation;
  if (!remediation) return "None";
  if (remediation.kind === "patch") {
    if (remediation.status === "validated") return "Validated patch";
    if (remediation.status === "needs_validation") return "Patch needs validation";
    return remediation.kind;
  }
  if (remediation.kind === "upgrade") return "Upgrade";
  if (remediation.kind === "config") return "Configuration";
  return "Manual";
}

function pocStatusLabel(finding) {
  const poc = finding.proof_of_concept;
  if (!poc || isSyntheticPoc(poc)) return "None";
  if (poc.status === "ready_for_manual_validation") return "Ready";
  if (poc.status === "omitted_for_safety") return "Omitted for safety";
  return "Needs environment details";
}

function scanHandoff(findings) {
  const hasPoc = (finding) => Boolean(finding.proof_of_concept) && !isSyntheticPoc(finding.proof_of_concept);
  const rows = findings.filter((finding) => (
    hasPoc(finding)
    || (finding.remediation?.kind === "patch" && finding.remediation.status === "validated")
  ));
  if (!rows.length) return "";
  const patches = rows.filter((finding) => finding.remediation?.kind === "patch" && finding.remediation.status === "validated").length;
  const pocs = rows.filter(hasPoc).length;
  return `<section id="scan-handoff">
    <div class="section-head">
      <div>
        <h2>Dynamic testing handoff</h2>
        <p>Remediation patches and proof-of-concept steps for authorized validation. PoCs were generated from static analysis; findings with a dynamic result were also tested against the authorized target.</p>
      </div>
    </div>
    <div class="callout warn">
      <strong>Authorized testing only.</strong> Use these steps only against systems you own or have written permission to test. Replace every placeholder with an authorized value. Destructive PoCs are omitted.
    </div>
    <div class="dashboard" style="margin-top:16px">
      <div class="stat high"><div class="label">Patches</div><div class="num">${patches}</div><div class="note">Validated against this source</div></div>
      <div class="stat medium"><div class="label">PoCs</div><div class="num">${pocs}</div><div class="note">Manual validation required</div></div>
    </div>
    <div class="table-wrap" style="margin-top:16px">
      <table aria-label="Dynamic testing handoff">
        <thead><tr><th>Finding</th><th>Severity</th><th>Patch</th><th>PoC</th><th>Safety</th></tr></thead>
        <tbody>${rows.map((finding) => `<tr>
          <td><a href="#${esc(finding.id)}">${esc(finding.id)}</a> ${esc(finding.title)}</td>
          <td>${badge(finding.severity)}</td>
          <td>${esc(patchStatusLabel(finding))}</td>
          <td>${esc(pocStatusLabel(finding))}</td>
          <td>${hasPoc(finding) ? safetyBadge(finding.proof_of_concept.safety) : `<span class="tag">N/A</span>`}</td>
        </tr>`).join("")}</tbody>
      </table>
    </div>
    <div class="callout info" style="margin-top:16px">
      <strong>Validation boundary:</strong> patches are applied to a copy of the reviewed source and syntax-checked. They are not built, executed, or behaviorally tested. PoCs are static hypotheses and require manual validation in an authorized environment.
    </div>
  </section>`;
}

function categoryChart(findings) {
  const active = findings.filter((finding) => finding.status !== "accepted");
  if (!active.length) return `<p class="note">No findings were recorded to chart.</p>`;
  const stats = new Map();
  for (const finding of active) {
    const label = CATEGORY_LABELS[finding.category] || finding.category || "Other";
    if (!stats.has(label)) {
      stats.set(label, { total: 0, critical: 0, high: 0, medium: 0, low: 0 });
    }
    const entry = stats.get(label);
    entry.total += 1;
    if (entry[finding.severity] != null) entry[finding.severity] += 1;
  }
  const sorted = [...stats.entries()].sort((a, b) => b[1].total - a[1].total);
  const rows = sorted.slice(0, 6);
  if (sorted.length > 6) {
    const other = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    for (const [, value] of sorted.slice(6)) {
      other.total += value.total;
      for (const severity of SEVERITIES) other[severity] += value[severity];
    }
    rows.push(["Other categories", other]);
  }
  const max = Math.max(1, ...rows.map(([, value]) => value.total));
  return `<div class="category-chart" role="img" aria-label="Findings by category and severity">
    <div class="chart-head">
      <span>Findings by category</span>
      <span class="chart-legend">${SEVERITIES.map((severity) => `<span><i class="legend-dot ${severity}"></i>${esc(severityLabel(severity))}</span>`).join("")}</span>
    </div>
    <div class="chart-rows">
      ${rows.map(([label, value]) => {
        const width = Math.max(4, Math.round((value.total / max) * 100));
        const segments = SEVERITIES.map((severity) => {
          const count = value[severity];
          if (!count) return "";
          return `<span class="chart-seg ${severity}" style="width:${(count / value.total) * 100}%"></span>`;
        }).join("");
        return `<div class="chart-row">
          <span class="chart-label">${esc(label)}</span>
          <div class="chart-track"><div class="chart-bar" style="width:${width}%">${segments}</div></div>
          <span class="chart-value">${value.total}</span>
        </div>`;
      }).join("")}
    </div>
    <p class="chart-note">Counts include confirmed and needs-validation findings.</p>
  </div>`;
}

function webDefensesSection(defenses) {
  if (!defenses || !defenses.summary || !Number(defenses.summary.signals)) return "";
  const signals = asArray(defenses.signals);
  return `<section id="web-defenses">
    <div class="section-head">
      <div>
        <h2>Web application defenses</h2>
        <p>Static inventory of WAFs, CDNs, bot management, rate limiting, and security-header hardening declared in the source or deployment configuration. Presence is a positive control, not a vulnerability; it does not prove runtime enforcement.</p>
      </div>
    </div>
    <div class="callout info">
      <strong>${esc(String(defenses.summary.signals))} signal${Number(defenses.summary.signals) === 1 ? "" : "s"}</strong>
      across ${esc(String(defenses.summary.files_scanned || 0))} file${Number(defenses.summary.files_scanned) === 1 ? "" : "s"}.
      ${esc(defenses.summary.note || "")}
    </div>
    <div class="table-wrap"><table class="small-table" aria-label="Static web defenses">
      <thead><tr><th>Category</th><th>Control</th><th>Evidence</th></tr></thead>
      <tbody>${signals.map((signal) => {
        const first = asArray(signal.evidence)[0] || {};
        return `<tr><td>${esc(signal.category || "—")}</td><td>${esc(signal.label || signal.id)}</td><td><code>${esc(first.path || "—")}${first.line ? `:${esc(first.line)}` : ""}</code><br><span class="note">${esc(first.excerpt || "")}</span></td></tr>`;
      }).join("")}</tbody>
    </table></div>
  </section>`;
}

function webScanSection(scan) {
  if (!scan) return "";
  const modules = asArray(scan.modules);
  const wstg = asArray(scan.wstg);
  const owasp = asArray(scan.owasp);
  const counts = scan.counts || {};
  const defenseModule = modules.find((module) => module.id === "defenses") || null;
  const defenseSummary = defenseModule?.observations?.find((item) => item.type === "defenses.summary") || null;
  const defenseFingerprint = defenseModule?.observations?.find((item) => item.type === "defenses.fingerprint") || null;
  const defenseRateLimit = defenseModule?.observations?.find((item) => item.type === "defenses.rate_limit") || null;
  const defenseBlock = defenseModule?.observations?.find((item) => item.type === "defenses.probe" && item.signal) || null;
  return `<section id="web-scan">
    <div class="section-head">
      <div>
        <h2>Dynamic web scanning</h2>
        <p>OWASP WSTG and Top 10:2021 coverage for the authorized web target. Confirmed modules produce findings in the main findings list.</p>
      </div>
    </div>
    <div class="callout info">
      <strong>Target:</strong> <code>${esc(scan.target || "—")}</code>
      · <strong>Confirmed:</strong> ${esc(String(counts.confirmed || 0))}
      · <strong>Not reproduced:</strong> ${esc(String(counts.not_reproduced || 0))}
      · <strong>Inconclusive:</strong> ${esc(String(counts.inconclusive || 0))}
      · <strong>Skipped:</strong> ${esc(String(counts.skipped || 0))}
      · <strong>Failed:</strong> ${esc(String(counts.failed || 0))}
    </div>
    ${defenseModule ? `<div class="panel" style="margin-top:14px">
      <h3>Application defenses observed</h3>
      <p class="note">${esc(defenseSummary?.note || "Defense inventory. A blocked probe is not evidence that the application is safe.")}</p>
      <div class="table-wrap"><table class="small-table" aria-label="Dynamic application defenses">
        <thead><tr><th>Signal</th><th>Observation</th></tr></thead>
        <tbody>
          <tr><td>WAF / bot management</td><td>${esc(asArray(defenseFingerprint?.waf).join(", ") || "not fingerprinted")}</td></tr>
          <tr><td>CDN / edge</td><td>${esc(asArray(defenseFingerprint?.cdn).join(", ") || "not fingerprinted")}</td></tr>
          <tr><td>Server</td><td>${esc(defenseFingerprint?.server || "not disclosed")}</td></tr>
          <tr><td>Probe blocking</td><td>${defenseBlock ? `${esc(defenseBlock.probe || "probe")} ${esc(defenseBlock.status)}: ${esc(defenseBlock.signal)}` : "no block page observed"}</td></tr>
          <tr><td>Rate limiting</td><td>${defenseRateLimit?.skipped ? esc(defenseRateLimit.skipped) : defenseRateLimit?.limited ? `HTTP ${esc(defenseRateLimit.status || "429")} after ${esc(defenseRateLimit.after || "?")} request(s)${defenseRateLimit.retry_after ? `, Retry-After ${esc(defenseRateLimit.retry_after)}` : ""}` : `not observed in ${esc(String(defenseRateLimit?.sampled || 0))} request(s)`}</td></tr>
          <tr><td>Security headers</td><td>${esc(asArray(defenseSummary?.security_headers_present).join(", ") || "none")}${asArray(defenseSummary?.security_headers_missing).length ? `<br><span class="note">Missing: ${esc(asArray(defenseSummary?.security_headers_missing).join(", "))}</span>` : ""}</td></tr>
        </tbody>
      </table></div>
    </div>` : ""}
    ${wstg.length ? `<h3>WSTG coverage</h3><div class="table-wrap"><table class="small-table" aria-label="WSTG coverage"><thead><tr><th>WSTG</th><th>Category</th><th>Modules</th><th>Status</th></tr></thead><tbody>${wstg.map((row) => `<tr><td><code>${esc(row.id)}</code></td><td>${esc(row.title)}</td><td>${esc((row.modules || []).map((module) => `${module.label} (${module.status})`).join("; ") || "—")}</td><td>${row.confirmed ? "Confirmed" : row.modules?.length ? "Tested" : "Not covered"}</td></tr>`).join("")}</tbody></table></div>` : ""}
    ${owasp.length ? `<h3>OWASP Top 10:2021 coverage</h3><div class="table-wrap"><table class="small-table" aria-label="OWASP Top 10 coverage"><thead><tr><th>Category</th><th>Modules</th><th>Status</th></tr></thead><tbody>${owasp.map((row) => `<tr><td><code>${esc(row.id)}</code> ${esc(row.title)}</td><td>${esc((row.modules || []).map((module) => `${module.label} (${module.status})`).join("; ") || "—")}</td><td>${row.confirmed ? "Confirmed" : row.tested ? "Tested" : "Not covered"}</td></tr>`).join("")}</tbody></table></div>` : ""}
    ${modules.length ? `<h3>Module results</h3><div class="table-wrap"><table class="small-table" aria-label="Web scanning modules"><thead><tr><th>Module</th><th>WSTG</th><th>OWASP</th><th>Result</th><th>Reason</th></tr></thead><tbody>${modules.map((module) => `<tr><td>${esc(module.label || module.id)}</td><td>${esc(asArray(module.wstg).join(", ") || "—")}</td><td>${esc(asArray(module.owasp).join(", ") || "—")}</td><td>${esc(module.status || "—")}</td><td>${esc(module.reason || "—")}</td></tr>`).join("")}</tbody></table></div>` : ""}
  </section>`;
}

function mastgSection(coverage, platform = "android") {
  const rows = asArray(coverage);
  if (!rows.length) return "";
  const covered = rows.filter((row) => row.static === "finding").length;
  const available = rows.filter((row) => row.dynamic === "available").length;
  const runtimeOnly = rows.filter((row) => row.runtime_only && row.dynamic === "available").length;
  const staticLabel = (row) => {
    if (row.static === "finding") return "Finding";
    if (row.runtime_only) return "Runtime only";
    return "Manual";
  };
  return `<section id="mastg">
    <div class="section-head">
      <div>
        <h2>Appendix: OWASP MASTG coverage</h2>
        <p>${platform === "ios" ? "iOS" : "Android"} code review mapped to the OWASP Mobile Application Security Testing Guide. ${covered} test${covered === 1 ? "" : "s"} have static findings; ${available} can be exercised by the on-demand ${platform === "ios" ? "iOS" : "Android"} scanning (${runtimeOnly} are runtime-only).${platform === "ios" ? " iOS dynamic testing is not available in this build." : ""}</p>
      </div>
    </div>
    <div class="table-wrap">
      <table class="small-table" aria-label="MASTG coverage">
        <thead><tr><th>MASTG test</th><th>MASVS</th><th>Static</th><th>Dynamic</th></tr></thead>
        <tbody>${rows.map((row) => `<tr><td><code>${esc(row.id)}</code><br><span class="note">${esc(row.title)}</span></td><td>${esc(row.masvs || "—")}</td><td>${esc(staticLabel(row))}</td><td>${esc(row.dynamic === "available" ? "Available" : row.dynamic === "unavailable" ? "Not available (no iOS runner)" : "Manual")}</td></tr>`).join("")}</tbody>
      </table>
    </div>
    <p class="note"><strong>Finding</strong> means a finding maps to the test. <strong>Runtime only</strong> means the test needs the on-demand Android scanning and is not a static finding gap. <strong>Manual</strong> requires device, account, or human interaction that is not automated here. Static coverage is not proof that every test case was executed.</p>
  </section>`;
}

function credentialInventory(context = {}) {
  const entries = Array.isArray(context.vault_entries) ? context.vault_entries : [];
  if (!entries.length) return "";
  return `<section id="credentials">
    <div class="section-head">
      <div>
        <h2>Credential inventory (masked)</h2>
        <p>Values are stored encrypted in the application Vault. This report shows only a masked preview. Reveal or download requires an authorized user in the application.</p>
      </div>
    </div>
    <div class="table-wrap">
      <table class="small-table" aria-label="Masked credential inventory">
        <thead><tr><th>Reference</th><th>Type</th><th>Preview</th><th>Source</th><th>Location</th></tr></thead>
        <tbody>${entries.slice(0, 100).map((entry) => `<tr><td><code>${escMarked(entry.placeholder || "—")}</code></td><td>${esc(entry.kind || "secret")}</td><td><code>${esc(entry.preview || "******")}</code></td><td>${esc(entry.source || "—")}</td><td>${esc(entry.path || entry.label || "—")}${entry.line ? `:${esc(entry.line)}` : ""}</td></tr>`).join("")}</tbody>
      </table>
    </div>
    ${entries.length > 100 ? `<p class="note">${entries.length - 100} additional entries are available in the Vault.</p>` : ""}
  </section>`;
}

function scanRulesSection(catalog, context = {}) {
  if (!catalog) return "";
  const deterministic = Array.isArray(catalog.deterministic?.groups) ? catalog.deterministic.groups : [];
  const ai = Array.isArray(catalog.ai?.groups) ? catalog.ai.groups : [];
  const summary = catalog.summary || {};
  const iosReview = Boolean(catalog.review?.ios || context?.ios);
  return `<section id="scan-rules">
    <div class="section-head">
      <div>
        <h2>Scan rules</h2>
        <p>Deterministic checks and AI guidance used for this review. Catalog v${esc(catalog.catalog_version || "—")} · ${esc(catalog.hash || "—")}.</p>
      </div>
    </div>
    <div class="callout info">
      <strong>${esc(String(summary.deterministic_rules || 0))} deterministic rules</strong>
      (${esc(String(summary.active_rules || 0))} active, ${esc(String(summary.rules_with_findings || 0))} produced findings)
      · <strong>${esc(String(summary.ai_rules || 0))} AI guidance items</strong>${iosReview ? "" : ` · Dynamic verification ${summary.dynamic_active ? "enabled" : "disabled"}.`}
    </div>
    <details>
      <summary>Deterministic checks</summary>
      ${deterministic.map((group) => `<h4>${esc(group.label)}</h4><div class="table-wrap"><table class="small-table"><thead><tr><th>Rule</th><th>Status</th><th>Findings</th></tr></thead><tbody>${(group.rules || []).map((item) => `<tr><td><code>${esc(item.id)}</code> ${esc(item.title)}</td><td>${esc(item.status)}</td><td>${esc(item.findings || 0)}</td></tr>`).join("")}</tbody></table></div>`).join("")}
    </details>
    <details>
      <summary>AI guidance</summary>
      <p class="note">AI guidance describes the lanes and quality bar sent to the model. It is not deterministic coverage.</p>
      ${ai.map((group) => `<h4>${esc(group.label)}</h4><ul class="clean-list">${(group.rules || []).map((item) => `<li><code>${esc(item.id)}</code> ${esc(item.title)}</li>`).join("")}</ul>`).join("")}
    </details>
  </section>`;
}

function scanCoverageSection(coverage, { apk = null, ios = null } = {}) {
  if (!coverage) return "";
  const inv = coverage.inventory || {};
  const secret = coverage.secret_scan || {};
  const pattern = coverage.pattern_scan || {};
  const sensitive = Array.isArray(coverage.sensitive_scan) ? coverage.sensitive_scan : [];
  const sast = coverage.opengrep || {};
  const fmt = (value) => Number(value || 0).toLocaleString();
  const sourceTotal = Number(inv.source_files_total) || 0;
  const sourceScanned = Number(inv.source_files_scanned) || 0;
  const percent = sourceTotal ? Math.round((sourceScanned / sourceTotal) * 1000) / 10 : 0;
  const compiled = Boolean(apk || ios);
  const artifact = apk
    ? `compiled Android package${apk.package ? ` (${apk.package})` : ""}`
    : ios
      ? `compiled iOS package${ios.app?.bundle_id ? ` (${ios.app.bundle_id})` : ""}`
      : null;
  const sastScanned = Number(sast.scanned_files) || 0;
  const sastFiles = sast.source === "decompiled-apk" ? "decompiled APK files" : "source files";
  const sastLine = (sast.rules || sastScanned || sast.findings)
    ? `opengrep: ${fmt(sast.rules)} rules / ${fmt(sastScanned)} ${sastFiles} / ${fmt(sast.findings)} findings`
    : "";
  const labels = {
    unsupported_extension: "Not source or configuration",
    generated_lockfile: "Generated lockfile",
    too_large: "Larger than the scan limit",
    unreadable: "Unreadable",
    binary: "Binary content",
    sensitive: "Sensitive file",
    documentation_or_lockfile: "Documentation or lockfile",
    sensitive_or_lockfile: "Sensitive file or lockfile",
    test_path: "Test or fixture path",
    vendor: "Vendored dependency",
  };
  const inventorySkips = Object.entries(inv.skipped_by_reason || {})
    .filter(([, count]) => Number(count) > 0)
    .map(([reason, count]) => [`Inventory: ${labels[reason] || reason}`, count]);
  const secretSkips = Object.entries(secret.skipped_by_reason || {})
    .filter(([, count]) => Number(count) > 0)
    .map(([reason, count]) => [`Secret scan: ${labels[reason] || reason}`, count]);
  const patternSkips = Object.entries(pattern.skipped_by_reason || {})
    .filter(([, count]) => Number(count) > 0)
    .map(([reason, count]) => [`Pattern scan: ${labels[reason] || reason}`, count]);
  const sensitiveSkipCounts = sensitive.reduce((counts, row) => {
    if (!row?.skipped) return counts;
    counts[row.skipped] = (counts[row.skipped] || 0) + 1;
    return counts;
  }, {});
  const sensitiveSkips = Object.entries(sensitiveSkipCounts)
    .map(([reason, count]) => [`Sensitive file: ${labels[reason] || reason}`, count]);
  const sensitiveScanned = sensitive.filter((row) => row?.scanned).length;
  const sensitiveHits = sensitive.reduce((sum, row) => sum + (Array.isArray(row?.hits) ? row.hits.length : 0), 0);
  const skippedRows = [...inventorySkips, ...secretSkips, ...patternSkips, ...sensitiveSkips]
    .map(([label, count]) => `<tr><td>${esc(label)}</td><td>${fmt(count)}</td></tr>`)
    .join("");
  const sastNote = sast.error
    ? `<div class="callout warn"><strong>opengrep did not complete.</strong> ${esc(sast.error)}</div>`
    : sast.warning
      ? `<div class="callout warn"><strong>opengrep warning.</strong> ${esc(sast.warning)}</div>`
      : sast.skipped
        ? `<div class="callout info"><strong>opengrep skipped.</strong> ${esc(sast.skipped)}</div>`
        : "";
  let intro = "Deterministic checks run without AI and inventory every eligible source, configuration, CI, and infrastructure file in the uploaded bundle. Per-lane scans may skip test, fixture, and vendored paths; those skips are listed below.";
  let headline = "";
  if (sourceTotal > 0) {
    headline = `<div class="callout info">
      <strong>${fmt(sourceScanned)} of ${fmt(sourceTotal)} source files scanned (${percent}%)</strong>
      · ${fmt(inv.source_lines_scanned)} source lines
      · secret scan: ${fmt(secret.files_scanned)} files / ${fmt(secret.lines_scanned)} lines / ${fmt(secret.matches)} matches
      · pattern scan: ${fmt(pattern.files_scanned)} files / ${fmt(pattern.lines_scanned)} lines / ${fmt(pattern.matches)} matches
      · sensitive artifacts: ${fmt(sensitiveScanned)} scanned / ${fmt(sensitiveHits)} secret hits${sastLine ? `
      · ${sastLine}` : ""}.
    </div>`;
  } else if (compiled) {
    intro = "This bundle is a compiled application package. The source-code lanes are not applicable; package and runtime lanes are reported separately.";
    headline = `<div class="callout info">
      <strong>Source-code scan: not applicable.</strong>
      This review assessed a ${esc(artifact)}. The uploaded bundle contains no source files, so the source secret and pattern scanners had nothing to read. This is not a skipped or failed scan.${sastLine ? ` ${sastLine.charAt(0).toUpperCase()}${sastLine.slice(1)}.` : ""}
      <br /><span class="note">Package lanes (manifest, signing, DEX strings, native libraries, cleartext) ran and their results are in the findings. Runtime coverage is reported under Android coverage and the MASTG appendix.</span>
    </div>`;
  } else {
    intro = "No eligible source, configuration, CI, or infrastructure files were found in the uploaded bundle.";
    headline = `<div class="callout warn"><strong>No eligible source files were found in the uploaded bundle.</strong> The source lanes had nothing to scan; this is not a completed source review.</div>`;
  }
  return `<section id="scan-coverage">
    <div class="section-head">
      <div>
        <h2>Scan coverage</h2>
        <p>${intro}</p>
      </div>
    </div>
    ${headline}
    ${(secret.truncated || pattern.truncated) ? `<p class="note">The scanner found more matches than the report displays. The full scan still completed; only the finding list is capped at 200 entries per lane.</p>` : ""}
    ${skippedRows ? `<div class="table-wrap"><table class="small-table" aria-label="Files not scanned"><thead><tr><th>Files not scanned</th><th>Count</th></tr></thead><tbody>${skippedRows}</tbody></table></div>` : ""}
    <p class="note">Dependency, build, VCS, and generated-output directories are excluded by design${Array.isArray(inv.excluded_directories) && inv.excluded_directories.length ? `: ${esc(inv.excluded_directories.join(", "))}` : ""}. Files that could not be read are listed above rather than silently omitted.</p>
    ${sastNote}
  </section>`;
}

export function renderReport({ findings, context = {} }) {
  const data = findings || {};
  reportReviewId = context.review_id || data.metadata?.review_id || null;
  const meta = data.metadata || {};
  const summary = data.summary || {};
  const allItems = asArray(data.findings);
  const items = allItems.filter((finding) => !finding.false_positive);
  const executed = items.some((finding) => finding.dynamic_validation || finding.android_scan_validation)
    || Boolean(Array.isArray(context.dynamic_history) && context.dynamic_history.length)
    || Boolean(context.android_scan);
  const dismissed = allItems.filter((finding) => finding.false_positive);
  const confirmedItems = items.filter((finding) => !isValidationRequired(finding));
  const validationItems = items.filter(isValidationRequired);
  const counts = countFindings(items);
  const confirmedCounts = countFindings(confirmedItems);
  const validationCounts = countFindings(validationItems);
  const confirmedCriticalHigh = confirmedCounts.critical + confirmedCounts.high;
  const validationCriticalHigh = validationCounts.critical + validationCounts.high;
  const stats = context.stats || {};
  const git = context.git || {};
  const apk = context.apk || null;
  const ios = context.ios || null;
  const audits = asArray(context.audits).length ? context.audits : asArray(data.dependencies);
  const dependencyFindings = items.filter((finding) => finding.category === "dependencies");
  const applicationFindings = items.filter((finding) => finding.category !== "dependencies");
  const checks = asArray(data.checks).length ? data.checks : asArray(context.checks);
  const syntaxCheck = context.syntax
    ? {
      name: "JavaScript syntax check",
      status: context.syntax.failed > 0 ? "failed" : "passed",
      summary: `${context.syntax.checked || 0} files checked; ${context.syntax.failed || 0} failed`,
      duration_ms: context.syntax.duration_ms,
    }
    : null;
  const displayChecks = syntaxCheck ? [syntaxCheck, ...checks] : checks;
  const roadmap = asArray(data.roadmap).length ? data.roadmap : buildRoadmap(items);
  const limitations = asArray(data.limitations).length
    ? data.limitations
    : [
      "This is a static review, not a dynamic execution or exploit test. No exploit was executed against a running instance.",
      "Dependency findings reflect the collector's lockfile and advisory data at collection time.",
      "Third-party package internals, cloud provider configuration, TLS certificates, and host security were not reviewed unless explicitly stated.",
    ];
  if (context.ai_coverage?.files_total) {
    const coverage = context.ai_coverage;
    const aiNote = coverage.percent < 100
      ? " Files not read by the agent were still covered by deterministic checks where those checks applied."
      : " The agent read every file in its coverage checklist; deterministic checks ran independently.";
    limitations.push(`AI coverage: ${coverage.files_covered}/${coverage.files_total} reviewable files (${coverage.percent}%), ${coverage.lines_covered}/${coverage.lines_total} lines.${aiNote}`);
  }
  const repo = meta.repository || context.project || "Repository";
  const commit = meta.commit || git.head || "—";
  const reviewedAt = meta.reviewed_at || String(context.generated_at || "").slice(0, 10) || "—";
  const scope = asArray(meta.scope).join(", ") || "—";
  const loc = stats.loc != null ? Number(stats.loc).toLocaleString() : null;
  const fileCount = stats.files_scanned != null ? Number(stats.files_scanned).toLocaleString() : null;
  const codeReviewed = apk
    ? `${apk.package || "APK"} · ${String(apk.format || "apk").toUpperCase()}${apk.version_name ? ` · v${apk.version_name}` : ""}`
    : ios
      ? `${ios.app?.bundle_id || "iOS package"} · ${String(ios.format || "ipa").toUpperCase()}${ios.app?.version ? ` · v${ios.app.version}` : ""}`
      : (loc && fileCount ? `${loc} LOC / ${fileCount} files` : "—");
  const resultLabel = `${confirmedItems.length} confirmed · ${validationItems.length} require validation`;
  const activeFindings = items.filter((finding) => finding.status !== "accepted");
  const summaryRisks = [...confirmedItems, ...validationItems]
    .sort((a, b) => (SEVERITIES.indexOf(a.severity) + 1 || 99) - (SEVERITIES.indexOf(b.severity) + 1 || 99))
    .slice(0, 5);
  const topRisk = summaryRisks[0];
  const dismissedCount = dismissed.length;
  const dismissedNote = dismissedCount
    ? ` ${dismissedCount} finding${dismissedCount === 1 ? " was" : "s were"} dismissed as false positive${dismissedCount === 1 ? "" : "s"} and excluded from this summary.`
    : "";
  const activeCriticalHigh = confirmedCriticalHigh;
  const recommendation = dismissedCount
    ? (confirmedCounts.critical ? "no-go" : confirmedCounts.high ? "conditional no-go" : validationCriticalHigh ? "no-go pending validation" : counts.medium ? "conditional" : "go")
    : summary.release_recommendation || "Review recommendation not provided.";
  const requestedMode = meta.review_mode_requested || meta.review_mode || null;
  const aiFallback = Boolean(requestedMode && requestedMode !== "deterministic" && meta.review_mode === "deterministic");
  const narrative = dismissedCount
    ? `${repo} has ${activeFindings.length} active finding${activeFindings.length === 1 ? "" : "s"}: ${confirmedItems.length} confirmed and ${validationItems.length} requiring validation. Confirmed: ${confirmedCounts.critical} critical, ${confirmedCounts.high} high, ${confirmedCounts.medium} medium, ${confirmedCounts.low} low. Requires validation: ${validationCounts.critical} critical, ${validationCounts.high} high, ${validationCounts.medium} medium, ${validationCounts.low} low.${topRisk ? ` The highest-priority issue is ${topRisk.id} (${topRisk.severity}): ${topRisk.title}.` : ""}${dismissedNote}`
    : summary.narrative || "No executive narrative was provided.";
  const androidRuntime = Boolean(context.android_scan && (context.android_scan.status || context.android_scan.modules));
  const webRuntime = Boolean(context.web_scan && (context.web_scan.target || context.web_scan.modules));
  const runtimeReview = Boolean(androidRuntime || webRuntime || executed);
  const reviewKind = apk || ios
    ? (runtimeReview ? `Static and Dynamic ${apk ? "Android" : "iOS"} Review` : "Static Package Review")
    : (runtimeReview ? "Static and Dynamic Code Review" : "Static Code Review");
  const changeLabel = apk || ios ? "Compiled package" : "No code changes";
  const title = summary.title || `${repo} ${runtimeReview ? "Static and Dynamic Security Review" : "Static Security Review"}`;
  const subtitle = dismissedCount
    ? (topRisk ? `${topRisk.title} and related active risks` : "Active findings and residual risks")
    : summary.subtitle || `${runtimeReview ? "Static and dynamic analysis" : "Static analysis"} findings and residual risks`;
  const bottomLine = dismissedCount
    ? (activeCriticalHigh
      ? `Address the ${activeCriticalHigh} confirmed critical/high finding${activeCriticalHigh === 1 ? "" : "s"} before deploying.${validationCriticalHigh ? ` ${validationCriticalHigh} critical/high finding${validationCriticalHigh === 1 ? "" : "s"} still require validation.` : ""}${topRisk ? ` Start with ${topRisk.id}: ${topRisk.title}.` : ""}${dismissedNote}`
      : validationCriticalHigh
        ? `No confirmed critical/high findings remain, but ${validationCriticalHigh} critical/high finding${validationCriticalHigh === 1 ? "" : "s"} require validation before release.${dismissedNote}`
        : counts.medium
          ? `No release-blocking confirmed findings were identified; address the ${counts.medium} medium-risk item${counts.medium === 1 ? "" : "s"} and review the limitations.${dismissedNote}`
          : `No active findings remain; review the limitations and residual risks before relying on this result.${dismissedNote}`)
    : summary.bottom_line || "Review the findings and verify the highest-severity issues before deploying.";
  const topActions = dismissedCount
    ? summaryRisks.map((finding) => `${finding.id} ${finding.title}`).slice(0, 5)
    : asArray(summary.top_actions);
  const enriched = items.some((finding) => (
    (finding.proof_of_concept && !isSyntheticPoc(finding.proof_of_concept))
    || (finding.remediation?.kind === "patch" && finding.remediation.status === "validated")
  ));
  const hasDynamic = items.some((finding) => finding.dynamic_validation);
  const confirmedAttackPaths = asArray(context.attack_paths).filter(attackPathConfirmed);
  const mastgCoverage = data.mastg_coverage || null;
  const mastg = Array.isArray(mastgCoverage) ? mastgCoverage : asArray(mastgCoverage?.tests);
  const mastgPlatform = mastgCoverage?.platform || "android";
  const diffPreview = git.diff_stat
    ? String(git.diff_stat).trim().split("\n").slice(0, 6).join("\n")
    : "";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>${CSS}</style>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>

<header class="hero">
  <div class="wrap">
    <p class="eyebrow">${runtimeReview ? "Static and dynamic application security review" : "Static application security code review"}</p>
    <h1>${esc(title)}</h1>
    <p class="lede">${esc(subtitle)}</p>
    <div class="bottom-line">
      <div class="bottom-line-label">Bottom line</div>
      <p>${esc(bottomLine)}</p>
    </div>
    <div class="meta-grid">
      <div class="meta"><div class="k">Review date</div><div class="v">${esc(reviewedAt)}</div></div>
      ${context.client ? `<div class="meta"><div class="k">Client</div><div class="v">${esc(context.client)}</div></div>` : ""}
      ${context.start_date ? `<div class="meta"><div class="k">Start date</div><div class="v">${esc(context.start_date)}</div></div>` : ""}
      ${context.due_date ? `<div class="meta"><div class="k">Due date</div><div class="v">${esc(context.due_date)}</div></div>` : ""}
      <div class="meta"><div class="k">Commit</div><div class="v">${esc(commit)}</div></div>
      <div class="meta"><div class="k">Code reviewed</div><div class="v">${esc(codeReviewed)}</div></div>
      <div class="meta"><div class="k">Result</div><div class="v">${esc(resultLabel)}</div></div>
    </div>
  </div>
</header>

<nav class="topnav" aria-label="Report sections">
  <div class="wrap">
    <a href="#summary">Summary</a>
    <a href="#strengths">Strengths</a>
    <a href="#findings">Findings</a>
    ${dismissed.length ? `<a href="#dismissed">Dismissed</a>` : ""}
    ${ios ? `<a href="#ios">iOS assessment</a>` : apk ? `<a href="#apk">APK assessment</a>` : `<a href="#dependencies">Dependencies</a>`}
    ${context.android_scan || items.some((finding) => finding.test_environment) ? `<a href="#test-environment">Test environment</a>` : ""}
    ${hasDynamic ? `<a href="#dynamic-verification">Dynamic verification</a>` : ""}
    ${enriched ? `<a href="#scan-handoff">Dynamic testing handoff</a>` : ""}
    ${confirmedAttackPaths.length ? `<a href="#attack-paths">Confirmed attack paths</a>` : ""}
    ${context.web_defenses?.summary?.signals ? `<a href="#web-defenses">Web defenses</a>` : ""}
    ${context.web_scan ? `<a href="#web-scan">Web scanning</a>` : ""}
    <a href="#roadmap">Roadmap</a>
    <a href="#methodology">Method</a>
    ${mastg.length ? `<a href="#mastg">Appendix: MASTG</a>` : ""}
  </div>
</nav>

<main id="main" class="wrap">
  <section id="summary">
    <div class="section-head">
      <div>
        <h2>Executive summary</h2>
      </div>
    </div>

    <p class="summary-narrative">${esc(narrative)}</p>

    ${aiFallback ? `<div class="callout danger"><strong>AI review was requested but did not complete.</strong> This report contains deterministic findings only. ${meta.review_error ? `Reason: ${esc(meta.review_error)}` : ""}</div>` : ""}

    <div class="callout danger">
      <strong>Release recommendation: ${esc(recommendation)}.</strong>
    </div>

    <div class="panel summary-risks-panel">
      <h3>Top risks</h3>
      ${summaryRisks.length
        ? `<ol class="summary-risks">${summaryRisks.map((finding) => `<li>${badge(finding.severity)} <strong>${esc(finding.id)} — ${esc(finding.title)}</strong><br /><span class="note">${esc(finding.impact)}</span></li>`).join("")}</ol>`
        : `<p class="note">No active findings remain after false-positive and accepted-risk exclusions.</p>`}
    </div>

    <div class="dashboard" aria-label="Findings by severity">
      <div class="stat critical"><div class="label">Critical</div><div class="num">${counts.critical}</div><div class="note">Release-stopping</div></div>
      <div class="stat high"><div class="label">High</div><div class="num">${counts.high}</div><div class="note">Significant impact</div></div>
      <div class="stat medium"><div class="label">Medium</div><div class="num">${counts.medium}</div><div class="note">Defense-in-depth / operations</div></div>
      <div class="stat low"><div class="label">Low</div><div class="num">${counts.low}</div><div class="note">Hygiene and maintainability</div></div>
    </div>

    <p class="note">${apk ? `Counts include APK manifest, signing, DEX-string, and cleartext checks for ${esc(apk.package || "the package")}.` : ios ? `Counts include iOS Info.plist, entitlement, provisioning-profile, Mach-O, framework, extension, privacy-manifest, and string checks for ${esc(ios.app?.bundle_id || "the package")}.` : `Counts include ${dependencyFindings.length} dependency advisor${dependencyFindings.length === 1 ? "y" : "ies"}; ${applicationFindings.length} application finding${applicationFindings.length === 1 ? "" : "s"}. Dependency rows are lockfile inventory, not demonstrated exploits.`}</p>

    <div class="two-col">
      <div class="panel blue">
        <h3>Finding breakdown</h3>
        <p class="note">${activeFindings.length} active ${plural(activeFindings.length, "finding")}${counts.accepted ? `; ${counts.accepted} accepted risk${counts.accepted === 1 ? "" : "s"} excluded from the gate` : ""}${dismissed.length ? `; ${dismissed.length} dismissed as false positive${dismissed.length === 1 ? "" : "s"}` : ""}.</p>
        ${categoryChart(items)}
      </div>
      <div class="panel warn">
        <h3>Top actions</h3>
        ${topActions.length
          ? `<ol class="clean-list">${topActions.map((action) => `<li>${esc(action)}</li>`).join("")}</ol>`
          : `<p class="note">No top actions were provided.</p>`}
      </div>
    </div>
  </section>

  <section id="strengths">
    <div class="section-head">
      <div>
        <h2>What is already good</h2>
        <p>Concrete controls and engineering practices verified in the reviewed source.</p>
      </div>
    </div>
    ${asArray(data.strengths).length
      ? `<div class="callout good strengths-panel"><ul class="strength-list">${asArray(data.strengths).map((strength) => {
        const text = String(strength || "");
        const match = text.match(/^([^:—]{3,100})[:—]\s*(.+)$/);
        return `<li>${match ? `<strong>${esc(match[1])}:</strong> ${esc(match[2])}` : esc(text)}</li>`;
      }).join("")}</ul></div>`
      : `<div class="callout info"><strong>No specific code-level strengths were recorded.</strong> This does not mean the codebase lacks good controls; it means the review did not identify and verify them.</div>`}
  </section>

  ${credentialInventory(context)}

  ${scanRulesSection(context.scan_rules, context)}

  ${scanCoverageSection(context.deterministic_coverage, { apk, ios })}

  <section id="findings">
    <div class="section-head">
      <div>
        <h2>Technical findings</h2>
        <p>Each finding includes evidence with file and line references, impact, and a concrete remediation. Effort is indicative: S &lt; 1 day, M 1–5 days, L &gt; 1 week.</p>
      </div>
    </div>

    <div class="filters" role="group" aria-label="Filter findings by severity">
      <button type="button" data-filter="all" class="active" aria-pressed="true">All</button>
      <button type="button" data-filter="critical" aria-pressed="false">Critical</button>
      <button type="button" data-filter="high" aria-pressed="false">High</button>
      <button type="button" data-filter="medium" aria-pressed="false">Medium</button>
      <button type="button" data-filter="low" aria-pressed="false">Low</button>
      <span class="count">Showing <strong id="visible-count">${items.length}</strong> of ${items.length} findings · ${confirmedItems.length} confirmed · ${validationItems.length} require validation</span>
    </div>

    <div class="table-wrap">
      <table aria-label="Findings at a glance">
        <thead>
          <tr><th>ID</th><th>Severity</th><th>Finding</th><th>Category</th><th>Status</th><th>Impact</th><th>Effort</th></tr>
        </thead>
        <tbody>${findingRows(items)}</tbody>
      </table>
    </div>

    ${validationItems.length ? `<div class="callout warn"><strong>${validationItems.length} finding${validationItems.length === 1 ? "" : "s"} require validation.</strong> These are not counted as confirmed vulnerabilities. They are grouped separately below; validate them with the listed evidence, a crafted input, or a runtime test before treating them as release blockers.</div>` : ""}

    ${items.length ? `
      <div class="severity-head" id="confirmed-head">
        <span class="badge" style="background:#166534;color:#fff">Confirmed</span>
        <h2>Confirmed findings</h2>
        <span class="rule"></span><span class="n">${confirmedItems.length} ${plural(confirmedItems.length, "finding")}</span>
      </div>
      ${SEVERITIES.map((severity) => severityGroup(confirmedItems, severity, "confirmed-")).join("")}
      ${validationItems.length ? `
        <div class="severity-head" id="validation-head">
          <span class="badge" style="background:#92400e;color:#fff">Requires validation</span>
          <h2>Findings requiring validation</h2>
          <span class="rule"></span><span class="n">${validationItems.length} ${plural(validationItems.length, "finding")}</span>
        </div>
        ${SEVERITIES.map((severity) => severityGroup(validationItems, severity, "validation-", " requiring validation")).join("")}
      ` : ""}
    ` : `<div class="callout good"><strong>No findings were recorded.</strong> Add findings to <code>findings.json</code> before rendering a release report.</div>`}
  </section>

  ${dismissedSection(dismissed)}

  ${finalQaSection(data.qa)}

  ${ios ? iosSection(ios, runtimeReview) : apk ? apkSection(apk, runtimeReview) : `<section id="dependencies">
    <div class="section-head">
      <div>
        <h2>Dependency audit</h2>
        <p>Collected from package lockfiles. Counts follow npm severity metadata; exploitability depends on the call path.</p>
      </div>
    </div>
    ${dependenciesSection(audits)}
  </section>`}

  ${testEnvironmentSection(data.test_environment)}
  ${hasDynamic ? dynamicSummary(items) : ""}
  ${enriched ? scanHandoff(items) : ""}
  ${attackPathsSection(confirmedAttackPaths)}
  ${webDefensesSection(context.web_defenses)}
  ${context.web_scan ? webScanSection(context.web_scan) : ""}



  <section id="roadmap">
    <div class="section-head">
      <div>
        <h2>Remediation roadmap</h2>
        <p>Generated from active findings unless an explicit roadmap is supplied.</p>
      </div>
    </div>
    ${roadmapSection(roadmap)}
    <div class="callout info" style="margin-top:18px">
      <strong>Definition of done:</strong> every Critical and High finding is fixed or formally accepted; the gate command passes; the remediation is verified by the stated test; and the template version used for the report is recorded in the footer.
    </div>
  </section>

  <section id="methodology">
    <div class="section-head">
      <div>
        <h2>Methodology, checks, and limitations</h2>
        <p>Generated from collected context and the review findings. No application code is changed by this pipeline.${apk ? (executed ? " The Android package was installed and exercised on a test device; see Test environment and modifications for what the harness changed." : " The Android package was parsed statically and was not installed or executed.") : ios ? " The iOS package was parsed statically and was not installed or executed. No iOS dynamic runner is available in this build." : ""}</p>
      </div>
    </div>
    <div class="grid-2">
      <div class="panel">
        <h3>Checks performed</h3>
        <ul class="clean-list">${checkList(displayChecks)}</ul>
      </div>
      <div class="panel">
        <h3>Limitations</h3>
        ${listBlock(limitations, "No limitations were recorded.")}
      </div>
    </div>
    ${(context.engagement_notes || context.review_context) ? `<div class="panel" style="margin-top:18px">
      <h3>Scope and engagement notes</h3>
      <p class="note">Provided by the engagement owner. These notes are sent to the AI reviewer and inherited by new reviews in the same project.</p>
      <div style="white-space:pre-wrap">${esc(context.engagement_notes || context.review_context)}</div>
    </div>` : ""}
    <div class="panel" style="margin-top:18px">
      <h3>Residual risks and accepted trade-offs</h3>
      ${listBlock(data.residual_risks, "No residual risks were recorded.")}
    </div>
    ${git.is_repo ? `<div class="callout info" style="margin-top:18px"><strong>Repository state:</strong> branch <code>${esc(git.branch || "—")}</code>; working tree ${git.dirty ? "has local changes" : "is clean"}; semantic diff ${git.semantic_diff_empty ? "is empty (CRLF-only churn does not affect this signal)" : "contains non-whitespace changes"}.${diffPreview ? `<pre style="margin-top:10px"><code>${esc(diffPreview)}</code></pre>` : ""}</div>` : ""}
  </section>

  ${mastg.length ? mastgSection(mastg, mastgPlatform) : ""}
</main>

<footer>
  <div class="wrap footer-grid">
    <div><strong>${esc(repo)} — ${reviewKind}</strong><br>Generated ${esc(context.generated_at || reviewedAt)} · Template v${esc(meta.template_version || "—")} · ${changeLabel}</div>
    <div>Severity rubric: Critical = direct auth bypass or equivalent; High = realistic significant confidentiality, integrity, or availability impact; Medium = defense-in-depth or operational risk; Low = hygiene and maintainability.</div>
  </div>
</footer>

<script>${FILTER_JS}</script>
</body>
</html>
`;
}
