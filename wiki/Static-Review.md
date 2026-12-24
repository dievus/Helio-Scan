# Static Review

Static review is the default lane. It works without AI credentials and produces validated findings, a structured report, JSON, SARIF, patches, and a PoC pack.

## Upload modes

| Mode | Input |
|---|---|
| ZIP | A `.zip` archive of a source tree |
| Folder | A browser folder upload (manifest + file chunks) |
| Repository URL | A public Git repository URL |

The review detects the stack, inventories dependencies, checks syntax, scans for secrets and dangerous patterns, runs opengrep where supported, and validates findings against real paths and line ranges.

## Review stages

1. **Queued** — waiting for a worker slot.
2. **Extracting** — unpacking the upload into an isolated workspace.
3. **Detecting stack** — languages, frameworks, and package managers.
4. **Collecting facts** — files, manifests, lockfiles, configuration, and sensitive artifacts.
5. **Dependency audit** — read-only dependency and lockfile analysis.
6. **Syntax checks** — language-aware parse checks.
7. **Analyzing code** — deterministic rules, route/middleware graph, web-defense inventory, secret scanning, package analyzers, and opengrep.
8. **OpenCode review** — optional AI review against a redacted workspace.
9. **Enriching findings** — remediation, patches, and proof-of-concept support.
10. **Validating findings** — real path/line checks and report validation.
11. **Rendering report** — HTML, JSON, SARIF, patches, and PoC pack.
12. **Complete**.

## Static engines

The static lane is intentionally multi-engine. Opengrep is a supporting rule engine, not the only source of findings.

| Engine | What it contributes |
|---|---|
| First-party route/middleware graph | Reconstructs app → router → route chains across files, including app-level and router-level mounts. Credits authentication, rate limiting, CSRF, and validation that CodeQL/opengrep may miss. |
| Deterministic rule catalog | Stable, reviewable rules for secrets, configuration, infrastructure, cloud, containers, crypto, injection sinks, and application patterns. |
| Web-defense inventory | Static WAF, CDN, bot-management, rate-limit, and security-header signals from source and deployment configuration. Inventory, not findings. |
| APK analyzer | Manifest, signing, DEX strings, native inventory, frameworks, application defenses, and package coverage. |
| iOS analyzer | Info.plist, entitlements, profiles, Mach-O, frameworks, extensions, privacy manifests, strings, secrets, and defenses. |
| Opengrep | Language-aware pattern and taint rules for supported source files. |
| AI review | Optional independent review against a redacted workspace, merged and deduplicated with deterministic findings. |

## What is collected

- Stack and framework signals.
- Package manifests and lockfiles.
- Environment and configuration files.
- Sensitive artifact inventory (keys, databases, backups, credential files).
- Source files for deterministic and AI review.
- Dependency audit results.
- Syntax-check results.

## Coverage

Deterministic checks read every eligible source, configuration, CI, and infrastructure file. There is no fixed 5,000-file or 20,000-file cap. The report includes a **Scan coverage** section with files and lines scanned, per-lane counts, and every skipped-file reason.

The following are skipped deliberately and listed in the report rather than silently omitted:

- Dependency, build, VCS, and generated-output directories.
- Binary files and generated lockfiles.
- Files larger than the 25 MB per-file safety limit.
- Unreadable files.

Deep mode asks the AI agent to read every reviewable file, but the agent is bounded by its time, step, and token budget. The report shows exact AI coverage separately from deterministic coverage. A file the agent did not read is still covered by the deterministic scanners where those checks apply.

## Dependency audit

HelioScan runs read-only dependency checks against supported package managers and lockfiles. Findings follow the ecosystem's severity metadata; exploitability depends on the call path.

The report separates dependency findings from source findings and includes upgrade guidance.

## Syntax checks

Language-aware syntax checks catch files that do not parse. A syntax finding is not automatically a vulnerability; it is a quality/coverage signal. Use the evidence and file path to confirm.

## Secret scanning

Android APK reviews capture credentials from decoded `res/values/*.xml` and `assets` as well as DEX
strings. Resource-backed hits keep their path and line for the APK explorer and Vault.

Sensitive files (`.env`, private keys, keystores, databases, and logs) are scanned in memory during upload handling, before they are discarded. They are never copied into the review workspace or sent to the AI model. All extracted text files, documentation, lockfiles, and printable strings in binary artifacts are also scanned.

The secret scanner looks for:

- Private keys and certificate material.
- Cloud and SaaS tokens (AWS, GitHub, GitLab, Slack, Google, Stripe, OpenAI, Anthropic, npm, PyPI, and others).
- JWTs, bearer tokens, basic auth, and connection-string passwords.
- Assignment and query-parameter patterns such as `password=`, `token=`, `api_key=`, and `secret:`.
- High-entropy values in sensitive contexts.

Detected values are stored in the [[Vault]] and replaced with placeholders in reports, logs, and AI prompts. Common words such as `test`, `password`, `secret`, and `string` are only redacted in credential contexts, not globally.

## Opengrep

Opengrep rules run for supported languages when enabled. The rule catalog is available in the review's **Scan context**. Findings are validated against real files and line ranges before they appear in the report.

Opengrep is one engine among several. It does not replace the first-party route/middleware graph, the deterministic rule catalog, the iOS/APK analyzers, or the web-defense inventory. A clean opengrep result is not a statement that the application has no findings.

Opengrep deliberately excludes `.env`, private keys, keystores, databases, and logs. Opengrep writes SARIF and log excerpts, so feeding it raw sensitive files would persist secret values in scan artifacts. Those files are not skipped from review: the secret lane scans them in memory during upload handling and records redacted hits in the report and Vault. This is a separation of engines, not a coverage gap.

## AI review

When OpenCode or another provider is configured, the AI review runs against a redacted workspace. The model receives scrubbed source and task instructions, not raw secrets. The deterministic lane still runs; AI findings are merged with deterministic findings and marked with their source.

The app can run in deterministic-only mode from Settings or with the `turbo` scan speed.

## Evidence and validation

Every finding should point to a real file, path, and line range. The validator checks:

- The file exists in the extracted source.
- The referenced line range is valid.
- The evidence excerpt matches the file.
- The finding schema is complete.

Invalid findings are dropped or marked for review rather than silently shipped.

## Findings

Findings include severity, category, impact, evidence, recommendation, effort, owner, confidence, status, source, and optional proof of concept. See [[Findings and Reports]].

## Supported languages

The deterministic lane covers common web, backend, mobile, infrastructure, and scripting languages, including JavaScript/TypeScript, Python, Java, Kotlin, Swift, Objective-C, Go, Ruby, PHP, C/C++, C#, Rust, shell, YAML, JSON, Terraform, Dockerfiles, and more. Coverage varies by rule set and file type.

## Source viewer

Finding evidence opens the source viewer at the cited line. Large files are shown as a window around
the target line instead of being rejected: the viewer reports the window range and total line count,
and **Earlier lines** / **Later lines** move through the file. Resource evidence (`res/values/...`)
opens the decoded resource file. Manifest, DEX, signing, and package evidence opens the APK explorer,
where the artifact is available in its native view.

## Limitations

- Static review does not execute the application.
- Dependency findings depend on the quality of the lockfile and advisory data.
- AI findings are hypotheses until validated; use the evidence and PoC guidance.
- Android and iOS static review does not install or run the package.
- Route/middleware and web-defense results are static evidence; they do not prove runtime enforcement.
- Very large repositories may be capped by the scan speed's file/byte limits.

## Related pages

- [[Android Review]]
- [[iOS Review]]
- [[Findings and Reports]]
- [[Vault]]
- [[Configuration]]
