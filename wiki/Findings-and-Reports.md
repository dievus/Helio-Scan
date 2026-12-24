# Findings and Reports

## Severity

Findings use four active severities:

| Severity | Meaning |
|---|---|
| Critical | Direct compromise, authentication bypass, remote code execution, or broad data exposure |
| High | Serious confidentiality, integrity, or availability impact |
| Medium | Meaningful risk requiring specific conditions |
| Low | Hardening, information disclosure, or defense-in-depth |

False positives are tracked separately and excluded from active counts.

## Finding fields

- ID, title, severity, category.
- Description, background, impact, and evidence.
- Additional evidence notes and screenshot references added by an operator.
- Recommendation and remediation.
- Effort, owner, confidence, status.
- Source (`deterministic`, `llm`, `both`, `web_scan`, `android_scan`). iOS static findings are deterministic and carry iOS evidence paths; no iOS dynamic source exists yet.
- WSTG/OWASP/MASTG mappings where applicable.
- Proof of concept and verification guidance.
- Dynamic validation results.

## Triage

The **Findings** tab supports:

- Filtering and search.
- Selecting one or many findings.
- Marking false positives with a reason.
- Restoring false positives.
- Bulk actions.
- Viewing evidence, recommendation, and PoC.
- Editing the title, severity, description, background, impact, recommendation, and additional evidence.
- Adding or removing screenshot evidence.

Edits are written to `findings.json`, the severity counts and report are regenerated, and the change is recorded in the audit log. Screenshots are stored under the review's `evidence/` directory, displayed in the finding, and included in the HTML report and download bundle.

False-positive decisions are recorded with the user and timestamp. Scopes:

| Scope | Effect |
|---|---|
| Instance | This finding on this review only |
| Project | Matching fingerprint stays quiet on later reviews in the same project |
| Rule | Matching rule id stays quiet on later reviews (same project when the suppression is project-bound) |

Active suppressions are applied during analyze. Library-sourced hits show as **Library rule** in triage.

## Findings library

The **Library** page is a read-only catalog of issue classes across reviews. Every completed scan, whether AI review was used or not, automatically updates classes, occurrences, and validation state. Occurrences survive project/review delete as sanitized history.

When a validated class matches a safe closed template (manifest flag/component or source regex), the system automatically evaluates it against existing reviews and activates it as a library check for future deterministic scans. Checks are automatically retired when the class loses validation or no longer has a safe template. No promotion, testing, enabling, retiring, or rebuild controls are exposed in the UI or API.

Read-only API: `GET /api/library/summary`, `GET /api/library`, `GET /api/library/classes/:id`.

## HTML report

The report includes:

- Cover and executive summary.
- Bottom line and release guidance.
- Review metadata and counts.
- Severity groups.
- Dependencies.
- Android/APK sections when applicable.
- iOS assessment when applicable: Info.plist posture, entitlements/profile, Mach-O hardening, frameworks, extensions, privacy manifest, and application defenses.
- Dynamic verification.
- Dynamic web scanning section with WSTG and OWASP coverage.
- Application-defenses panels for static web defenses and dynamic WAF/CDN/bot/rate-limit observations.
- Vault credential inventory (values masked).
- Strengths and remediation guidance.
- Methodology and limitations.

The report is rendered from `findings.json` and `context.json` and served from the authenticated application origin at `https://127.0.0.1:8443`.

## Run history

Dynamic verification, Android scan, and web scan runs are archived before a new run replaces them. The review keeps a compact index (up to 30 entries) with run type, target, status, timestamps, module count, finding count, and size.

The **Run history** tab supports:

- Viewing an archived run in its original tab.
- Removing one snapshot.
- Clearing all archived runs.
- Removing the current dynamic result when you need a clean slate.

Archiving, viewing, and deletion follow the normal review permissions and are audited. Archived run payloads live under the review directory and are removed with the review.

## Downloads

| Download | Contents |
|---|---|
| Bundle (ZIP) | Report, findings, context, patches, PoC pack, and evidence |
| Report (HTML) | Standalone HTML report |
| JSON | Findings document |
| SARIF | Static analysis results for code-scanning tools |
| Patches | Remediation patch file when available |
| PoC pack | Proof-of-concept guidance |

## Web scanning section

The report adds:

- Target and run counts.
- WSTG coverage table.
- OWASP Top 10:2021 coverage table.
- Module results and reasons.
- An application-defenses panel for WAF/CDN/bot/rate-limit/header observations.
- A static web-defense inventory when signals are present in source or deployment configuration.

## Mobile package sections

APK reviews add manifest posture, signing, exported components, DEX/native inventory, frameworks, and APK application defenses.

iOS reviews add bundle identity, ATS, URL schemes, entitlements and provisioning profiles, app groups/keychain groups, associated domains, frameworks, app extensions, PrivacyInfo.xcprivacy, Mach-O hardening, embedded strings, and iOS application defenses.

iOS MASTG coverage uses the current iOS catalog. Runtime-only tests are marked **Not available - no iOS runner** and are not counted as completed static coverage.

## Redaction

Secrets are stored in the [[Vault]] and replaced with placeholders. Normal words are not globally redacted; only values that look like credentials are replaced, and common words are redacted only in credential contexts.

## Related pages

- [[Static Review]]
- [[Dynamic Web Scanning]]
- [[iOS Review]]
- [[Vault]]
- [[API and Automation]]
