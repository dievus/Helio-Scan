# Architecture Decisions

This page records the durable architectural decisions behind HelioScan. Each entry states the context, the decision, and the consequences. When a decision changes, update this page instead of leaving the rationale only in code comments or commit history.

## ADR-001: Local-first, single-host Docker Compose

**Context:** HelioScan processes untrusted source, Android packages, and authorized dynamic targets. It handles credentials, private keys, and customer evidence.

**Decision:** Run the whole application on one operator-controlled host with Docker Compose. Bind the web origin to `127.0.0.1` by default. Do not add a hosted service, telemetry, or an external account requirement.

**Consequences:** The operator owns host hardening, backups, certificate handling, and firewall rules. LAN access is opt-in through `WEB_BIND_ADDRESS` and `PUBLIC_BASE_URL`. Data stays in local Docker volumes unless an external LLM provider is configured.

## ADR-002: One HTTPS origin; reports are served same-origin

**Context:** Reports were previously served from a dedicated `:8444` origin. The report iframe was cross-origin, while the session cookie is `SameSite=Strict`. Depending on the scheme and browser, the report request did not carry the session cookie, so the iframe returned `401` and appeared broken.

**Decision:** Publish one HTTPS origin on `:8443`. Serve the report iframe, report downloads, patches, PoCs, and dynamic evidence from the authenticated application origin. Remove the second report-origin server, port, config, and certificate/firewall entry.

**Consequences:** One port, one certificate entry, one firewall rule, and no cross-origin cookie problem. Report HTML shares the application origin, so it relies on server-side escaping, the report CSP, and the iframe sandbox. A dedicated report origin is not part of the current design.

## ADR-003: Android runs as QEMU inside a Linux container, not as an Android container

**Context:** The application uses Android Virtual Devices (AVDs), but an AVD is not a container and the runner is not an Android root filesystem.

**Decision:** Use the official Android Emulator inside a Linux Docker image:

```text
Docker container (Linux)
  └─ emulator / qemu-system-x86_64
       └─ Android system image
            └─ AVD: userdata, installed apps, snapshots
```

The container provides the Android SDK, emulator binary, and tooling. `/dev/kvm` is passed into the container for acceleration. The Android OS runs inside QEMU.

An AVD is the emulator's virtual-device definition and disk state under `/root/.android/avd/<name>.avd`, backed by a system image such as `system-images;android-34;google_apis;x86_64`.

**Consequences:** The container is Linux, not Android. The Android guest is visible through `adb` as `emulator-5554`. The AVD directory is persisted through the `android_avd` volume. HelioScan does not use Anbox, Waydroid, or a shared Android userspace container.

## ADR-004: Shared runner for review scans; per-session containers for Playground

**Context:** Review scans need one leased Android device and predictable resources. Playground sessions need independent devices and isolation between users.

**Decision:** Use the long-lived `android-runner` service for review scans, with the shared `android_avd` volume. For Playground, create one Docker container per session from the same runner image, with its own AVD volume named `helio-scan-playground-<id>-avd` and a scoped data mount.

**Consequences:** Review scans are serialized on the shared runner. Playground sessions can run independently, at the cost of more CPU, memory, and disk. Playground cleanup must remove both the container and its AVD volume.

## ADR-005: Snapshots are AVD snapshots, not Docker snapshots

**Context:** Snapshots can preserve a booted emulator, installed apps, and device state. Docker image commits are a poor fit for a running QEMU guest.

**Decision:** If snapshots are enabled, use the Android Emulator AVD snapshot mechanism:

```text
adb -s emulator-5554 emu avd snapshot save <name>
adb -s emulator-5554 emu avd snapshot load <name>
```

Snapshots live in the AVD volume under `snapshots/`. Do not use Docker commits for emulator state. Golden quickboot snapshots are enabled by default; the runner starts with `-snapshot <name>` when the snapshot exists and `-no-snapshot` otherwise. Playground still does not expose manual snapshot/restore controls.

**Consequences:** Snapshots survive runner restarts through the AVD volume. They can be large and may contain app data, credentials, and Play Store account/DRM state. A restore affects whichever review currently leases that AVD. Snapshot controls must be serialized, audited, and restricted to trusted operators. Play Store snapshots are more fragile than default AVD snapshots.

## ADR-006: Isolated scan containers; API and worker are trusted with Docker access

**Context:** Uploaded source is untrusted. Static analysis and AI review must not run directly in the API process.

**Decision:** The worker creates a dedicated scan container from `helio-scan-server:local` for each review. The scan container runs with a read-only root filesystem, `CapDrop: ALL`, `no-new-privileges`, CPU/memory/PID limits, a private `/tmp`, and a dedicated workspace. The API and worker mount the Docker socket so they can create scan and Playground containers.

**Consequences:** The scan container is strongly isolated from the host. The API and worker are privileged components: compromise of either could abuse the Docker socket. HelioScan must run on a trusted host, and the API should remain loopback-only unless LAN access is deliberate.

## ADR-007: AI receives a redacted workspace, never sensitive-file contents

**Context:** AI review sends source and task context to an external model. Source can contain credentials, private keys, and customer data.

**Decision:** Build a separate AI workspace that is the only directory the model can read. Sensitive paths are replaced with metadata stubs. Binary files and files over the text limit are stubbed. Text files are redacted with the secret firewall. Detected credentials are replaced with stable placeholders. Shell, network, edit, subagent, skill, and external-directory tools are denied. The complete prompt passes through a final redaction check before it is sent.

**Consequences:** Sensitive-file contents never reach the model. Detected credentials are removed from the workspace, context, prompts, and tool output. Detection is pattern-based, so an unknown secret format could still reach the model. Use deterministic-only mode or a local model when a hard guarantee is required.

## ADR-008: Sensitive files are scanned in memory, never extracted

**Context:** `.env` files, private keys, keystores, databases, and logs are the most likely places to find credentials. Writing them into the review workspace would expose them to other scanners, AI tooling, and accidental artifact collection.

**Decision:** Classify sensitive paths during upload handling and scan their contents in memory before discarding the temporary file. Store redacted hit metadata in the review context and raw values only in the encrypted Vault. Do not copy sensitive contents into the workspace. Scan all extracted text, documentation, lockfiles, and printable strings in binary artifacts with the full secret detector. Record skipped sensitive files and reasons in the report.

**Consequences:** The secret lane covers the files most likely to contain credentials without persisting them. The AI and opengrep do not receive their contents. The per-file safety limit is 25 MB; larger files are reported as skipped rather than silently omitted.

## ADR-009: Deterministic coverage is exhaustive over eligible files; AI coverage is bounded

**Context:** Deep mode cannot guarantee that every line, variable, function, and string is semantically understood by a model. Arbitrary file-count caps also hid parts of the codebase.

**Decision:** The deterministic inventory has no fixed 5,000-file or 20,000-file cap. It scans every eligible source, configuration, CI, and infrastructure file, records skipped files and reasons, and reports files, lines, and per-lane counts in the report's **Scan coverage** section. AI coverage targets 100% of reviewable files but remains bounded by time, steps, tokens, and model context. The report shows deterministic and AI coverage separately.

**Consequences:** The deterministic lane can honestly claim that every eligible line was visited by its scanners. Dependency, build, VCS, generated-output, binary, oversized, and unreadable files are excluded or skipped with explicit reasons. AI coverage is not a semantic guarantee.

## ADR-010: Dynamic scanning uses scan terminology everywhere

**Context:** The dynamic features are called Dynamic Android Scanning and Dynamic Web Scanning. The original internal names used different security-testing vocabulary, which leaked into routes, state, configuration, logs, and documentation.

**Decision:** Use **Dynamic Android Scanning** and **Dynamic Web Scanning** in the UI, reports, logs, help, README, and wiki. Internal API routes and state names also use the scan vocabulary: `android-scan`, `web-scan`, `android_scan`, `web_scan`, and `WEB_SCAN_*`.

**Consequences:** Routes, environment variables, stored review state, and generated evidence use one consistent vocabulary. The database and environment were migrated with the rename, so old aliases are not supported.

## ADR-011: Dedicated runner services with bearer-token authentication

**Context:** Android, browser automation, and web scanning need different tools, images, and resource profiles. Running them in the API process would widen the blast radius.

**Decision:** Run separate `android-runner`, `browser-runner`, and `web-runner` services. The API orchestrates them over HTTP with bearer tokens. The runners have their own containers, networks, resource limits, and tooling.

**Consequences:** A review cannot directly drive the host or another runner's browser/emulator. Additional containers and tokens must be managed. Runner availability and token configuration become operational dependencies.

## ADR-012: Control plane in PostgreSQL; artifacts in review data; workspaces are disposable

**Context:** The application needs durable users, projects, reviews, settings, audit records, and Vault entries, but extracted source and AI workspaces are large and replaceable.

**Decision:** Store the control plane in PostgreSQL. Store uploads, findings, context, reports, SARIF, patches, PoCs, and evidence under `review_data`. Store extracted source, AI workspaces, and decoded APK output under `review_workspaces`. Persist Android AVD state in `android_avd`. Keep OpenCode state in its own volumes.

**Consequences:** Backups must include PostgreSQL and the review data volume; workspaces can be recreated and are not the system of record. Reports and artifacts expire according to the configured retention period. AVD volumes persist emulator state and can grow large.

## ADR-013: Report rendering is server-side, escaped, and sandboxed

**Context:** Reports contain source-derived evidence and AI output. They need interactive filters but must not become an injection path into the authenticated application.

**Decision:** Render reports server-side from `findings.json` and `context.json`. Escape all finding content. Serve the report with a restrictive CSP and from the authenticated application origin. Frame it with a sandboxed iframe using `allow-scripts` and `allow-same-origin` so the report's own filter script can run. Do not load external assets.

**Consequences:** Reports work without a second origin. The report HTML is trusted generated output; any future change that allows raw HTML or unescaped source into the template would weaken the same-origin boundary. Keep the report CSP and escaping under review.

## ADR-014: High API rate limit with auth and health exemptions

**Context:** Live device/MITM polling and normal review polling could exceed a low API limit. When `/api/auth/me` returned `429`, the UI treated it as a logout.

**Decision:** Use a 1,200-request-per-minute API limit. Exempt `/api/health`, `/api/auth/me`, `/api/auth/status`, and `/api/branding`. Retry auth checks on `429` instead of clearing the session. Return an empty `200` log when a MITM capture or device lease is not available.

**Consequences:** The UI remains stable under polling. Rate limiting still protects the API from accidental or abusive request volume. These endpoints are not a security boundary; authentication and authorization remain separate.

## ADR-015: APK decoding is on-demand, cached, and serialized

**Context:** The APK explorer needs Java and Smali views. jadx and apktool can take many minutes on large split packages, the API and worker can both request a decode, and a crash can leave a partial tree that makes the UI look stuck.

**Decision:** Run jadx and apktool on demand inside the server image. Decode into a private temporary directory and publish with an atomic rename. Use a cross-process lock and heartbeat so the API and worker do not run duplicate decoders. Clean stale temp trees when the heartbeat expires. Return progress while decoding. Cache the completed tree and serve Smali as the faster fallback while Java is still running.

**Consequences:** The API never serves a half-written tree. Duplicate jadx runs and memory pressure are avoided. A large APK can still take a long time; the UI shows progress rather than pretending the decode is instantaneous. Decoded output is disposable and can be regenerated.

## ADR-016: Dynamic verification is finding-driven and read-only by default

**Context:** Dynamic verification can send HTTP requests, drive a browser, probe SSRF, or run adb commands. It must not become an unrestricted scanner or mutate a target without explicit consent.

**Decision:** Verification is driven by findings and their proof-of-concept data, not by a free-form target scanner. Every run requires an authorized target. Read-only probes are the default. State-changing Android or HTTP probes require explicit approval. SSRF, browser, HTTP, and adb lanes are separated. Every result is recorded as confirmed, not reproduced, inconclusive, skipped, or failed.

**Consequences:** Operators cannot accidentally turn a review into an unrestricted attack run. Findings without executable evidence are skipped with a reason. State-changing testing is possible but deliberate and audited. Verification is not a substitute for a full dynamic assessment.

## ADR-017: Agent exploration is budgeted, compacted, and prioritized

**Context:** Deep mode on a large repository can spend millions of tokens re-sending an ever-growing tool history. One observed run reached 3.1M tokens after 105 tool calls and built a 532 KB finalization context. That is expensive, slow, and pushes the agent into forced finalization instead of a clean stop.

**Decision:** Treat AI exploration as a bounded resource:

- The prompt tells the agent that deterministic checks already inventory every file and that it should prioritize high-risk files instead of trying to read the entire repository.
- The agent compacts older tool results when the conversation exceeds `AGENT_CONTEXT_BYTES` (default 200,000 bytes), keeping recent results and a compact activity index.
- The agent stops exploring at 90% of `AGENT_MAX_TOKENS` and requests final findings, rather than making another full request and overshooting.
- Finalization also compacts the context before the final model call.
- `AGENT_MAX_TOKENS`, `AGENT_MAX_STEPS`, `AGENT_CONTEXT_BYTES`, and `AGENT_TOOL_OUTPUT_BYTES` remain operator-tunable.

**Consequences:** Deep runs use less context per call, cost less, and finalize faster. The agent may read fewer files than an exhaustive crawl; deterministic coverage remains complete over eligible files, and the report shows both coverage numbers. Raising the budget increases exploration but also cost and latency.

## ADR-018: Scan exclusions are generated/dependency-only

**Context:** Directory-name exclusions such as `review-kit`, `data`, and `certs` were skipping application source in real repositories. That made coverage reports look complete while whole source trees were never read.

**Decision:** Exclude only VCS metadata, dependency installs, build output, caches, review evidence, and generated decompilation. Do not exclude application directories by name. Sensitive files inside included directories are handled by the secret lane and replaced with stubs for AI/opengrep. The report lists every skipped file and reason.

**Consequences:** `review-kit`, `data`, and `certs` are now visible to deterministic and AI lanes where applicable. Large or binary files are still skipped with explicit reasons. Coverage claims now match what was actually traversed.

## ADR-019: Direct-agent AI coverage is measured

**Context:** OpenCode runs reported AI file coverage, but direct-provider agent runs did not. A review could claim a full AI pass without showing which files the agent actually read.

**Decision:** Track `read_file` tool calls in the direct agent, compute coverage against the reviewable-file list, and report it alongside deterministic coverage.

**Consequences:** Deep and Thorough agent runs now show AI files/lines covered. The number is bounded by the agent's step/token/time budget and is not a semantic guarantee.

## ADR-020: Known false positives are triaged explicitly

**Context:** Generic opengrep rules flagged loop indexes, escaped internal regexes, error metadata, and constrained file paths as vulnerabilities. Leaving them as confirmed findings reduced trust in the report.

**Decision:** Maintain an explicit false-positive triage list for known rule/path/excerpt combinations. Mark those findings as dismissed with a reason instead of counting them as active. New suppressions require a concrete explanation.

**Consequences:** Reports distinguish active findings from dismissed false positives. The triage list must be reviewed when rules or code change.

## ADR-021: Android Vault capture covers runtime and app-private storage

**Context:** Android runs initially vaulted only shared preferences and a few runtime hooks. App-private files, external storage, keyed shared-preferences observations, and captured flags were left only in the report or logs, so the Vault looked incomplete even after a successful scan.

**Decision:** The dynamic storage module reads app-private `files` and `no_backup` content alongside shared preferences, SQLite databases, and app-specific external storage. Static APK reviews also scan decoded `res/values/*.xml` and assets for credentials with their source line. The Vault extractor accepts keyed `java.sharedPreferences` observations even when the hook does not set a generic `sensitive` flag, captures challenge flags with their source path, and deduplicates by value fingerprint. External-storage file discovery avoids the previous `find` grouping error.

**Consequences:** A successful run vaults credentials from files, databases, preferences, external storage, runtime hooks, and network headers/URLs. Large or binary outputs are bounded by the module output limits; only keyed values, flags, and detector hits are stored, not entire files.

## ADR-022: AI review traces function-level data flow

**Context:** AI findings were often limited to dangerous API strings and infrastructure defaults. Logic flaws such as missing ownership checks, mass assignment, race windows, and allowlist bypasses were missed even when the code clearly contained them.

**Decision:** The source-review prompt requires a function-level pass for every route, handler, middleware, public function, and state-changing operation: input source -> validation -> authentication -> authorization/ownership -> sink or state change -> effect. Values must be traced across helper functions, modules, and async boundaries. Missing or incorrect checks are reportable even when no dangerous API name appears. Findings must describe the full exploit path, not a grep hit. The optional `test:ai-detection` regression test runs a real model against a generated fixture with these logic flaws and fails if too many are missed.

**Consequences:** Reviews spend more reasoning on application behavior and business rules. The regression test is opt-in because it calls a paid model; normal test runs skip it.

## ADR-023: Hardening defaults preserve the operator workflow

**Context:** Several security findings would reduce capabilities that the operator relies on: free-form runner commands, per-scan allowed hosts, permissive TLS for self-signed targets, and the Docker socket. Removing them outright would break existing workflows.

**Decision:** Keep the current behavior as the default and expose stricter behavior behind explicit settings: `ANDROID_ALLOW_UNRESTRICTED_EXEC`, `WEB_SCAN_ALLOW_CLIENT_HOSTS`, `DYNAMIC_VERIFY_INSECURE_TLS`, `WEB_SCAN_INSECURE_TLS`, `VAULT_ALLOW_LEGACY_KEY`, `SETUP_TOKEN`, `PLAYGROUND_PER_USER_QUOTA`, and `TRUST_PROXY`. Accepted risks are logged and audited instead of silently blocked. Non-breaking changes such as false-positive triage, duplicate merging, failed-login audit events, and report visibility are applied directly.

**Consequences:** Existing deployments keep their efficiency and effectiveness after an upgrade. Operators can opt into stricter isolation when they need it. The accepted risks remain visible in logs, audit events, and the documentation.

## ADR-024: The static lane is multi-engine and route-aware

**Context:** Relying on a single SAST engine made coverage dependent on that engine's parser and data model. Generic rules miss app-level middleware, and CodeQL did not model the router-factory mount, producing false missing-rate-limiting alerts.

**Decision:** Treat opengrep as a supporting engine. The static lane also includes the first-party deterministic catalog, a route/middleware graph that follows app → router → route chains across files, a static web-defense inventory, and the APK/iOS package analyzers. The route graph credits authentication, rate limiting, CSRF, and validation that are mounted outside the route file.

**Consequences:** Coverage is broader and less dependent on one engine. The route graph is heuristic and must remain conservative; its output is `needs_validation` evidence unless independently confirmed. A clean opengrep result is not a clean review.

## ADR-025: Application defenses are inventory, not vulnerabilities

**Context:** MobSF/APKiD-style packers, anti-debug, anti-VM, root detection, obfuscation, WAFs, CDNs, bot management, and rate limiting are analysis-resistance controls. Reporting them as findings inflates severity and misleads users.

**Decision:** Record defenses in a dedicated inventory and report section. APK and iOS defenses include packer, anti-debug, anti-VM, root/jailbreak, pinning, Frida/Cycript, tamper, compiler, and obfuscation signals. Web defenses include static WAF/CDN/bot/rate-limit/header configuration and dynamic WAF/CDN/bot/rate-limit/header observations. Defense presence is also recorded as a report strength.

**Consequences:** Users can see what may block or alter testing without receiving false vulnerabilities. A blocked dynamic probe means the class was **not tested**, not that the application is safe. Signature matching is heuristic.

## ADR-026: iOS is static-only until a runner exists

**Context:** Android has an emulator/device runner, but there is no supported iOS emulator or device execution environment in this deployment. Pretending to dynamically test iOS would produce fabricated results.

**Decision:** Ship iOS as a static package/source lane only. Parse IPA/APP and Xcode/CocoaPods/SPM source trees, produce evidence-backed findings, map to the current iOS MASTG catalog, expose a read-only iOS explorer, and mark runtime-only tests as **Not available - no iOS runner**. iOS PoCs are manual-only and are not executed by the verifier.

**Consequences:** iOS parity is strong for static coverage but explicitly incomplete for runtime behavior. App Store/FairPlay-encrypted binaries, stripped symbols, and non-verifiable Apple code-signing trust are documented limitations rather than false findings.

## ADR-027: Dynamic runs are archived before replacement

**Context:** A new dynamic verification, Android scan, or web scan overwrote the previous result. Operators lost useful evidence and could not compare a failed re-run with the run that previously succeeded.

**Decision:** Archive terminal dynamic/Android/web runs to a per-review `run-history` directory before a new run replaces them. Keep a compact index (up to 30 entries) in the review record and load full payloads lazily. Allow view, single removal, and clear with manage rights and audit events.

**Consequences:** Previous runs remain available without making review polling expensive. Archived payloads consume review-data storage and expire with the review. The index is metadata only; deleting a snapshot removes its payload.

## Related pages

- [[Architecture]]
- [[Security Model]]
- [[Configuration]]
- [[Static Review]]
- [[Dynamic Android Scanning]]
- [[Dynamic Web Scanning]]
- [[iOS Review]]
- [[Development]]
