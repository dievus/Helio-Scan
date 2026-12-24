# Architecture

HelioScan is a Docker Compose application with a small control plane, a review worker, PostgreSQL, and dedicated runners for Android, browser automation, and web application testing.

Durable architectural decisions are recorded in [[Architecture Decisions]]. That page explains why the system is shaped this way, not just what runs where.

## Service diagram

```mermaid
flowchart LR
  U[Browser] -->|HTTPS 8443| W[web / nginx]
  W -->|/api| A[api / Express]
  A --> DB[(postgres)]
  A --> WK[worker]
  WK -->|docker run| SC[review scan container]
  A --> AR[android-runner]
  A --> BR[browser-runner]
  A --> WR[web-runner]
  SC --> PG[route graph · web defenses · APK · iOS]
```

## Services

| Service | Purpose |
|---|---|
| `web` | Nginx frontend, API proxy, and report serving on `https://127.0.0.1:8443` |
| `api` | Authentication, uploads, projects, reports, Playground control, runner orchestration, and the JSON API |
| `worker` | Review queue, extraction, static source analysis, route/middleware graph, web-defense inventory, APK/iOS package analysis, OpenCode/AI review, enrichment, validation, and report generation |
| `postgres` | Control plane, users, projects, reviews, settings, audit records, and vault entries |
| `android-runner` | Shared Android emulator/device API for review scans |
| `browser-runner` | Chromium for browser-based dynamic verification |
| `web-runner` | Playwright, ffuf, and nuclei for dynamic web scanning |

The `android-runner`, `browser-runner`, and `web-runner` are separate services so a review cannot directly drive the host or another runner's browser/emulator.

Reports are served from the same authenticated origin as the application. There is no second report origin or `:8444` service. See [[Architecture Decisions]] (ADR-002).

## Static review data flow

1. The API stores the upload under `review_data/reviews/<review-id>/`.
2. The worker queues the review and creates an isolated scan container from `helio-scan-server:local`.
3. The scan container extracts the upload into `review_workspaces/<review-id>/`.
4. Static collectors detect the stack, inventory dependencies, run syntax checks, scan for secrets and dangerous patterns, build the route/middleware graph, inventory static web defenses, and run opengrep. APK and iOS packages are analyzed by their dedicated package analyzers.
5. The AI review runs against a redacted workspace when OpenCode or another provider is configured.
6. Findings are validated against real paths and line ranges, enriched with remediation/PoC data, and written to `findings.json` and `context.json`.
7. The HTML report, JSON, SARIF, patches, and PoC pack are generated in the review directory.

## iOS data flow

1. The IPA/APP is uploaded and detected before source extraction, like an APK.
2. The worker runs `ios-analyze.py` against the original package. It parses Info.plist, provisioning profiles, entitlements, frameworks, extensions, privacy manifests, and Mach-O binaries.
3. The API exposes the read-only iOS summary and package tree. The UI shows an **iOS explorer** tab.
4. Findings, strengths, limitations, coverage, and iOS MASTG mapping are written to the report.
5. There is no iOS emulator/device runner. Dynamic iOS tabs and runtime tests are not created.

## Android data flow

1. The APK/AAB/APKS/XAPK is uploaded and statically analyzed.
2. The Android review tab shows manifest posture, components, permissions, signing, DEX strings, cleartext endpoints, and native inventory.
3. The APK explorer decodes the manifest, container files, Java (jadx), and Smali (apktool) on demand.
4. For dynamic testing, the API leases the shared `android-runner` device to the review.
5. The runner starts the emulator, installs the APK, and exposes controlled adb, Frida, proxy, CA, component, and module endpoints.
6. Playground sessions use separate per-session containers with scoped data mounts.

### Android emulator architecture

An **AVD** is not a Docker container. It is the Android Emulator's virtual-device definition and disk state:

```text
~/.android/avd/review_api_34.avd/
  config.ini
  userdata-qemu.img
  snapshots/
```

The Android environment is a **Linux Docker container running the official Android Emulator**:

```text
Docker container (Linux)
  └─ emulator / qemu-system-x86_64
       └─ Android system image
            └─ AVD: userdata, installed apps, snapshots
```

The container provides the Android SDK, emulator, adb, Frida, and analysis tools. `/dev/kvm` is passed through for acceleration. The Android OS runs inside QEMU, not as the container's root filesystem. This is not Anbox, Waydroid, or an Android userspace container.

There are two layouts:

| Layout | Runtime | AVD storage |
|---|---|---|
| Review scanning | Shared `android-runner` service, one leased emulator at a time | Shared `android_avd` volume |
| Playground | One Docker container per session | One `helio-scan-playground-<id>-avd` volume per session |

Snapshots are **AVD snapshots**, not Docker image commits. They capture emulator RAM and disk state and live under the AVD's `snapshots/` directory. The runner uses a golden quickboot snapshot when one exists and falls back to a cold boot otherwise. `ANDROID_SNAPSHOT_ENABLED` defaults to true; API 24 and 26 are excluded because emulator 33.1.24 crashes when restoring their snapshots. Playground does not expose manual snapshot/restore controls; see [[Architecture Decisions]] (ADR-005).

## Web scanning data flow

1. The API builds a plan from the selected modules, target, authentication, allowlist, and state-changing permission.
2. The web-runner executes the modules against the authorized target using Playwright, ffuf, and nuclei.
3. Findings are merged into `findings.json` with `source: "web_scan"` and WSTG/OWASP mappings.
4. The report is re-rendered with a dynamic web scanning section and coverage tables.
5. Multiple reviews can run web scans concurrently; each run has its own runner ID and cancellation handle.

## Run history data flow

1. Before a new dynamic verification, Android scan, or web scan replaces the previous result, the API archives the terminal run under the review directory.
2. The review record keeps only a compact index with type, target, status, timestamps, counts, and size; the full run payload stays on disk.
3. The **Run history** tab reads the index and lazily loads one archived payload when requested.
4. Up to 30 snapshots are retained per review. Removing a snapshot or clearing history deletes the archived payload and is audited.

## AI and coverage boundaries

- The AI reads only a redacted AI workspace. Sensitive files are metadata stubs; binaries and oversized files are stubbed; detected credentials are placeholders.
- Shell, network, edit, subagent, skill, and external-directory tools are denied to the AI.
- Sensitive files are scanned in memory during upload handling and are never copied into the workspace.
- Deterministic coverage is exhaustive over eligible source, configuration, CI, and infrastructure files. The report lists skipped files and reasons.
- AI coverage is bounded by time, steps, tokens, and model context. The report shows deterministic and AI coverage separately.

See [[Architecture Decisions]] (ADR-007, ADR-008, ADR-009, and ADR-017).

## Networks

| Network | Members |
|---|---|
| `default` | web, api, worker, postgres, runners |
| `playground` | Playground device containers |

The web UI binds to `127.0.0.1` by default. LAN access is opt-in through `WEB_BIND_ADDRESS` and `PUBLIC_BASE_URL`.

## Volumes

| Volume | Purpose |
|---|---|
| `review_data` | Uploads, findings, reports, Playground data, screenshots |
| `review_workspaces` | Extracted source, AI workspaces, decoded APK output |
| `postgres_data` | Database |
| `android_avd` | Emulator AVD state, installed apps, and snapshots |
| `opencode_*` | OpenCode configuration, state, and cache |

## Security boundaries

- The web UI and API are loopback-only.
- Runners are separate services with token authentication.
- Playground containers use per-session data mounts.
- Scan containers run with `CapDrop: ALL`, `no-new-privileges`, a read-only root filesystem, and resource limits.
- The API and worker need the Docker socket to create scan/Playground containers. This is a privileged capability; see [[Security Model]].
- Runner terminals are operator-controlled. HelioScan is intended for authorized, local testing.

## Related pages

- [[Architecture Decisions]]
- [[Configuration]]
- [[Security Model]]
- [[Troubleshooting]]
