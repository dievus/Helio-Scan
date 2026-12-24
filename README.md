<p align="center">
  <img src="docs/branding/logo.png" alt="HelioScan" width="180">
</p>

<h1 align="center">HelioScan</h1>

<p align="center">
  <strong>AI-Empowered Mobile Analysis</strong>
</p>

<p align="center">
  <a href="https://github.com/dievus/Helio-Scan"><img alt="GitHub: dievus/Helio-Scan" src="https://img.shields.io/badge/GitHub-dievus%2FHelio--Scan-181717?style=for-the-badge&logo=github&logoColor=white"></a>
  <img alt="Version 1.0.0" src="https://img.shields.io/badge/version-1.0.0-0b6bcb?style=for-the-badge">
  <img alt="Node.js 22" src="https://img.shields.io/badge/node-22.x-339933?style=for-the-badge&logo=nodedotjs&logoColor=white">
  <img alt="Docker Compose" src="https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white">
  <img alt="Windows, macOS, Linux" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-4B5563?style=for-the-badge">
  <img alt="Authorized testing only" src="https://img.shields.io/badge/use-authorized%20testing-B42318?style=for-the-badge">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security">Security</a>
</p>

****** **PLEASE MAKE SURE TO LEAVE AN ISSUE ABOVE IF YOU IDENTIFY ANY FALSE POSITIVES SO THAT I CAN REVIEW AND REMEDIATE, IF NECESSARY** ******

HelioScan is a mobile security review application for Android and iOS. It performs mobile source and package review, runs Android apps in a local emulator with Frida and device tooling, and can scan the mobile backend, API, and WebView surfaces with the authenticated mobile session.

Everything runs on your machine with Docker. There is no hosted service, no telemetry, and no external account required.

> [!IMPORTANT]
> HelioScan is for authorized security testing only. Only assess systems you own or have explicit written permission to test.

<!-- Dynamic GitHub badges and activity cards are intentionally commented out while the repository is private. Uncomment after making it public.
<p align="center">
  <img alt="CI" src="https://github.com/dievus/Helio-Scan/actions/workflows/ci.yml/badge.svg?branch=main">
  <img alt="Stars" src="https://img.shields.io/github/stars/dievus/Helio-Scan?style=for-the-badge&logo=github">
  <img alt="Issues" src="https://img.shields.io/github/issues/dievus/Helio-Scan?style=for-the-badge">
  <img alt="Last commit" src="https://img.shields.io/github/last-commit/dievus/Helio-Scan?style=for-the-badge">
</p>
-->

## Screenshots

<table>
  <tr>
    <td width="50%"><a href="docs/screenshots/dashboard.png"><img src="docs/screenshots/dashboard.png" alt="Review operations"></a></td>
    <td width="50%"><a href="docs/screenshots/discovery-live-log.png"><img src="docs/screenshots/discovery-live-log.png" alt="Discovery and live log"></a></td>
  </tr>
  <tr>
    <td><sub><b>Review operations</b> — Projects, live scans, findings, worker capacity, runners, and recent projects.</sub></td>
    <td><sub><b>Discovery and live log</b> — Stack, source, APK posture, defenses, and live analyst log output.</sub></td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/screenshots/finding-triage.png"><img src="docs/screenshots/finding-triage.png" alt="Finding triage"></a></td>
    <td width="50%"><a href="docs/screenshots/request-map.png"><img src="docs/screenshots/request-map.png" alt="Request map"></a></td>
  </tr>
  <tr>
    <td><sub><b>Finding triage</b> — Severity filters, claim validation, evidence excerpts, and remediation.</sub></td>
    <td><sub><b>Request map</b> — Components, parameters, sinks, and destinations traced through the app.</sub></td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/screenshots/finding-detail-evidence.png"><img src="docs/screenshots/finding-detail-evidence.png" alt="Finding detail"></a></td>
    <td width="50%"><a href="docs/screenshots/findings-library-overview.png"><img src="docs/screenshots/findings-library-overview.png" alt="Findings library overview"></a></td>
  </tr>
  <tr>
    <td><sub><b>Finding detail</b> — Artifact-backed evidence with claim validation and a concrete recommendation.</sub></td>
    <td><sub><b>Findings library overview</b> — Issue classes, validation rates, and OWASP Mobile Top 10 coverage.</sub></td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/screenshots/findings-library-classes.png"><img src="docs/screenshots/findings-library-classes.png" alt="Findings library classes"></a></td>
    <td width="50%"><a href="docs/screenshots/android-start-assessment.png"><img src="docs/screenshots/android-start-assessment.png" alt="Android assessment setup"></a></td>
  </tr>
  <tr>
    <td><sub><b>Findings library classes</b> — Learned issue classes with severity, review counts, status, and last seen.</sub></td>
    <td><sub><b>Android assessment setup</b> — Emulator, Play Store, external device, credentials, and opt-in deep UI discovery.</sub></td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/screenshots/infrastructure-runners.png"><img src="docs/screenshots/infrastructure-runners.png" alt="Infrastructure runners"></a></td>
    <td width="50%"><a href="docs/screenshots/android-emulator-console.png"><img src="docs/screenshots/android-emulator-console.png" alt="Android emulator console"></a></td>
  </tr>
  <tr>
    <td><sub><b>Infrastructure runners</b> — Android, browser, web, runner pool, external devices, and Playground devices.</sub></td>
    <td><sub><b>Android emulator console</b> — Live device screen, controls, ADB/Frida console, and review activity.</sub></td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/screenshots/runtime-defense-bypass.png"><img src="docs/screenshots/runtime-defense-bypass.png" alt="Runtime defense bypass"></a></td>
    <td width="50%"></td>
  </tr>
  <tr>
    <td><sub><b>Runtime defense bypass</b> — Root/emulator detection hooks, runtime evidence, and impact classification.</sub></td>
    <td></td>
  </tr>
</table>

## Contents

- [Screenshots](#screenshots)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [First run](#first-run)
- [Users](#users)
- [AI review](#ai-review)
- [At a glance](#at-a-glance)
- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Services](#services)
- [Data and backups](#data-and-backups)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [Built with](#built-with)
- [Security](#security)
- [License](#license)

## Requirements

- Docker Desktop on Windows with the WSL2 backend, or Docker Engine on Linux.
- 16 GB of RAM recommended. Source-only, iOS, and web reviews can run on 8 GB with lower concurrency.
- No GPU is required. Android emulation uses software rendering; AI is optional and deterministic review works without a provider.
- Docker access to `/dev/kvm` is required for Android emulation. Without it, set `HELIOSCAN_SKIP_ANDROID=1` to run the core source/web stack only.
- On Windows, use the Docker Desktop WSL2 backend with nested virtualization enabled. Verify with: `docker run --rm --device /dev/kvm busybox:1.36 true`.
- Optional AI: configure OpenCode, xAI, OpenAI, or local Ollama in Settings after first launch. Deterministic review works without any provider.

## Quick start

### Windows

```powershell
cd C:\path\to\helio-scan
.\start.ps1
```

If PowerShell blocks the script:

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

### macOS / Linux

```bash
cd /path/to/helio-scan
chmod +x start.sh stop.sh
./start.sh
```

The start script:

1. Checks that Docker is installed and running.
2. Creates `.env` with generated database, runner, and vault secrets.
3. Generates a self-signed TLS certificate in `certs/` if one is missing.
4. Creates a placeholder `opencode-auth.json` if one is missing.
5. Builds and starts the full stack.
6. Waits for the API health check.
7. Opens `https://127.0.0.1:18443`.

The certificate is self-signed, so the browser shows a warning the first time. Accept it once for `https://127.0.0.1:18443`.

The first build can take several minutes. Later starts are faster.

Stop the stack:

```powershell
.\stop.ps1
```

```bash
./stop.sh
```

## First run

The first visit shows the setup screen:

- Workspace name
- Administrator name
- Email
- Password and confirmation
- Authorized-use notice

The first account becomes the administrator. The setup endpoint is permanently disabled after that; it cannot be run again.

After setup you are signed in automatically.

## Users

Administrators manage accounts from **Admin**:

- Create users with a temporary password.
- Change a user between `member` and `administrator`.
- Disable or enable an account.
- Reset a password.
- Delete an account.

The last active administrator cannot be disabled or deleted. Users who own projects must have those projects removed or reassigned before deletion.

There are no plans, billing, enterprise tiers, organizations, invitations, or self-signup. HelioScan uses a single workspace.

## AI review

Deterministic review works immediately with no provider configured. AI-assisted review can use OpenCode, xAI, OpenAI, or local Ollama; if the configured provider is unavailable, deterministic review still runs. Configure one of:

- **OpenCode**: export credentials on a machine where OpenCode is signed in and place them in `opencode-auth.json` at the repository root, then restart the worker:

  ```bash
  opencode auth export > opencode-auth.json
  docker compose up -d --force-recreate worker
  ```

- **xAI, OpenAI, or Ollama**: configure the provider and key in **Settings**.

The app can also run in deterministic-only mode from Settings.

By default, the AI never receives sensitive-file contents. `.env`, private keys, keystores, databases, logs, and similar artifacts are replaced with metadata stubs. The AI workspace is built from redacted text, shell/network/edit tools are denied, and detected credentials are replaced with placeholders. Secret detection is pattern-based, so an unknown secret format can still require deterministic-only mode if you need a hard guarantee.

A project owner or administrator can opt in per project under **Project details → Allow AI to use credentials and see secrets** (off by default). When enabled, AI review, enrichment, and attack-path planning receive raw secrets from that review and its review-scoped credentials, including stored Android test accounts. A remote AI provider receives those values; local Ollama keeps them on the local host. Findings, reports, logs, run history, and stored PoCs remain redacted, Vault encryption and reveal permissions are unchanged, and platform API keys or other reviews' credentials are never exposed. Attack-path generation and dynamic verification resolve credential markers only for the authorized target.

The agent compacts older tool results when its context grows past `AGENT_CONTEXT_BYTES` and stops exploring at 90% of `AGENT_MAX_TOKENS`, then requests final findings. Deep mode raises the token and step budgets, but deterministic coverage remains independent of the AI budget.

## At a glance

| Capability | What you get |
|---|---|
| **Static review** | A multi-engine lane: stack detection, dependency audits, syntax checks, secret scanning, first-party route/middleware and web-defense graphs, an interactive request map tracing routes, parameters, headers, cookies, and sinks, opengrep support, and evidence validation against real paths and line ranges. |
| **Android static** | Manifest posture, exported components, permissions, signing, DEX strings, cleartext endpoints, native inventory, framework/runtime profiling, application defenses, and an APK explorer for the decoded manifest, resources, container files, Java, and Smali. |
| **Android dynamic** | On-demand emulator runner, adb/Frida, proxy and CA setup, component fuzzing, SSL unpinning, root/emulator/debugger bypass, custom Frida payload upload and script chaining, recon shortcuts, one-shot modules, and a persisted activity log. |
| **iOS static** | IPA/APP Info.plist, ATS, URL schemes, entitlements, provisioning profiles, app groups, keychain groups, associated domains, Mach-O hardening, frameworks, app extensions, privacy manifests, embedded strings, secrets, and application defenses. No iOS dynamic runner yet. |
| **AI review** | OpenCode or a bring-your-own provider, with a deterministic-only mode when you do not want a model in the loop. |
| **Reports** | HTML report, JSON findings, SARIF, ZIP bundle, triage, false-positive tracking, remediation/PoC support, and run history for archived dynamic/Android/web runs. |
| **Local-first** | Loopback-only web origin, isolated workspaces, no hosted service, and no telemetry. |

## What it does

### Static review

- Detects the stack and inventories dependencies.
- Runs read-only dependency and syntax checks.
- Scans for secrets, unsafe configuration, and dangerous patterns.
- Scans sensitive files (`.env`, private keys, keystores, databases, and logs) in memory before they are discarded, plus all extracted text, documentation, lockfiles, printable strings in binary artifacts, and decoded APK resources (`res/values`, assets). Raw values are redacted and stored in the Vault.
- Reconstructs the application's route and middleware graph, including app-level and router-level auth, rate limiting, CSRF, and validation, so a control is credited even when it is mounted outside the route file.
- Inventories static web defenses: WAFs, CDNs, bot management, rate limiting, and security-header middleware. This is coverage evidence, not a vulnerability.
- Runs opengrep rules for supported languages as one engine alongside the first-party deterministic and route analyses.
- Reads every eligible source, configuration, CI, and infrastructure file without a fixed file-count cap. Application directories such as `review-kit`, `data`, and `certs` are included; only dependency/build/cache/generated directories are excluded. Files that are skipped (dependency/build directories, binaries, generated lockfiles, or files larger than 25 MB) are listed with reasons in the report's **Scan coverage** section.
- Deep mode targets every reviewable file with the AI agent. The report shows exact AI coverage; deterministic checks run independently of the agent budget.
- Validates every finding against real paths and line ranges.
- Produces a structured HTML report, JSON, SARIF, and a ZIP bundle.

### iOS package assessment

- IPA and zipped APP bundles, plus iOS source trees with Xcode projects, CocoaPods, Swift Package Manager, and Objective-C or Swift sources.
- Info.plist posture: ATS, URL schemes, universal links, document types, file sharing, open-in-place, background modes, privacy usage strings, and app query schemes.
- Provisioning profile and entitlements: profile type, expiration, get-task-allow, bundle/profile consistency, app groups, keychain groups, associated domains, push environment, and iCloud/network-extension entitlements.
- Mach-O hardening when `lief` is available: architecture, PIE, stack canary, ARC, code signature, FairPlay encryption, rpaths, libraries, SDK, and platform.
- Frameworks, app extensions, PrivacyInfo.xcprivacy, third-party SDKs, weak crypto, keychain accessibility, file protection, pasteboard, logging, WebView bridges, HTTP/loopback endpoints, and embedded secrets.
- Managed .NET/MAUI assemblies (`.dll`/`.exe`): printable UTF-8 and UTF-16 strings are scanned for credentials, JWTs, private keys, endpoints, weak crypto, logging APIs, and configuration identifiers such as client IDs, tenant IDs, resource IDs, and cloud endpoints. Configuration identifiers become medium findings; credential matches remain high severity.
- Application-defense inventory: jailbreak, anti-debug, anti-simulator, anti-tamper, Frida/Cycript, certificate pinning, obfuscation, and packers. Defenses are reported as positive controls, not findings.
- iOS explorer for package files, Info.plist posture, entitlements, frameworks, binary metadata, and managed assemblies with redacted configuration values.
- iOS MASTG/MASVS mapping. Runtime-only tests are marked **Not available - no iOS runner**. Findings use manual macOS/static PoCs rather than pretending to execute on a device.
- Clear limitations: code-signing presence is checked but Apple trust is not cryptographically verified; FairPlay-encrypted App Store binaries limit Mach-O string coverage; managed assemblies are scanned as string and metadata evidence rather than decompiled IL; binary-string findings are heuristic.

Demo fixtures live in [`demo/ios`](demo/ios) and include a vulnerable IPA, a hardened IPA, and an iOS source tree. See the [iOS Review](https://github.com/dievus/Helio-Scan/wiki/iOS-Review) wiki page for the full coverage matrix and test workflow.

### Android package assessment

- APK, AAB, APKS, and XAPK support.
- Manifest posture, exported components, permissions, signing certificates, DEX strings, cleartext endpoints, and native-library inventory.
- Framework and runtime profile with evidence: Flutter, React Native/Expo, Cordova/Capacitor, Xamarin/.NET MAUI, Unity/Unreal/Godot/Cocos, Compose/Kotlin, hybrid WebViews, TWA, native/JNI, split packages, packers, and obfuscation.
- Static and dynamic focus for the detected runtime, so Java-only hooks are not used against Dart, JavaScript, or managed code.
- Application-defense inventory: packers (DexGuard, Bangcle, Qihoo, Tencent, Alibaba, Ijiami, Legu, Baidu, APKProtect, UPX), anti-debug, anti-VM, root detection, certificate pinning, native defenses, compilers (R8/D8/Kotlin/Flutter/React Native/Unity), and obfuscation. These are analysis-resistance controls, not vulnerabilities.
- Full JADX Java decompilation runs for every APK scan regardless of speed, feeding deterministic source rules, static analysis, and source-backed AI validation. Upload a genuine ProGuard/R8 (or Tiny/Enigma) mapping when available to restore original names.
- Optional heuristic pseudo-mapping for obfuscated apps without a genuine mapping file is generated on demand from the APK explorer's Pseudo-map tab. Inferred class/method/field names are analyst-only navigation hints; they are never used for findings or validation, never applied to rebuilds, and are not treated as the original mapping.
- Packages are never installed or executed during static assessment.
- An APK explorer exposes the decoded manifest, container files, Java, and Smali views.

The framework profile appears in the review's Discovery card and in the APK explorer. It is a heuristic,
not a verdict: confirm the runtime with two independent markers before you choose hooks or write a
finding. It covers Flutter, React Native, Cordova/Capacitor, Xamarin/.NET MAUI, Unity/Unreal, hybrid
WebViews, split packages, and packed apps.

### Dynamic Android Scanning and Playground

- On-demand local emulator runner.
- Golden AVD quickboot snapshot for API 34 by default, built on demand so review runners boot quickly without prewarming unused API levels.
- On-demand runner by default (`ANDROID_WARM_POOL_SIZE=0`); set a warm slot only on hosts with spare RAM.
- Controlled adb, Frida, proxy, CA, and component testing.
- Opt-in **Deep UI/WebView discovery** for approved test apps: crawls additional screens, packaged routes, internal links, and WebView DOM fields. It is disabled by default so injection probes stay on fields visible on the initial screen.
- PairIP-aware startup handling: when `com/pairip` is detected, the runner prepends `pairipfix.js` to Frida chains for a rooted test emulator, with a Play-enabled device fallback when server-side licensing blocks the build.
- SSL unpinning and root/emulator/debugger bypass scripts.
- Playground with emulator and external-device sessions. External devices come from the configured ADB server and use a tools-only card (no unsupported screen mirroring).
- Burp Suite or custom CA upload for HTTPS interception.
- Component explorer and fuzzer.
- Device terminal with recon shortcuts, a bundled and uploaded Frida script picker, ordered script chains, single-module runs, and a persisted Activity tab.

### Dynamic Android Scanning checks

The Android scanning runner covers the common dynamic analysis workflow. Select the modules in the **Android scanning** tab. Read-only modules run by default; modules that change device or app state require **Allow state-changing tests**. To run one check without starting the full suite, use `/module <id>` in the device terminal.

**Deep UI/WebView discovery is opt-in.** It is off by default: the injection module only probes editable fields already visible on the initial screen and does not crawl additional screens, follow internal links/routes, or attach to the WebView DOM. Enable the checkbox only for an approved test app. When enabled, the runner builds a packaged-asset route/field/link catalog, reads live WebView DOM inputs (including Ionic/Capacitor shadow DOM), follows safe internal links/routes, and feeds discovered fields into DOM-driven probes. See the [Dynamic Android Scanning](https://github.com/dievus/Helio-Scan/wiki/Dynamic-Android-Scanning) wiki page for the full behavior.

**Exported service / Binder findings:** helper APK probes bind to exported services and inspect real Binder replies. Framework exception strings such as `Unknown URI type` or `Bad magic number for Bundle` are rejected-probe evidence, not application data. A standard Android Auto `CarAppService` that merely accepts binding is reported as **Low / access-only** unless a transaction returns real application data; confirmed returned data remains High.

| Check | HelioScan module | What it does | Typical manual command |
|---|---|---|---|
| Enumerating local storage | `storage_deep` | Enumerates app data, shared preferences, SQLite databases, and app-specific external storage; reads plaintext secrets and auth flags | `adb root` then `ls -laR /data/data/<pkg>` |
| Exported activities | `components` | Launches exported activities, services, receivers, and providers; probes common provider collection paths and requires row output before confirming provider exposure | `adb shell am start -n <pkg>/<activity>` |
| Insecure logging | `logging` | Hooks Android/Java logging and flags credentials, tokens, and PINs | `adb logcat` |
| Pending intents | `pending_intents` | Inspects PendingIntent mutability flags and wrapped intents | Frida hook or `adb shell dumpsys activity intents` |
| Exploiting WebViews | `webview` | Hooks JavaScript bridges, file access, debugging, mixed content, and dangerous URL schemes | `adb shell am start -a android.intent.action.VIEW -d <url>` |
| Insecure library load through deep linking | `library_load` | Hooks `System.load`, `Runtime.load`, `DexClassLoader`, and native `dlopen` for writable or external paths | `adb shell am start -a android.intent.action.VIEW -d <deeplink>` |
| Hooking Java methods | `java_hooks` | Hooks authentication, session, token, and preference methods and records values | Frida `Java.use(...)` |
| Altering method values | `method_tamper` | Returns success from client-side auth, PIN, and license checks | Frida hook returning `true` |
| Hooking native methods | `native_hooks` | Hooks `dlopen`, `RegisterNatives`, and native TLS verification | Frida `Interceptor.attach(...)` |
| Bypassing detection mechanisms | `bypass` | Hooks root, emulator, debugger, Frida, Play Integrity, SafetyNet, and tamper checks | Frida `bypass.js` |
| Authentication token manipulation | `auth_token` | Captures tokens from shared preferences, account manager, HTTP headers, and cookies | Read the preference or header, then replay it |
| Intercepting API calls | `network` / `api_calls` | Captures mitmproxy traffic and OkHttp/HttpURLConnection/WebView requests | Burp or mitmproxy with the device proxy |
| IDOR attack | `idor` | Identifies object identifiers in captured API requests and generates replay suggestions | Change the ID in the captured request and replay it |
| SSL/TLS certificate pinning bypass | `ssl_pinning` | Loads Java and native unpinning hooks | `frida -U -f <pkg> -l ssl-unpinning.js -l native-ssl-unpinning.js` |

#### Local storage walkthrough

The deep storage module mirrors the standard Android local-storage lab:

```bash
adb root
adb shell
ls -la /data/data/<package>
ls -la /data/data/<package>/databases
sqlite3 /data/data/<package>/databases/<database>.db
.tables
select * from <table> limit 20;
ls -la /data/data/<package>/shared_prefs
cat /data/data/<package>/shared_prefs/<file>.xml
ls -laR /sdcard/Android/data/<package>
cat /sdcard/Android/data/<package>/files/<file>
```

If the app is not debuggable and the emulator is not rooted, use the Playground terminal with `run-as` or use Frida hooks. The module reports:

- plaintext credentials or tokens in SQLite
- authentication or secret flags in shared preferences
- readable app-specific external storage
- world-readable app data

#### Exported activities and intents

```bash
adb shell dumpsys package <package> | grep -A 5 "android.intent.action.MAIN"
adb shell am start -n <package>/<activity>
adb shell am startservice -n <package>/<service>
adb shell am broadcast -n <package>/<receiver>
adb shell content query --uri content://<authority>/
```

The component module launches exported components and records exit codes and output. Successful launches
become findings when they expose sensitive actions or data. Provider checks probe common collection
paths (`/notes`, `/claims`, `/envelopes`, and similar) instead of stopping at the bare authority; a path
only confirms when the query returns rows.

Provider SQL injection uses static-guided payloads. When the source shows a `LIKE '%...%'` context, the
probe closes the quote first, for example:

```bash
adb shell 'content query --uri "content://com.example.provider/notes" --where "x' UNION SELECT id,owner,title,body FROM notes--"'
```

#### WebView and deep links

```bash
adb shell am start -a android.intent.action.VIEW -d "myapp://path?param=value"
```

The WebView module hooks `loadUrl`, `addJavascriptInterface`, file access, debugging, mixed content, and SSL error handling. Deep links are also probed by the `deep_links` module.

#### Hooking and tampering

The Java, native, and tamper modules use Frida:

- `java_hooks.js` records auth, session, token, and preference methods.
- `method_tamper.js` returns success from client-side checks.
- `native_hooks.js` hooks `dlopen`, `RegisterNatives`, and native TLS verification.
- `bypass.js` covers root, emulator, debugger, Frida, Play Integrity, and SafetyNet checks.

These modules require a rooted emulator or a debuggable build. Method tampering is state-changing and is opt-in.

#### API interception and IDOR

Start the network module or configure the device proxy to Burp/mitmproxy. The `api_calls` module also hooks OkHttp, `HttpURLConnection`, and WebView requests, records method/URL/headers, and flags cleartext traffic. When a URL contains a numeric or UUID object identifier, the `idor` module emits a replay suggestion:

```bash
curl -i '<captured-url-with-modified-id>'   -H 'Authorization: Bearer <token>'
```

Compare the response with the original. A confirmed IDOR returns another user's object; a fixed server returns 403/404.

#### SSL/TLS pinning

The `ssl_pinning` module loads both unpinning scripts. You can also run them manually:

```bash
frida -U -f <package> -l /app/frida/ssl-unpinning.js -l /app/frida/native-ssl-unpinning.js -q
```

Pair this with the **Burp CA** upload and proxy controls in the device window.

#### Device terminal and recon

The device window in a review and in the Playground shares one terminal with **Console** and **Activity** tabs. It runs device commands, host tooling in the runner container, bundled and uploaded Frida scripts, script chains, single Android modules, and recon shortcuts.

Start with `/enumerate` to get the lay of the land without leaving the terminal:

| Command | What it shows |
|---|---|
| `/enumerate` | Device, foreground activity, total/third-party/system counts, third-party packages, and running app processes |
| `/tools` | List adb, aapt, aapt2, apktool, jadx, apkanalyzer, Frida, Objection, mitmproxy, sqlite3, openssl, unzip, curl, strings, and readelf in the runner |
| `/enumerate <package\|name>` | One app: label, version, UID, code and data paths, APKs, flags, install/update times, launcher, PID, and permissions |
| `/apps [filter] [--system]` | Third-party packages, or every package with `--system` |
| `/running` | Running app processes |
| `/foreground` | Current foreground activity |
| `/device` | Build, ABI, security patch, SELinux, and root/Frida posture |
| `/network` | Interfaces, routes, DNS, proxy, listening sockets, and `/etc/hosts` |
| `/components` | Activities, services, receivers, and providers for the selected app |
| `/files [package]` | List `/data/data/<package>` |
| `/labels [query]` | Search app labels; pulls APKs, so it is slower and cached |
| `/use <package>` | Set the default package for `/bypass`, `/frida`, `/chain`, and `/attack unpin` |
| `/payloads` | List built-in and uploaded Frida scripts |
| `/chain <package> <script...> [--secs N]` | Load several scripts in one Frida session, in order |

`/enumerate`, `/apps`, and `/labels` populate the package picker used by Frida scripts.

Run a bundled Frida script without starting a scan:

```bash
/scripts
/bypass com.example.bank 600
/frida ssl-unpinning.js com.example.bank
/stop
/log
```

Upload a custom payload from the **Frida scripts and payloads** panel, then chain it with built-ins:

```bash
/payloads
/chain com.example.bank bypass.js my-hook.js ssl-unpinning.js --secs 600
/log
```

The runner stores uploads under `/data/frida-payloads/<review-id>/` and writes one log per chain. Use the panel's arrow
buttons to set load order; `ssl-unpinning.js` automatically adds its native companion.

Run one Android module or a device action:

```bash
/modules
/module api_calls
/module bypass --state-changing
/module-status
/attack unpin
/attack fuzz activity
/proxy 192.168.1.20:8088
/ca
```

Frida sessions write their logs under `/data/frida-logs`, so they survive a runner restart. The **Activity** tab stores the full command, stdout, stderr, exit code, duration, and timestamp for terminal commands, recon, Frida sessions, modules, and attacks. Records are kept per review or Playground device and can be filtered, searched, downloaded as JSON, or cleared.

#### Interactive project terminal

Every review and every Playground device includes a persistent, per-user PTY shell scoped to that review/device. The shell runs in an isolated per-session container built from the Android runner image, with only the current review or Playground workspace mounted, and provides the full toolchain: `adb`, `aapt`/`aapt2`, `apktool`, `jadx`, `apkanalyzer`, `zipalign`, `apksigner`, `bundletool`, `frida`/`frida-ps`, `objection`, `mitmdump`/`mitmproxy`, `sqlite3`, `openssl`, `unzip`, `curl`, `strings`, and `readelf`.

- The terminal is interactive (ANSI, cursor, prompts, full keyboard input) and reconnects with buffered output after a page reload or WebSocket drop.
- A small up-arrow tab centered at the bottom opens the terminal tray; the arrow turns down to collapse the tray while the shell stays running.
- An ASCII Helio Scan banner is printed inside the terminal when the session starts.
- Device-terminal slash commands work directly from the shell: `/help`, `/tools`, `/enumerate`, `/apps`, `/device`, `/network`, `/module`, `/attack`, `/bypass`, `/chain`, `/permissions`, and the rest of the shortcuts. Type `/help` for the full list.
- Each user gets a separate session and sandbox container keyed by review/Playground device, so multiple operators do not share a PTY and a shell cannot read other reviews or Playground devices.
- Sessions end on idle expiry, API restart, or when the review/Playground device is stopped or deleted.

### Dynamic verification

- HTTP, browser, and SSRF verification.
- XSS, SQL injection, command injection, path traversal, open redirect, NoSQL, JWT, SSTI, and related checks.
- Uses a proof of concept when available; otherwise builds a class-specific probe.

### Dynamic web scanning

- Runs against any authorized HTTP or HTTPS target.
- Modules map to OWASP WSTG and OWASP Top 10:2021: information gathering, configuration, error handling, TLS, authentication, identity management, session management, authorization, input validation, business logic (opt-in), client-side testing, API testing, application defenses, content discovery/DAST, and components.
- Input coverage includes reflected XSS, SQL injection (error, boolean, and time), open redirect, path traversal, command injection, SSTI, SSRF, XXE, NoSQL, LDAP, JNDI, and CRLF probes across query parameters and forms.
- Application-defenses module fingerprints WAFs, CDNs, bot management, rate limiting, and security headers; detects challenge/block pages; and records a blocked probe as **not tested**, not as proof the application is safe.
- Passive checks run by default. Login attempts, SQL-injection login probes, business-logic probes, and rate-limit checks require the explicit **Allow state-changing probes** toggle.
- Authentication supports a bearer token, arbitrary headers, cookies, and JSON or form login credentials.
- Internal and loopback targets are blocked unless the host is listed in **Allowed extra hosts** or `WEB_SCAN_ALLOWED_HOSTS`.
- Uses `ffuf` for content discovery and `nuclei` config-exposure templates for DAST. The runner is a dedicated Compose service, separate from `browser-runner`.
- Findings are merged into the normal Findings tab and the HTML report, with WSTG and OWASP coverage tables and an application-defenses panel. Stale web findings from a previous run are removed when a re-run no longer reproduces them.
- Multiple reviews can run web scans concurrently; each run has its own runner ID and cancellation handle.
- The web runner starts with the stack. Set `WEB_RUNNER_TOKEN` in `.env` (the start scripts generate it). If the upstream Playwright base image is unavailable, set `WEB_RUNNER_BASE=helio-scan-browser-runner:latest`.

### Reusing decompilation and facts

- Every upload is fingerprinted with SHA-256. APK/package uploads hash the primary archive; directory uploads hash the uploaded files and manifest; companion source and mapping files are folded into the composite source fingerprint.
- New reviews record the source hash and compare it with the latest version in the same project, showing whether the uploaded source or only companion/mapping inputs changed.
- When a rescan or new version has the same source SHA-256, the expensive front-end prep is reused: decompiled APK sources/resources, cached APK/iOS facts, package inventory, request map, and web-defense inventory (plus the matching encrypted Vault entries needed by those facts).
- All vulnerability identification runs fresh every time: dependency/application advisories, syntax checks, opengrep SAST, route/middleware checks, malware scan, deterministic rules, AI analysis, enrichment, validation, and rendering. This keeps repeat scans comparable for testing consistency.
- Pass `fresh: true` to the start or rerun request to bypass even the cached decompilation/facts.

### Run history

- Dynamic verification, Android scan, and web scan results are snapshotted before a new run replaces them.
- The review keeps a compact history index (up to 30 runs) with type, target, status, timestamps, module count, finding count, and size.
- Open **Run history** to view an archived result in its original tab, remove one snapshot, or clear all archived runs.
- Archiving and deletion are audited and require manage rights.

### Vault

- Secrets and sensitive files found during review can be stored encrypted at rest.
- Android dynamic scans capture shared preferences, app-private files, SQLite rows, app-specific external storage, keyed runtime observations, network authorization headers/URL secrets, captured flags, and credentials in decoded `res/values` resources.
- iOS static scans capture credential patterns found in Info.plist, entitlements, frameworks, and Mach-O string tables. Raw values are sent through a 0600 side channel and stored encrypted; report evidence keeps only redacted metadata.
- Reveal, download, delete, and clear actions are audited.
- Only administrators and the project owner can reveal values.

## Architecture

```mermaid
flowchart LR
  B["Browser"] --> W["Web / nginx"]
  W --> A["API"]
  A --> D[("PostgreSQL")]
  A --> Q["Review queue / worker"]
  Q --> S["Static analysis"]
  Q --> L["AI review (optional)"]
  Q --> R["Reports"]
  A --> AN["Android runner"]
  A --> BR["Browser runner"]
  A --> WR["Web runner"]
  S -.-> T["deterministic rules · route graph · opengrep · APK · iOS"]
```

Only the web origin is published. It binds to loopback by default; set `WEB_BIND_ADDRESS` to `0.0.0.0` for LAN access. Reviews run in isolated workspaces; the API and worker are the only components with Docker access.

### Android emulator architecture

An **AVD** is not a Docker container. It is the Android Emulator's virtual-device definition and disk state under `~/.android/avd/<name>.avd`, backed by an Android system image.

The Android environment is a Linux Docker container running the official Android Emulator:

```text
Docker container (Linux)
  └─ emulator / qemu-system-x86_64
       └─ Android system image
            └─ AVD: userdata, installed apps, snapshots
```

`/dev/kvm` is passed into the container for acceleration. The Android OS runs inside QEMU, not as the container's root filesystem.

Review scans use the shared `android-runner` service and the shared `android_avd` volume. Emulator Playground sessions create one Docker container and one AVD volume per session; external sessions lease the shared runner and create nothing. Snapshots are AVD snapshots, not Docker image commits; the runner uses a golden quickboot snapshot when present and cold-boots otherwise. Playground does not expose manual snapshot/restore controls.

### Architecture decisions

Durable architectural decisions and their trade-offs are documented in [Architecture Decisions](https://github.com/dievus/Helio-Scan/wiki/Architecture-Decisions).

## Services

| Service | Purpose |
|---|---|
| `web` | Nginx frontend, API proxy, and report serving on `https://127.0.0.1:18443` |
| `api` | Authentication, uploads, projects, reports, and the JSON API |
| `worker` | Review queue, OpenCode, static source analysis, Android/iOS package analysis, web-defense inventory, and report generation |
| `postgres` | Control plane, users, projects, settings, and audit records |
| `android-runner` | Local Android emulator and device API |
| `browser-runner` | Chromium for browser-based verification |
| `web-runner` | Playwright, ffuf, and nuclei for dynamic web scanning |

The app and report ports bind to loopback by default. See LAN access.

## Data and backups

Docker volumes hold:

- PostgreSQL data (`helio-scan_postgres_data`)
- Review data (`helio-scan_review_data`) and workspaces (`helio-scan_review_workspaces`)
- Android AVDs (`helio-scan_android_avd`)
- OpenCode state volumes

Back up PostgreSQL (logical dump):

```bash
./scripts/backup-postgres.sh
```

Back up named volumes (tar archives under `backups/volumes-*`):

```bash
./scripts/backup-volumes.sh
# Windows: .\scripts\backup-volumes.ps1
```

A DB restore without the review/workspace volumes loses reports, uploads, and playground state. Restore SQL with `scripts/restore-postgres.sh`, and restore volume tarballs with `docker run --rm -v VOLUME:/volume -v /path/to/backup:/backup alpine tar -xzf /backup/ARCHIVE.tar.gz -C /volume`.

Reset everything, including users and reviews:

```bash
docker compose down -v
```

That is irreversible.

## Configuration

Copy `.env.example` to `.env` if you want to edit settings manually. The start scripts create it for you.

Common values:

```env
POSTGRES_USER=helioscan
POSTGRES_DB=helioscan
POSTGRES_PASSWORD=change-me
PUBLIC_BASE_URL=https://127.0.0.1:18443
COOKIE_SECURE=true
```

See `.env.example` for upload limits, scan concurrency, Android settings, iOS analyzer tuning, and dynamic verification tuning. The iOS analyzer runs with the API virtualenv by default; override `IOS_PYTHON_BIN` only if you install the analyzer elsewhere. `IOS_TIMEOUT_MS` defaults to 15 minutes.

### LAN access

By default the app binds to `127.0.0.1`. To use HelioScan from other computers on your local network:

```env
PUBLIC_BASE_URL=https://<lan-ip>:18443
PUBLIC_HOST=<lan-ip>
WEB_BIND_ADDRESS=0.0.0.0
```

Regenerate the certificate so it includes the LAN address:

```bash
rm -f certs/server.crt certs/server.key
PUBLIC_HOST=<lan-ip> sh ./scripts/generate-certs.sh
docker compose up -d --force-recreate web api worker
```

Allow inbound TCP 18443 on the host firewall. On Windows, run this in an elevated PowerShell:

```powershell
New-NetFirewallRule -DisplayName "HelioScan LAN" -Direction Inbound -Protocol TCP -LocalPort 18443 -Action Allow
```

Use `https://<lan-ip>:18443` from other computers and accept the self-signed certificate for 18443. For a trusted certificate, use a local CA such as mkcert or replace `certs/server.crt` and `certs/server.key`.

### Web scanning targets

The web scan runs inside the `web-runner` container, not on the host. Loopback addressing is relative to that container:

- `https://127.0.0.1:18443` from the runner points at the runner itself, so HTTP modules fail with `ECONNREFUSED`.
- Use a container-reachable name such as `https://web/` (add `web` to `WEB_SCAN_ALLOWED_HOSTS`) or `https://host.docker.internal:18443`.
- Private, loopback, and internal targets must be listed in `WEB_SCAN_ALLOWED_HOSTS` unless they match `PUBLIC_BASE_URL`.
- Certificate validation is enforced by default. Set `WEB_SCAN_INSECURE_TLS=true` only for an authorized target with a self-signed certificate.
- Scan the application under test, not the HelioScan UI itself. A scan of `https://127.0.0.1:18443` only tests HelioScan.

Dynamic verification accepts local, loopback, and private targets directly. Use an address the verifier container can reach, such as `host.docker.internal`, `http://web/`, or a private IP. PoC requests that point at `localhost`, `127.0.0.1`, or another internal host are retargeted to the approved target origin. Self-signed certificates are accepted by default; set `DYNAMIC_VERIFY_INSECURE_TLS=false` to enforce validation.

## Troubleshooting

### Docker Desktop is using Windows containers

Switch Docker Desktop to Linux containers and restart.

### Port 18443 is in use

Stop the process using 18443, or change `WEB_HTTPS_PORT` in `.env` and restart the `web` service. HelioScan publishes only HTTPS by default; the HTTP listeners stay inside the container.

### Android runner fails to start

The Android runner needs `/dev/kvm`. On Linux, confirm:

```bash
ls -l /dev/kvm
```

On Windows, enable WSL2 and nested virtualization in Docker Desktop. If KVM is unavailable, set `HELIOSCAN_SKIP_ANDROID=1` before running `start.sh`/`start.ps1` to start the core source/web stack without Android. On Linux, KVM comes from the host kernel virtualization modules; installing a package alone is not enough if VT-x/AMD-V or nested virtualization is disabled.

### Branding logo is missing after an upgrade

Hard refresh the page (Ctrl+Shift+R). If the configured branding logo is a large data URL, HelioScan falls back to `/logo.png` and then to brand initials automatically. Check **Settings → Branding** if you want to replace the stored logo with `/logo.png` or another URL.

### AI review fails but deterministic review works

Check OpenCode credentials or the provider key in Settings:

```bash
docker compose exec api opencode auth list
docker compose logs worker --tail=100
```

### The first build is slow

The Android runner image contains the Android SDK, system images, and Frida. It is large. Subsequent starts reuse the image.

The first Android run builds the configured golden quickboot snapshot (`ANDROID_GOLDEN_API_LEVELS`, API 34 by default). Warm runners are disabled by default on the standard 16 GB profile so the emulator starts on demand and does not consume memory while idle. API 24 and 26 are excluded from snapshot loading by default because emulator 33.1.24 crashes when restoring their snapshots; those versions fall back to a cold boot.

## Contributing

Issues and pull requests are welcome.

```bash
cd server && npm test
cd web && npm run build
```

The optional AI detection regression test runs a real OpenCode review against a generated fixture with function-level logic flaws (tenant isolation, mass assignment, TOCTOU, race windows, allowlist bypasses, and business-rule abuse). It is skipped by default because it calls the configured model:

```bash
docker compose exec worker sh -c 'cd /app/server && npm run test:ai-detection'
```

## Built with

`Node.js` · `Docker` · `PostgreSQL` · `OpenCode` · `opengrep` · `jadx` · `apktool` · `LIEF` · `Playwright` · `Android SDK`

## Security

- The app binds to loopback by default; LAN access is opt-in.
- Uploaded source is analyzed in isolated workspaces and is never executed during static review.
- Dynamic verification and Android scanning send traffic only to targets you explicitly configure.
- The API and worker have access to the Docker socket so they can create review and Playground containers. Treat this machine as trusted.
- Only test systems you own or have written permission to test.

### Malware checks

- Uploads are hashed with SHA-256 and scanned locally with ClamAV and bundled YARA rules. Files are never executed.
- VirusTotal is queried by hash only. The file is not uploaded unless `VIRUSTOTAL_UPLOAD=true` is explicitly set.
- Detections appear as `malware` findings and in the report checks table. `MALWARE_SCAN=false` disables the lane.
- ClamAV signatures are downloaded at image build time; if the database is unavailable the scan reports a skipped check instead of failing the review.

### Accepted risks and optional hardening

HelioScan is designed for an operator-controlled, authorized environment. The default configuration preserves the unrestricted workflow:

- `ANDROID_ALLOW_UNRESTRICTED_EXEC=true` keeps free-form runner commands.
- `WEB_SCAN_ALLOW_CLIENT_HOSTS=true` keeps per-scan `allowed_hosts`.
- `DYNAMIC_VERIFY_INSECURE_TLS=true` and `WEB_SCAN_INSECURE_TLS=true` keep self-signed targets working.
- `VAULT_ALLOW_LEGACY_KEY=true` keeps reading an existing `DATA_DIR/vault.key`.
- `SETUP_TOKEN=` keeps the current first-run setup.
- `PLAYGROUND_PER_USER_QUOTA=0` keeps the global device quota only.
- `TRUST_PROXY=1` matches the bundled nginx hop.

Set the corresponding flag to the stricter value only if you want to change that behavior. HelioScan logs client-supplied allowlists, permissive TLS, failed logins, and runner commands so accepted risks remain auditable.

## License

See the repository license. HelioScan is intended for authorized security testing and code review.

<!--
## Project activity

These cards start rendering after the repository is made public.

<p align="center">
  <img src="https://github-readme-stats.vercel.app/api?username=dievus&show_icons=true&theme=transparent&hide_title=true" alt="GitHub stats">
  <img src="https://github-readme-stats.vercel.app/api/pin/?username=dievus&repo=Helio-Scan&theme=transparent" alt="HelioScan repository card">
</p>

<p align="center">
  <img src="https://github-readme-activity-graph.vercel.app/graph?username=dievus&repo=Helio-Scan&theme=github-compact" alt="Activity graph">
</p>

<p align="center">
  <a href="https://star-history.com/#dievus/Helio-Scan&Date"><img src="https://api.star-history.com/svg?repos=dievus/Helio-Scan&type=Date" alt="Star history"></a>
</p>

<p align="center">
  <img src="https://contrib.rocks/image?repo=dievus/Helio-Scan" alt="Contributors">
</p>
-->

---

<p align="center"><sub>HelioScan · built for authorized security testing · <a href="#contents">Back to top</a></sub></p>
