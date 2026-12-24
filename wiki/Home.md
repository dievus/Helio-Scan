<p align="center">
  <img src="https://raw.githubusercontent.com/dievus/Helio-Scan/main/docs/branding/logo.png" alt="HelioScan" width="180">
</p>

<h1 align="center">HelioScan Wiki</h1>

<p align="center"><strong>AI-assisted static and dynamic security review — local, private, evidence-backed.</strong></p>

> [!IMPORTANT]
> HelioScan is for authorized security testing only. Only assess systems you own or have explicit written permission to test.

HelioScan reviews source code, Android packages, iOS packages, and authorized dynamic targets. Upload a ZIP, source folder, public repository, APK, AAB, APKS, XAPK, IPA, or iOS source tree and get validated findings, remediation guidance, proof-of-concept support, and a structured HTML report.

Everything runs locally with Docker. There is no hosted service, no telemetry, and no external account required.

## Start here

| Page | What it covers |
|---|---|
| [[Getting Started]] | Requirements, first launch, setup, users, AI configuration |
| [[Architecture]] | Services, networks, volumes, data flow, security boundaries |
| [[Architecture Decisions]] | Durable decisions: multi-engine static lane, defense inventories, iOS static-only, AVDs vs containers, report origin, AI boundary, coverage |
| [[Configuration]] | Environment variables, ports, scan speeds, LLM providers, backups |
| [[Static Review]] | Source upload, review stages, multi-engine static analysis, route graph, web defenses, AI review |
| [[Android Review]] | APK/AAB/APKS/XAPK static assessment, application defenses, and the APK explorer |
| [[iOS Review]] | IPA/APP and iOS source static assessment, defenses, MASTG, and the iOS explorer |
| [[Dynamic Android Scanning]] | Emulator runner, modules, Frida, mitmproxy, components, Playground |
| [[Dynamic Web Scanning]] | OWASP WSTG and Top 10:2021 modules, application defenses, auth, ffuf, nuclei, concurrency |
| [[Dynamic Verification]] | HTTP, browser, and SSRF verification of findings |
| [[Findings and Reports]] | Triage, false positives, HTML/JSON/SARIF/bundle downloads |
| [[Vault]] | Encrypted secret capture, reveal/download, audit, backups |
| [[Projects and Tenancy]] | Workspace, users, roles, projects, review lifecycle |
| [[API and Automation]] | Authenticated JSON API, review IDs, runner endpoints |
| [[Security Model]] | Threat model, isolation, accepted risks, reporting vulnerabilities |
| [[Troubleshooting]] | Docker, ports, KVM, Android, iOS, AI credentials, runner failures |
| [[FAQ]] | Common questions and known limitations |
| [[Development]] | Repository layout, tests, adding modules and rules |

## Supported inputs

| Input | Static review | Package assessment | Dynamic |
|---|---|---|---|
| ZIP / source folder | Yes | — | — |
| Public Git repository URL | Yes | — | — |
| APK | Yes | Yes | Yes, on an emulator/device |
| AAB / APKS / XAPK | Yes | Yes | Yes, when installable |
| IPA / APP | Yes | iOS static only | No iOS runner |
| iOS source tree | Yes | iOS static only | No iOS runner |
| Authorized HTTP/HTTPS target | — | — | Yes |

## Core capabilities

- **Static review** — a multi-engine lane with stack detection, dependency audits, syntax checks, secret scanning, first-party route/middleware and web-defense graphs, opengrep support, and evidence validation against real paths and line ranges.
- **Android static** — manifest posture, exported components, permissions, signing, DEX strings, cleartext endpoints, native inventory, application defenses, and an APK explorer for manifest, files, Java, and Smali.
- **iOS static** — IPA/APP Info.plist, ATS, URL schemes, entitlements, provisioning profiles, app groups, keychain groups, associated domains, Mach-O hardening, frameworks, extensions, privacy manifests, secrets, defenses, MASTG mapping, and an iOS explorer. No iOS dynamic runner.
- **Dynamic Android** — on-demand emulator runner, adb/Frida, proxy and CA setup, component fuzzing, SSL unpinning, PairIP-aware startup bypass, root/emulator/debugger bypass, opt-in deep UI/WebView discovery, recon shortcuts, one-shot modules, and a persisted Activity log.
- **Dynamic web scanning** — a dedicated Playwright/ffuf/nuclei runner with WSTG and OWASP Top 10:2021 mapping, configurable authentication, state-changing gates, extra-host allowlisting, and an application-defenses module for WAFs, CDNs, bot management, rate limiting, and security headers.
- **Dynamic verification** — HTTP, browser, and SSRF verification with proof-of-concept support.
- **Reports** — HTML, JSON, SARIF, ZIP bundle, triage, false-positive tracking, patches, a PoC pack, and run history for prior dynamic/Android/web runs.
- **Local-first** — loopback-only HTTPS origins, isolated workspaces, no hosted service, and no telemetry.

## Project links

- Repository: <https://github.com/dievus/Helio-Scan>
- Issues and false-positive reports: <https://github.com/dievus/Helio-Scan/issues>
- X: <https://x.com/joehelle>
- LinkedIn: <https://www.linkedin.com/in/joe-helle/>
- Medium: <https://medium.themayor.tech>
- YouTube: <https://www.youtube.com/@iamthemayor11>

---

Copyright © 2026 TheMayor - Joe Helle. All rights reserved.
