# FAQ

### Is HelioScan free?

HelioScan is a local application. There is no hosted service, billing, or account tier. See the repository for licensing.

### Does it send my source code anywhere?

Deterministic review runs locally. If you configure an external LLM provider (OpenCode, xAI, OpenAI, Ollama), redacted source and task context are sent to that provider. The secret firewall removes detected credentials. Deterministic-only mode avoids external model calls.

### Do I need AI to use it?

No. Deterministic review, Android and iOS static assessment, Android scanning, web scan, and dynamic verification work without an AI provider.

### Does it support iOS?

Yes for static assessment. Upload an `.ipa`, a zipped `.app`, or an iOS source tree. HelioScan parses Info.plist, ATS, URL schemes, entitlements, provisioning profiles, app groups, keychain groups, associated domains, Mach-O hardening, frameworks, app extensions, privacy manifests, strings, secrets, and application defenses. It maps findings to the current iOS MASTG catalog and exposes an iOS explorer.

There is **no iOS dynamic runner** yet. Runtime-only MASTG tests are marked unavailable, and iOS PoCs are manual-only. App Store IPAs may be FairPlay-encrypted, which limits Mach-O coverage; use a decrypted build for full static analysis. See [[iOS Review]].

### Does it run on Windows and macOS?

The app runs with Docker Desktop on Windows and macOS. Android emulation needs Linux/WSL2 with `/dev/kvm`; macOS may require an external device or a supported emulator setup.

### Can I use Burp Suite?

Yes. Use **Proxy on** for the built-in interception proxy on `10.0.2.2:8888`, or set the device proxy to your Burp listener and install the Burp CA from the device window. HelioScan publishes only HTTPS, so `8080` is free for Burp.

### Can I run multiple web scans at once?

Yes, across different reviews. Each run has its own runner ID and cancellation handle. The same review has one web scan result slot.

### Where are the reports?

Open the review's **Report** tab, or use:

- **Report**, **HTML**, **JSON**, **SARIF**, **Patches**, **PoC pack**, and **Bundle (ZIP)** downloads

### How do I reset the administrator?

The setup endpoint is disabled after first run. Use an existing administrator account. If the administrator account is lost, restore a database backup.

### How do I delete test reviews?

Open the review and use **Delete**, or call `DELETE /api/reviews/:id` with an authenticated session.

### How do I change the web port?

Edit `.env`:

```env
WEB_HTTPS_PORT=9443
```

Then `docker compose up -d web`. Update `PUBLIC_BASE_URL` if needed.

### Why is the runner terminal unrestricted?

The runners are operator-controlled scanning hosts. You explicitly allowed command execution; it is required for adb, Frida, apktool, jadx, mitmproxy, and shell work. See [[Security Model]].

### Why did the web scan skip SQL injection?

Login-dependent checks need valid credentials and **Allow state-changing probes**. Passwords are not stored; re-enter the password before running.

### Why does the web scan report say “no installed package”?

That is an Android review message. It means the review did not complete APK analysis or the package is not installed. Use a completed APK review and scan components.


### Does Android scanning automatically crawl the app UI or follow HTML links?

Not by default. Injection probes stay on editable fields visible on the initial screen. Enable **Deep UI/WebView discovery** in the **Start assessment** dialog only for an approved test app; that opt-in adds packaged route/link cataloging, live WebView DOM discovery, safe navigation, and DOM-driven form probing.

### Why is an exported service finding only Low or access-only?

Binding an exported service from another app proves reachability, not data exposure. If the Binder transactions return only framework exceptions such as `Unknown URI type` or `Bad magic number for Bundle`, HelioScan treats them as rejected probes, not returned application data. A standard Android Auto `CarAppService` that merely accepts binding is reported as Low / access-only; only a real non-exception data reply upgrades it to High.

### How do I report a false positive?

Open an issue with the finding ID, target, and evidence:

<https://github.com/dievus/Helio-Scan/issues>

### How do I back up HelioScan?

Back up the PostgreSQL database, `review_data`, `review_workspaces`, and the vault key. See [[Configuration]].

### How do I update?

```bash
git pull
docker compose up -d --build
```

### Can I use a real TLS certificate?

Yes. Replace `certs/server.crt` and `certs/server.key`, then restart the web service.

### Is the API stable?

The API is internal and may change. See [[API and Automation]].
