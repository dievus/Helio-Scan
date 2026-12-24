# Dynamic Android Scanning

The Android scanning runner drives a local emulator or an authorized device. It supports controlled adb, Frida, proxy, CA, component, and module testing.

## Device modes

| Mode | Use |
|---|---|
| `emulator` | AOSP emulator, rootable, best for local testing |
| `playstore` | Play-enabled emulator, not rootable, for apps that require Google Play |
| `external` | An already-connected device or emulator over adb |

Set the mode with `ANDROID_DEVICE_MODE` or from the Android page. External mode can use `ANDROID_EXTERNAL_ADB_ADDRESS`, `ANDROID_EXTERNAL_SERIAL`, or `ANDROID_EXTERNAL_ADB_SERVER`.

## Device lease

The shared runner leases the device to one review at a time. Start the device from the review; the API passes the review ID. Stopping requires the same lease ID. The review device status is scoped so another review cannot see the lease details.

## Modules

Select modules in the **Android scanning** tab. Read-only modules run by default. Modules that change device or app state require **Allow state-changing tests**.

| Check | Module | What it does |
|---|---|---|
| Local storage | `storage_deep` | Enumerates app data, shared preferences, SQLite, and app-specific external storage |
| Exported components | `components` | Launches exported activities, services, receivers, and providers; probes common provider collection paths and requires row output before confirming provider exposure |
| Injection and OWASP probes | `injection` | Probes in-scope providers, deep links, and visible/UI-discovered fields; deep UI/WebView discovery is opt-in |
| Insecure logging | `logging` | Hooks Android/Java logging and flags credentials, tokens, and PINs |
| Pending intents | `pending_intents` | Inspects PendingIntent mutability and wrapped intents |
| WebViews | `webview` | Hooks JavaScript bridges, file access, debugging, mixed content, and URL schemes |
| Library load | `library_load` | Hooks `System.load`, `Runtime.load`, `DexClassLoader`, and native `dlopen` |
| Java hooks | `java_hooks` | Hooks auth, session, token, and preference methods |
| Method tamper | `method_tamper` | Returns success from client-side auth, PIN, and license checks |
| Native hooks | `native_hooks` | Hooks `dlopen`, `RegisterNatives`, and native TLS verification |
| Detection bypass | `bypass` | Hooks root, emulator, debugger, Frida, Play Integrity, SafetyNet, and tamper checks |
| Auth token | `auth_token` | Captures tokens from preferences, account manager, headers, and cookies |
| API calls | `network` / `api_calls` | Captures mitmproxy traffic and OkHttp/HttpURLConnection/WebView requests |
| IDOR | `idor` | Finds object identifiers in captured requests and suggests replays |
| SSL pinning | `ssl_pinning` | Loads Java and native unpinning hooks |


## Deep UI/WebView discovery

The **Deep UI/WebView discovery** checkbox in the **Start assessment** dialog is off by default. With it unchecked, the injection module only tests editable fields already visible on the initial screen. It does not crawl screens, tap navigation controls, follow internal links or packaged routes, or attach to live WebView DOM.

When explicitly enabled for an approved test app, the runner may:

- Read packaged HTML/JS assets to build a read-only catalog of routes, fields, links, and API endpoints.
- Attach to the live WebView DOM through Frida and read visible inputs, labels, buttons, links, and forms, including Ionic/Capacitor open shadow DOM.
- Navigate safe internal links or packaged routes and crawl additional screens with a bounded screen/time budget.
- Submit DOM-discovered forms through controlled DOM value/input/change events and capture the resulting DOM text for marker or error checks.

Do not enable deeper discovery on production or real-user apps. Use it only on a disposable test app or authorized lab target, and keep state-changing probes off unless the test account and data are safe to modify.

## PairIP-protected apps

When the package contains `com/pairip`, the runner detects PairIP and prepends `pairipfix.js` to Frida module chains. The script installs hooks before startup, suppresses the V2/V3 license flow, and lets the bypass/login phase keep one sticky instrumented process alive across later modules.

A successful credentialed login keeps that session and does not arm a false PairIP gate. If the app uses a server-enforced Play Integrity or other gate that cannot be satisfied on the emulator, the runner reports the gate and skips login-dependent modules; use the licensed Play build on a Play-enabled device or sign in to Google Play on the Play Store emulator as a fallback.

## Exported service and Binder helper probes

Component helper probes run in a separate signed helper APK with a different package and UID. For exported services, the helper binds the Binder interface and records transaction replies. Binder exceptions are serialized into reply Parcels and can contain framework text such as `Unknown URI type` or `Bad magic number for Bundle`; these are rejected/malformed-probe evidence and are **not** application data.

- A standard exported Android Auto `CarAppService` that only accepts binding is reported as **Low / access-only** when no real target data is returned.
- A high-impact Binder data finding requires a non-exception reply carrying application data or credentials.
- Only enable component helper probes on an authorized test device.

## Device terminal

The device window has **Console**, **Activity**, and **Components** tabs.

### Console

Runs device commands, host tooling in the runner container, bundled Frida scripts, single modules, and recon shortcuts. The runner is operator-controlled and allows unrestricted commands.

Useful commands:

```text
/enumerate
/enumerate <package|name>
/apps [filter] [--system]
/running
/foreground
/device
/network
/components
/files [package]
/labels [query]
/use <package>
/scripts
/bypass <package> [seconds]
/frida ssl-unpinning.js <package>
/stop
/log
/modules
/module <id> [--state-changing]
/module-status
/attack unpin
/attack fuzz activity
/proxy 192.168.1.20:8088
/ca
```

Bare commands run on the device. Host tools such as `apktool`, `jadx`, `frida`, and `mitmdump` run in the runner container. Use `adb shell ...` for device shell commands.

### Activity

Stores command, stdout, stderr, exit code, duration, timestamp, and status for terminal commands, recon, Frida sessions, modules, and attacks. Records are per review/Playground device and can be filtered, searched, downloaded as JSON, or cleared.

### Components

The Components tab caches the installed package's activities, services, receivers, and providers. It provides:

- Scan / Rescan components.
- Kind selector.
- Cached component dropdown.
- Launch selected.
- Fuzz exported components of the selected kind.
- Filter box.
- Exported/permission chips.

The cache is stored per review or Playground device in `localStorage`, so it survives tab switches and page reloads.

### Provider path discovery and SQLi

Provider checks do not stop at `content://<authority>/`. The runner probes common collection paths
(`notes`, `claims`, `envelopes`, `items`, `documents`, `settings`, `users`, `messages`, `records`) and
only confirms a path when the query returns rows.

Injection payloads are static-guided. When the decoded source shows a `LIKE '%...%'` context, the probe
closes the quote first:

```bash
adb shell 'content query --uri "content://com.example.provider/notes" --where "x' UNION SELECT id,owner,title,body FROM notes--"'
```

The SQLi finding records the successful payload and any dumped rows. A base authority that returns
`No result found.` is not treated as confirmed by itself.

## Frida and SSL unpinning

Bundled scripts include:

- `bypass.js` — root/emulator/debugger/Frida/Play Integrity/SafetyNet bypass.
- `method_tamper.js` — client-side PIN/auth/license tamper.
- `ssl-unpinning.js` — Java unpinning.
- `native-ssl-unpinning.js` — native unpinning.
- `java_hooks.js` — auth/session/token hooks.
- `native_hooks.js` — native hooks.

`/frida` accepts built-in names and uploaded payloads. Upload a custom script in the Frida scripts and
payloads panel first, then run it by name, or use `/chain` for several scripts. Frida logs are written
under `/data/frida-logs` and survive a runner restart.

## Proxy, CA, and Burp

The device window can start the built-in mitmproxy, set the device proxy, install the mitmproxy CA, or
upload a Burp Suite/custom CA. Use **Proxy** and **CA**/ **Burp CA** in the device toolbar. The built-in
proxy listens on `10.0.2.2:8888` and configures the device automatically. The MITM log buttons read the
shared mitmproxy capture without requiring a shell command. The built-in proxy accepts self-signed lab
upstreams so the capstone TLS exercise can complete after unpinning.

For Burp, set the device proxy to the host address and Burp listener port, then install the Burp CA.

## Playground

Playground runs disposable per-session Android containers with scoped data mounts. It supports multiple movable, resizable, minimizable device windows. Playground sessions have the same terminal, Frida, proxy, CA, component, and activity tooling.

## Restart and resume

Android and web scans run inside the API process. If the API restarts during a scan, completed modules
are preserved and the run is marked **paused**; use **Resume** to continue the modules that were
running or queued. A finished run is archived in **Run history** before a new run replaces it.

## Interactive project terminal

Each review page and Playground device includes a per-user interactive PTY shell scoped to that review/device. It runs in an isolated per-session container built from the Android runner image, with only the current review or Playground data mounted, and provides the full course toolchain (`adb`, `aapt`, `aapt2`, `apktool`, `jadx`, `apkanalyzer`, `zipalign`, `apksigner`, `bundletool`, `frida`, `frida-ps`, `objection`, `mitmdump`/`mitmproxy`, `sqlite3`, `openssl`, `unzip`, `curl`, `strings`, `readelf`).

- A small up-arrow tab centered at the bottom opens the terminal tray; the arrow turns down to collapse it while the shell stays running.
- An ASCII Helio Scan banner is printed inside the terminal session.
- Device-terminal slash commands run directly from the shell (`/help`, `/tools`, `/enumerate`, `/apps`, `/device`, `/network`, `/module`, `/attack`, `/bypass`, `/chain`, `/permissions`, and more).
- Reconnects replay buffered output while the session container is alive. Sessions end on idle expiry, API restart, or when the review/Playground device is stopped or deleted.

## State-changing tests

Modules that launch components, change device settings, install/uninstall packages, or tamper with runtime values require the explicit **Allow state-changing tests** toggle. Deep UI/WebView discovery is a separate explicit checkbox and remains off by default. The operator terminal is unrestricted by design.

## Related pages

- [[Android Review]]
- [[Dynamic Web Scanning]]
- [[Security Model]]
- [[Troubleshooting]]
