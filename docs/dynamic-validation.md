# Dynamic Android validation

## Automated gates

| Gate | Command | What it proves |
|---|---|---|
| Server/web tests | `cd server && npm test`, `cd web && npm test && npm run build` | Baseline regressions |
| Fixture matrix | `bash scripts/android-fixture-gate.sh` | A real APK with exported components, a vulnerable provider, plaintext storage, WebView, native/code-loading, clipboard, telephony, and a deterministic HTTP endpoint is installed and exercised. Module statuses and coverage are asserted. |
| Framework adapters | `bash scripts/android-framework-gate.sh <apk> <expected.json> runtime_probe` | A real Flutter or React Native APK loads its runtime libraries and the matching Frida adapter observes them. |
| Negative control | `bash scripts/android-control-gate.sh` | A clean APK with no secret/storage/crypto/WebView/IPC surface never produces a confirmed finding. |
| Review cleanup | `cd server && npm test -- review-cleanup` | A permission failure while deleting review evidence does not throw or crash the API. |
| Per-review runner | `node scripts/android-runner-pool-gate.mjs` (inside the API container) | A fresh dedicated runner container reaches health. |
| Browser UI | `UI_EMAIL=… UI_PASSWORD=… bash scripts/ui-acceptance.sh` | Sign-in, Playground external listing, hidden external screen controls, and a collapsed validation plan. |
| External device scan | `FIXTURE_DEVICE_MODE=external FIXTURE_RUNNER_URL=… bash scripts/android-fixture-gate.sh` | The shared runner leases a device from the configured ADB server and runs the modules over that transport. |
| API 36 matrix | `bash scripts/android-api36.sh && FIXTURE_RUNNER=helio-scan-android-runner-api36 FIXTURE_RUNNER_URL=http://helio-scan-android-runner-api36:8080 FIXTURE_API_LEVEL=36 bash scripts/android-fixture-gate.sh` | The full matrix on API 36 with Frida 17 and a working radio. |

The fixture gate targets the shared runner directly so it does not consume a
second emulator/KVM slot. The production API still uses per-review runners;
the pool health wait now allows a new AVD volume copy to finish before giving
up. Set `FIXTURE_RUNNER_URL=http://<runner>:8080` to run the gate against a
different runner (for example the API 36 container) while keeping the same
fixture review volume.

The suite can outlive the HTTP client that starts it (API restart, host sleep).
`FIXTURE_WAIT_EXISTING=1` collects the runner's retained result, re-leases the
device for the IDOR replay, and then asserts the matrix without starting a
second suite.

## Fixture expectations

`fixtures/android-fixture/expected.json` is the source of truth. A module that
does not exercise its target must return `not_exercised`/`blocked`, never
`not_reproduced`. Inventory modules (`runtime_probe`, `component_matrix`,
`supply_chain`) are informational even when their internal status is
"completed"/"confirmed".

## Real framework APKs

The framework gate uses third-party F-Droid APKs, not in-repo binaries:

- Flutter: `de.justquitstudios.fluttermcsweepy_4.apk`
  sha256 `c701af040deb2d3ae73c0cdc01a2dacbe637056e68f37e40dd1570c115258fde`
- React Native: `dev.mateusznowak.demodulate_100223.apk`
  sha256 `62f749281e40de0fc42fa28ab39ed9f70205e40005f704df97bca992d09500b8`

`runtime_probe` hooks `dlopen`/`android_dlopen_ext` and polls the module list so
libraries loaded after process start (Flutter, Hermes, IL2CPP) are observed
instead of being missed at spawn time.

## Acceptance evidence

- API 34, rooted emulator: full 33-module fixture matrix, `failures: []`.
- API 34, non-rooted (`ANDROID_DISABLE_ROOT=1`): components, storage, network,
  and injection confirmed with `rooted:false`, `frida:false`.
- API 36, derived `helio-scan-android-runner:api36-avd` image (see
  `android-runner/Dockerfile.api36`) with `ANDROID_API_LEVEL=36` and
  `review_api_36`. Two host prerequisites matter:
  - Use the current emulator (37.3.x). The pinned 33.1.24 build boots API 36
    without a working radio/wifi interface, so every proxy module reports
    `not_exercised`.
  - Attach the container to an IPv6-enabled Docker network before boot. The
    API 36 netsim modem is a `::1` character device; on Docker's IPv4-only
    default network the emulator silently starts with no route.
    `bash scripts/android-api36.sh` builds the image, creates the IPv6
    network, applies the root override, and waits for health. Use
    `bash scripts/android-api36.sh stop` to release it.
  - Do not set `ANDROID_DISABLE_ROOT=1`. The API 36 image sets it for Play Store
    compatibility; the fixture runner overrides it to `0` so Frida 17 (needed
    for API 36) can attach.

  With those prerequisites, network capture is confirmed and the full fixture
  matrix runs. The IL2CPP symbol inventory still depends on a real Unity
  payload; the fixture reports the adapter as inventory, not a vulnerability.
- External Playground devices are listed from the configured ADB server. A
  session leases the shared runner and does not create a container. External
  cards intentionally have no screencap pane, size slider, keypad, or
  type-on-device control; install, ADB/tools, proxy, CA, Frida, and scans stay
  available. Uploaded APKs are installed on the external device.
- Real Flutter APK: FlutterJNI platform channel traffic observed.
- Real React Native APK: `CatalystInstanceImpl.callFunction` events observed.
- Clean control APK: no confirmed findings.
- API abuse probes: unit tests cover auth replay, rate limiting, mass
  assignment, CORS, headers, JWT weakness, data exposure, and OAuth
  state/PKCE/open redirect with an injectable replay function.

The external-device leg requires an authorized physical device or a host ADB
server. Dynamic scanning is manual: no Android scan starts merely because a
static review finished.
