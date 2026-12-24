# API and Automation

HelioScan exposes an authenticated JSON API used by the web UI. The API is internal and may change between releases. Use it for local automation and integrations.

## Authentication

The web UI uses a `helioscan_session` cookie. For local automation:

1. Sign in through the UI.
2. Copy the `helioscan_session` cookie from DevTools → Network → Request Headers → Cookie.
3. Send it as a `Cookie` header.

```bash
TOKEN="<helioscan_session value>"
BASE="https://127.0.0.1:8443"
curl -sk -H "Cookie: helioscan_session=$TOKEN" "$BASE/api/health"
```

Use `-k` for the self-signed certificate. Do not expose the API or token outside your machine.

## Health and dashboard

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | API/worker/runner health |
| GET | `/api/dashboard` | Dashboard data |
| GET | `/api/reviews` | List reviews |
| GET | `/api/reviews/:id` | Review details, counts, logs, runner state |

## Reviews

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/reviews` | Create a review (`mode=zip`, `mode=files`, or `mode=url`) |
| POST | `/api/reviews/:id/start` | Start a draft review |
| POST | `/api/reviews/:id/cancel` | Cancel |
| POST | `/api/reviews/:id/rerun` | Create a new review from the retained source |
| GET | `/api/reviews/:id/findings` | Findings document |
| GET | `/api/reviews/:id/report` | HTML report |
| GET | `/api/reviews/:id/bundle` | ZIP bundle |
| GET | `/api/reviews/:id/versions` | Review versions |
| GET | `/api/reviews/:id/activity` | Review activity |
| GET | `/api/reviews/:id/source/roots` | Available source roots |
| GET | `/api/reviews/:id/source/tree` | Directory tree (`root`, `path`) |
| GET | `/api/reviews/:id/source/file` | File preview (`root`, `path`, `line`, `context`); large files return a line window |

### Example: start a draft

```bash
curl -sk -X POST -H "Cookie: helioscan_session=$TOKEN" \
  "$BASE/api/reviews/<review-id>/start"
```

### Example: fetch findings

```bash
curl -sk -H "Cookie: helioscan_session=$TOKEN" \
  "$BASE/api/reviews/<review-id>/findings" > findings.json
```

### Example: rerun from the retained source

```bash
curl -sk -X POST -H "Cookie: helioscan_session=$TOKEN" \
  "$BASE/api/reviews/<review-id>/rerun"
```

## Dynamic verification

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/reviews/:id/verify` | Start verification |
| POST | `/api/reviews/:id/verify/cancel` | Cancel verification |

## Android scanning

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/reviews/:id/android-scan` | Start selected modules |
| POST | `/api/reviews/:id/android-scan/pause` | Pause |
| POST | `/api/reviews/:id/android-scan/resume` | Resume |
| POST | `/api/reviews/:id/android-scan/cancel` | Cancel |
| POST | `/api/reviews/:id/android-scan/restart` | Restart |
| GET | `/api/reviews/:id/device/status` | Device status |
| POST | `/api/reviews/:id/device/start` | Lease/start the device |
| POST | `/api/reviews/:id/device/stop` | Stop (requires the lease) |
| POST | `/api/reviews/:id/device/install` | Install the review APK |
| POST | `/api/reviews/:id/device/adb` | Manual adb |
| POST | `/api/reviews/:id/device/exec` | Runner host command |
| GET | `/api/reviews/:id/device/components` | Cached component scan |
| POST | `/api/reviews/:id/device/component` | Launch a component |
| POST | `/api/reviews/:id/device/fuzz-components` | Fuzz components |
| GET | `/api/reviews/:id/device/mitm/log` | MITM capture tail |

## Run history

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/reviews/:id/run-history` | List archived dynamic/Android/web runs |
| GET | `/api/reviews/:id/run-history/:runId` | Read one archived run |
| DELETE | `/api/reviews/:id/run-history/:runId` | Remove one archived run |
| DELETE | `/api/reviews/:id/run-history` | Clear archived runs |
| DELETE | `/api/reviews/:id/verify` | Remove the current dynamic verification result |

Archiving and deletion require manage rights and are audited.

## iOS static review

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/reviews/:id/ios/info` | iOS summary, Info.plist, entitlements, profile, frameworks, extensions, binaries, defenses |
| GET | `/api/reviews/:id/ios/tree` | Package file tree |
| GET | `/api/reviews/:id/ios/file?path=...` | Preview a package entry |
| GET | `/api/reviews/:id/ios/file?path=...&raw=1` | Download a package entry |

These endpoints are read-only. There are no iOS decode, install, device, or dynamic endpoints.

## Web scanning

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/reviews/:id/web-scan` | State, catalog, runner status |
| POST | `/api/reviews/:id/web-scan` | Start a run |
| POST | `/api/reviews/:id/web-scan/pause` | Pause |
| POST | `/api/reviews/:id/web-scan/resume` | Resume |
| POST | `/api/reviews/:id/web-scan/cancel` | Cancel |
| POST | `/api/reviews/:id/web-scan/restart` | Restart |

Example payload:

```json
{
  "authorization": true,
  "target": "https://example.test",
  "auth": {
    "mode": "login",
    "login": {
      "url": "/login",
      "usernameField": "email",
      "passwordField": "password",
      "username": "user@example.test",
      "password": "secret",
      "contentType": "json"
    }
  },
  "modules": ["info", "config", "tls", "auth", "session", "access", "input", "client", "api", "exposure", "components"],
  "allow_state_changing": false,
  "allowed_hosts": ["example.test"],
  "max_requests": 300
}
```

## Playground

| Method | Path | Purpose |
|---|---|---|
| GET/POST | `/api/playground` | List/create sessions |
| POST | `/api/playground/:id/start` | Start |
| POST | `/api/playground/:id/stop` | Stop |
| POST | `/api/playground/:id/restart` | Recreate the container |
| POST | `/api/playground/:id/apk` | Upload APK |
| POST | `/api/playground/:id/adb` | adb |
| POST | `/api/playground/:id/exec` | Runner host command |
| GET | `/api/playground/:id/components` | Components |
| GET | `/api/playground/:id/file` | Download a pulled file |

## Vault, admin, settings

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/vault` | Vault entries |
| POST | `/api/vault/:id/reveal` | Reveal (authorized users) |
| GET | `/api/vault/:id/download` | Download |
| GET/POST | `/api/admin/users` | User management |
| GET/POST | `/api/settings` | Global and user settings |

## Notes

- The API is loopback-only behind nginx.
- Runner tokens are internal and should not be exposed.
- The web scan and Android runners are separate services; the API proxies to them.
- The API is not a stable public contract. Pin to a release if you automate against it.

## Related pages

- [[Architecture]]
- [[Projects and Tenancy]]
- [[Security Model]]
