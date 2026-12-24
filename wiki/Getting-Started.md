# Getting Started

## Requirements

| Requirement | Notes |
|---|---|
| Docker Desktop or Docker Engine + Compose | Windows, macOS, or Linux |
| 16 GB RAM recommended | Source, iOS, web, and one Android emulator at a time; 8 GB can work for source-only/web with reduced concurrency |
| No GPU required | Android emulation uses software rendering; AI is optional and deterministic review works without a provider |
| Linux/WSL2 with `/dev/kvm` | Android emulation; Docker Desktop on Windows must use the WSL2 backend with nested virtualization |
| Optional AI provider | Configure OpenCode, xAI, OpenAI, or local Ollama in Settings after first launch |

HelioScan is local-first. The web UI binds to loopback only.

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
3. Generates a self-signed TLS certificate in `certs/` if missing.
4. Creates a placeholder `opencode-auth.json` if missing.
5. Verifies KVM and starts the core stack plus Android runner, unless `HELIOSCAN_SKIP_ANDROID=1`.
6. Waits for the API health check over HTTPS.
7. Opens `https://127.0.0.1:8443`.

The certificate is self-signed. Accept the browser warning once for `https://127.0.0.1:8443`.

The first build can take several minutes. Later starts are faster.

## Published ports

Only HTTPS is published:

| URL | Purpose |
|---|---|
| `https://127.0.0.1:8443` | Application UI and API |

The HTTP listeners remain inside the container but are not published to the host. Port `8080` is therefore free for Burp Suite or another proxy. The Android runner's built-in proxy uses `10.0.2.2:8888`.

To change the HTTPS port, edit `.env`:

```env
WEB_HTTPS_PORT=9443
```

Then:

```bash
docker compose up -d web
```

## First run

The first visit shows the setup screen:

- Workspace name
- Administrator name
- Email
- Password and confirmation
- Authorized-use notice

The first account becomes the administrator. The setup endpoint is permanently disabled after that.

## Users and roles

Administrators manage accounts from **Admin**:

- Create users with a temporary password.
- Change a user between `member` and `administrator`.
- Disable or enable an account.
- Reset a password.
- Delete an account.

The last active administrator cannot be disabled or deleted. Users who own projects must have those projects removed or reassigned before deletion.

HelioScan uses a single workspace. There is no self-signup, billing, or enterprise tier.

## AI review

Deterministic review works immediately without a provider. AI-assisted review can use OpenCode, xAI, OpenAI, or local Ollama; if a provider is unavailable, deterministic review still runs. Choose one of:

### OpenCode

Export credentials on a machine where OpenCode is signed in:

```bash
opencode auth export > opencode-auth.json
docker compose up -d --force-recreate worker
```

### xAI, OpenAI, or Ollama

Configure the provider and key in **Settings**. The app can also run in deterministic-only mode.

The AI review is optional. If credentials are missing or invalid, deterministic review still runs.

## First review

1. Open **New review**.
2. Upload a ZIP, a source folder, an APK/AAB/APKS/XAPK, an IPA/APP, or enter a public Git repository URL.
3. Choose a scan speed.
4. Add project details if needed.
5. Start the scan.

The review moves through extraction, stack detection, collection, dependency audit, syntax checks, analysis, AI review, enrichment, validation, and report rendering. The report is available when the review completes.

## Stop, start, and update

Stop the stack:

```bash
./stop.sh
```

or:

```powershell
.\stop.ps1
```

Start it again:

```bash
./start.sh
```

Update the code and rebuild:

```bash
git pull
docker compose up -d --build
```

## Where data lives

| Volume | Contents |
|---|---|
| `helio-scan_review_data` | Review uploads, findings, reports, Playground data, screenshots |
| `helio-scan_review_workspaces` | Extracted source and AI workspaces |
| `helio-scan_postgres_data` | Users, projects, reviews, settings, audit records, vault entries |
| `helio-scan_android_avd` | Android emulator AVD state |

See [[Configuration]] for backup guidance.

## Next steps

- [[Architecture]] — understand the services and data flow.
- [[Static Review]] — source and repository reviews.
- [[Android Review]] — APK static assessment.
- [[iOS Review]] — IPA/APP and iOS source static assessment.
- [[Dynamic Android Scanning]] — emulator, Frida, proxy, components.
- [[Dynamic Web Scanning]] — WSTG/OWASP web application testing.
