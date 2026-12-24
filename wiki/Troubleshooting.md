# Troubleshooting

## Docker is not running

Start Docker Desktop or Docker Engine, then rerun the start script. On Windows, make sure Docker Desktop uses the WSL2 backend.

## Port 8443 is in use

Change `WEB_HTTPS_PORT` in `.env`:

```env
WEB_HTTPS_PORT=9443
```

Then:

```bash
docker compose up -d web
```

Update `PUBLIC_BASE_URL` to match if you change the port.

## Port 8080 is in use / Burp cannot bind

HelioScan publishes only HTTPS (`8443`). If something is on `8080`, it is not HelioScan unless you changed the compose file or are running an older build.

Check:

```bash
docker ps --format '{{.Names}} {{.Ports}}'
```

If you see `127.0.0.1:8080->80/tcp`, recreate the web service:

```bash
docker compose up -d --force-recreate web
```

## Android runner fails to start

The Android runner needs `/dev/kvm`. On Linux:

```bash
ls -l /dev/kvm
```

The user running Docker must have access. On Windows, enable nested virtualization and use the WSL2 backend. On Linux, enable VT-x/AMD-V and load `kvm_intel` or `kvm_amd`; installing a package alone is not enough. If KVM is unavailable, set `HELIOSCAN_SKIP_ANDROID=1` before running the start script to boot the core source/web stack without Android.

## Playground device will not start

- Check the device quota (`PLAYGROUND_MAX_DEVICES`).
- Check memory (`PLAYGROUND_MEMORY_BYTES`).
- Check the runner logs:

```bash
docker compose logs android-runner
```

- Recreate the Playground container from the UI. Restarting a Playground recreates the container so environment changes apply.

## iOS package analysis is limited or missing Mach-O data

- App Store IPAs are often FairPlay-encrypted. The report marks the encrypted binary as a limitation; use a decrypted IPA for full Mach-O strings and symbols.
- If binary metadata is empty, confirm the API image has LIEF:

  ```bash
  docker compose exec api /opt/venv/bin/python -c "import lief; print(lief.__version__)"
  docker compose build api
  docker compose up -d --force-recreate api worker
  ```

  Without LIEF, plists, profiles, frameworks, extensions, and strings are still analyzed.
- Code-signing presence is checked, but Apple trust and the CMS signature are not cryptographically verified. Do not treat a present `_CodeSignature` as proof of a valid Apple signature.
- iOS dynamic testing is not available. Runtime-only MASTG tests and manual PoCs are marked unavailable or skipped; this is intentional, not a failed scan.
- If a binary plist preview is unreadable in the iOS explorer, download the file and use `plutil -p` on macOS.

## AI review fails but deterministic review works

- Confirm `opencode-auth.json` is present and valid.
- Recreate the worker after exporting credentials:

```bash
docker compose up -d --force-recreate worker
```

- Or configure xAI/OpenAI/Ollama in Settings.
- Or switch to deterministic-only mode.

## Web runner is offline

```bash
docker compose ps web-runner
docker compose logs web-runner
```

Rebuild if needed:

```bash
docker compose up -d --build web-runner
```

If the upstream Playwright base image is unavailable, set:

```env
WEB_RUNNER_BASE=helio-scan-browser-runner:latest
```

and rebuild the web runner.

## Review fails during extraction or with permission errors

Rebuild the worker and API, then retry the review:

```bash
docker compose up -d --build worker api
```

If a workspace is left in a bad state, stop the stack and remove the review workspace directory inside the `review_workspaces` volume. Do not delete other reviews.

## Self-signed certificate warning

Accept the warning once for `https://127.0.0.1:8443`. To use a trusted certificate, replace:

- `certs/server.crt`
- `certs/server.key`

and restart the web service.

## Web scan says “The review has no installed package”

That message comes from a review that did not complete APK analysis or a device without the package installed. Use a completed APK review, start the device, and click **Scan components**. The component scan resolves `partial.apk.package` automatically.

## Web scan misses SQL injection or login checks

Login-dependent checks require:

- Auth mode **Login** with a valid username and password.
- The **Allow state-changing probes** toggle.
- A reachable login URL and correct field names.

Passwords are not stored. Re-enter the password before running again. The UI blocks a login run with empty credentials.

## MITM log is empty

- Confirm the device proxy is set and mitmproxy is running.
- Generate traffic in the app.
- Use the **MITM log** / **Live** buttons in the device terminal, or run:

```bash
sh -c "tail -n 1 /tmp/mitm-capture.jsonl | python3 -m json.tool"
```

The shared runner allows this diagnostic command.

## Docker socket / privileged capability warning

The API and worker need the Docker socket to create scan and Playground containers. Keep the application loopback-only and run it on a trusted host. See [[Security Model]].

## PairIP / licensed app screen

HelioScan detects PairIP and prepends `pairipfix.js` to Frida chains automatically on a rooted test emulator. Check the **Root/emulator defense bypass** and **Credentialed access** module logs for `pairip.hooksInstalled` and `pairip.licenseSuppressed`. If the app still shows the Google Play license error, the build likely enforces licensing server-side: use the licensed Play build on a Play-enabled device or sign in to Google Play on the Play Store emulator, then rerun the dynamic test.

## Branding logo is missing

Hard refresh the browser after an upgrade (Ctrl+Shift+R). If a stored custom logo data URL cannot be decoded, HelioScan falls back to `/logo.png` and then to brand initials. In **Settings → Branding**, save `/logo.png` or a smaller logo URL if the issue persists.

## Logs

```bash
docker compose logs api
docker compose logs worker
docker compose logs web
docker compose logs android-runner
docker compose logs web-runner
docker compose logs browser-runner
```

## Related pages

- [[Configuration]]
- [[Architecture]]
- [[Security Model]]
