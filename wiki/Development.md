# Development

## Repository layout

```text
helio-scan/
  server/            Express API, worker, review engine, runners, report rendering
  web/               React UI, nginx config, styles
  android-runner/    Android emulator/device runner and Frida tooling
  browser-runner/    Playwright browser verification runner
  web-runner/        Playwright + ffuf + nuclei web scan runner
  review-kit/        Report templates, APK/iOS analyzers, and validation scripts
  scripts/           Start, stop, cert, and helper scripts
  docs/              Branding and screenshots
```

## Architecture decisions

Durable design decisions live in [[Architecture Decisions]]. When you change a cross-cutting boundary — runner topology, report serving, AI redaction, storage, coverage semantics, or naming compatibility — update that page in the same change. Do not leave the rationale only in code comments or commit messages.

## Build and run

```bash
docker compose up -d --build
```

Rebuild one service:

```bash
docker compose up -d --build worker
docker compose up -d --build web
docker compose up -d --build web-runner
```

## Tests

Server tests:

```bash
npm test --prefix server
```

Web build:

```bash
cd web
npm ci
npm run build
```

Runner and analyzer syntax checks:

```bash
node --check web-runner/server.mjs
node --check web-runner/suite.mjs
node --check android-runner/server.mjs
python3 -m py_compile review-kit/scripts/apk-analyze.py
python3 -m py_compile review-kit/scripts/ios-analyze.py
```

The iOS analyzer tests use the demo fixtures in `demo/ios`. They run without LIEF and assert graceful fallback; the API image installs LIEF for complete Mach-O metadata.

## Adding a web scan module

1. Add the module to `WEB_SUITE_CATALOG` in `server/src/dynamic/web-suite.js` with WSTG/OWASP mappings.
2. Implement the module in `web-runner/suite.mjs` and register it in `MODULES`.
3. Return `{ status, reason, observations, findings }`.
4. Add any report coverage or UI changes.
5. Rebuild `web-runner` and test against an authorized target.

Use the SPA fallback and real-resource checks so the module does not report shell HTML as an exposed file.

## Adding an Android module

1. Add the module to the Android suite catalog.
2. Implement the runner logic in `android-runner/server.mjs` or the suite.
3. Gate state-changing behavior behind the permission flag.
4. Add the module to the UI and report mapping.
5. Test on an emulator with a disposable app.

## Adding a static scan rule

- Deterministic rules live in `server/src/review/analyze.js`, `infrastructure.js`, `route-controls.js`, `web-defenses.js`, `ios.js`, and `scan-rules.js`.
- Rules should include a stable ID, severity, evidence requirements, and remediation.
- Validate findings against real paths and line ranges.
- Add regression tests where practical.
- Keep Opengrep as a supporting engine. Add first-party coverage for controls that a generic rule cannot model.

## Adding iOS coverage

1. Update `review-kit/scripts/ios-analyze.py` for new package/plist/Mach-O facts.
2. Map the facts to findings in `server/src/review/ios.js`.
3. Add a stable rule ID in `server/src/review/scan-rules.js`.
4. Add the iOS lane to `server/src/review/agent.js` and `opencode.js` when the AI should reason about it.
5. Extend the iOS report section and, when applicable, the iOS explorer.
6. Add a regression test and keep `demo/ios` fixtures in sync.

Do not add an iOS dynamic claim until an actual iOS runner exists.

## Report templates

The HTML report is rendered from `review-kit/templates/report.mjs`. Keep new sections accessible, escaped, and print-friendly. Web scanning coverage tables live in the `webScanSection` function; iOS assessment lives in `iosSection`.

## Code style

- Match the surrounding style.
- Prefer small, focused modules.
- Do not log secrets.
- Keep runner tokens and vault keys out of source.
- Add comments only where the intent is not obvious.

## Security

- Do not commit `.env`, `opencode-auth.json`, certificates, or vault keys.
- Use the secret firewall for anything that reaches a report, log, or model.
- Keep the API loopback-only.
- Treat runner command execution as an accepted operator capability.

## Contributing

Open an issue or pull request with:

- A clear description.
- Reproduction steps or a test case.
- The expected and actual behavior.
- Relevant logs with secrets removed.

## Related pages

- [[Architecture]]
- [[Static Review]]
- [[Dynamic Web Scanning]]
- [[iOS Review]]
- [[Security Model]]
