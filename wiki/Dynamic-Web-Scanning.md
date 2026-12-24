# Dynamic Web Scanning

The dynamic web scanning lane runs against any authorized HTTP or HTTPS target. It is implemented as a dedicated `web-runner` service with Playwright, ffuf, and nuclei.

## Requirements

- A completed review with a detected web stack, or a manual target override.
- An authorized target URL.
- Optional authentication: bearer token, headers, cookies, or login credentials.
- State-changing probes require the explicit permission toggle.
- Internal/loopback targets must be in the allowed-hosts list unless they are the configured app origin.

## Modules

| Module | WSTG | OWASP | What it does |
|---|---|---|---|
| `info` | INFO-01/02/05/06/07 | A05/A06 | Fingerprint, HTML, scripts, links, comments, robots, sitemap, security.txt |
| `config` | CONF-01/02/04/07 | A05 | Security headers, CORS, cookies, methods, exposed files, API docs, metrics, FTP |
| `error` | ERRH-01/02 | A05/A09 | Malformed requests, stack traces, verbose errors, debug exposure |
| `tls` | CRYP-01/02/03/04 | A02 | TLS versions, ciphers, certificate trust, cleartext, mixed content, HSTS |
| `auth` | ATHN-01/02/03/04/07 | A07/A03 | Login forms, CSRF, SQL-injection login bypass, rate limiting |
| `identity` | IDNT-01/02/03/04 | A07 | Registration, login, recovery, enumeration, password policy |
| `session` | SESS-02/05/06/07 | A01/A07 | Cookie flags, JWT header/claims, CSRF, session lifetime |
| `access` | ATHZ-01/02/03/04 | A01 | Admin/API paths, anonymous access, object-level authorization |
| `input` | INPV-01/02/04/05/12/18/19 | A01/A03/A10 | XSS, SQLi error/boolean/time, redirect, traversal, command injection, SSTI, SSRF, XXE, NoSQL, LDAP, JNDI, CRLF |
| `business` | BUSL-01/02/04 | A04 | Negative/zero quantity, price tampering, coupon reuse; opt-in and state-changing |
| `client` | CLNT-01/09/11/12 | A03/A05 | DOM XSS, storage, CSP, clickjacking, mixed content, postMessage, service workers |
| `api` | APIT-01/02/03 | A01/A03/A05 | OpenAPI/Swagger/GraphQL, introspection, unauthenticated APIs, rate limiting, mass assignment, OAuth |
| `defenses` | INFO-02, CONF-01/07 | A05 | WAF, CDN, bot management, rate limiting, security headers |
| `exposure` | CONF-04/INFO-06 | A05/A06 | ffuf content discovery and nuclei config-exposure templates |
| `components` | INFO-07/CLNT-11 | A06/A08 | JavaScript libraries, third-party scripts, SRI, source maps |

## Authentication

Authentication modes:

- **None** — anonymous testing.
- **Headers / bearer token** — an `Authorization` header, API key, or arbitrary headers.
- **Cookies** — `name=value; name=value`.
- **Login** — JSON or form credentials with configurable URL, username field, password field, and content type.

Passwords are not stored in the review state. The UI keeps non-secret hints (login URL, username, field names) and requires the password to be re-entered for each run. This prevents a silent run with empty credentials that would skip auth-dependent checks.

## State-changing probes

Passive checks run by default. The following require **Allow state-changing probes**:

- Login attempts with supplied credentials.
- SQL-injection login probes.
- Login rate-limit checks.
- Business-logic probes (the `business` module is opt-in and state-changing).
- Any module that sends state-changing requests.

## Target scope and allowlist

The API blocks private, loopback, and internal targets unless the host is in:

- `WEB_SCAN_ALLOWED_HOSTS` in `.env`, or
- the **Allowed extra hosts** field in the UI.

The configured `PUBLIC_BASE_URL` origin is allowed automatically.

Inside the `web-runner` container, `127.0.0.1` refers to the runner itself. To test HelioScan from the runner, use the Compose service name (`http://web`) or `host.docker.internal` for host services. Add the host to the allowlist.

## Application defenses

The `defenses` module fingerprints the target's external defenses:

- WAF/CDN/bot products from distinctive headers and cookies
- Challenge or block pages returned to low-impact XSS, SQLi, and traversal probes
- `429`, `503`, and `Retry-After` rate-limit responses
- Security-header hardening

It records **observations only**, never a vulnerability finding. A blocked probe means that attack class was **not tested**, not that the application is safe. When a WAF or challenge is already visible, the module skips its rate-limit burst so it does not trip a block for later modules.

The report includes an **Application defenses observed** panel with the fingerprint, probe-blocking result, rate-limit result, and present/missing security headers.

## Static web defenses

The source review also inventories static defenses before any dynamic run:

- WAF and CDN configuration
- Bot management and captcha
- Rate limiting (express-rate-limit, express-slow-down, nginx `limit_req`, Apache `mod_ratelimit`, Bucket4j)
- Helmet, CSP, HSTS, frame-ancestors, Referrer-Policy, Permissions-Policy

This is coverage evidence and a positive control inventory, not a finding. It helps explain what may block dynamic testing and prevents calling an untested class safe.

## ffuf and nuclei

- **ffuf** runs a generic content-discovery wordlist. Results are fetched and verified so SPA fallback responses are not reported as exposed files.
- **nuclei** runs fast config-exposure templates (for example Prometheus metrics). Template output is parsed and merged with other exposure findings.
- Nuclei results are deduplicated with config/exposure findings by canonical key.

## Concurrency

Multiple reviews can run web scans at the same time. Each run has its own runner ID and cancellation handle. The default runner limits are 4 GB RAM and 4 CPUs; tune `WEB_RUNNER_MEM_LIMIT` and `WEB_RUNNER_CPUS` for heavier concurrency.

The same review has one web scan result slot, so overlapping runs on the same review are blocked.

## Findings and report

Web findings use:

- `source: "web_scan"`
- `dynamic_validation.kind: "web_scan"`
- WSTG and OWASP mappings
- Evidence, recommendation, confidence, and optional PoC

Findings are merged into the normal Findings tab and the HTML report. The report includes:

- Target and counts.
- WSTG coverage table.
- OWASP Top 10:2021 coverage table.
- Module results, including application defenses.
- An application-defenses panel for WAF/CDN/bot/rate-limit/header observations.

Stale web findings from a previous run are removed when a re-run no longer reproduces them.

## Limitations

- The suite is a first-pass automation, not a replacement for manual testing.
- Login-dependent checks require valid credentials and the state-changing toggle.
- SPA fallbacks and public endpoints are filtered to reduce false positives.
- Nuclei is limited to fast config-exposure templates in the first pass.
- Self-signed HTTPS targets may fail HTTP modules; the browser module ignores TLS errors, but `fetch`-based modules do not.
- WAF and bot-management signatures are heuristic. A blocked probe is an environmental result, not evidence that the application is safe.
- The defenses module does not bypass a WAF; bypass testing is manual and must be explicitly authorized.

## Related pages

- [[Dynamic Verification]]
- [[Findings and Reports]]
- [[Configuration]]
- [[Security Model]]
