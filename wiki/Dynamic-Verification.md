# Dynamic Verification

Dynamic verification checks whether a finding is reproducible against an authorized target. It supports HTTP, browser, and SSRF checks.

## What it does

- HTTP verification for findings with a runnable HTTP proof of concept.
- Browser verification for browser-driven findings.
- SSRF callback verification where a target parameter can reach a callback URL.
- Uses an existing proof of concept when available; otherwise builds a class-specific probe.
- Records status, runner, output, reason, and evidence.

## Verification statuses

| Status | Meaning |
|---|---|
| Confirmed | The probe reproduced the issue |
| Not reproduced | The probe did not reproduce the issue |
| Inconclusive | The probe could not determine the result |
| Skipped | The finding is not applicable to the selected target/review |
| Failed | The runner or probe failed |

A skipped result is not a false positive. It means the verifier did not have a runnable path for that finding on this target.

## Target remapping

`DYNAMIC_TARGET_REMAP=1` remaps loopback targets inside runner containers so a finding can be verified against the host service. The configured public origin is used where possible.

## Browser runner

The browser runner starts Chromium on demand. It is separate from the web scan runner. Browser verification can handle self-signed HTTPS and DOM-driven findings.

## HTTP and SSRF

HTTP verification sends the finding's proof of concept or a class-specific request and compares the response. SSRF verification uses a callback listener and checks whether the target reached it.

## Evidence

Dynamic evidence is stored with the review and can be downloaded from the review's **Download evidence** action. The report includes dynamic verification results when present.

## Related pages

- [[Findings and Reports]]
- [[Dynamic Web Scanning]]
- [[Troubleshooting]]
