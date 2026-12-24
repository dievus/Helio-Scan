# Security Model

HelioScan is a local, operator-controlled security testing application. It is designed for authorized testing only.

> [!IMPORTANT]
> Only assess systems you own or have explicit written permission to test.

## Local-first

- The web UI binds to `127.0.0.1`.
- There is no hosted service, telemetry, or external account requirement.
- Data stays in local Docker volumes unless you configure an external LLM provider.

## Isolation

- Static reviews run in isolated scan containers with `CapDrop: ALL`, `no-new-privileges`, a read-only root filesystem, resource limits, and a dedicated workspace.
- Playground sessions use per-session containers and scoped data mounts.
- The Android, browser, and web runners are separate services with bearer tokens. iOS is static-only; there is no iOS runner, emulator, or device execution path.
- iOS packages are parsed in the scan container. Plists, profiles, Mach-O metadata, and strings are read without executing the binary. Raw secrets are sent through a 0600 side channel and never printed in analyzer output.
- Reports are served from the authenticated application origin with a restrictive CSP and a sandboxed iframe.

## Accepted risks

### Runner command execution

The Android and Playground terminals intentionally allow unrestricted host and device commands. This is the purpose of the runners: the operator needs adb, apktool, jadx, Frida, mitmproxy, and shell access. The risk is accepted for authorized local use.

### Docker socket

The API and worker need the Docker socket to create scan and Playground containers. A compromise of the API/worker could abuse that capability. Run HelioScan on a trusted local host, keep the API loopback-only, and do not expose it to untrusted networks.

### Self-signed certificate

The default TLS certificate is self-signed for localhost. Accept the browser warning once, or replace `certs/server.crt` and `certs/server.key` with a trusted certificate for your environment.

### LLM providers

When an external provider is configured, redacted source and task context are sent to that provider. The AI workspace contains no sensitive-file contents: `.env`, private keys, keystores, databases, and logs are replaced with metadata stubs. Detected credentials are replaced with placeholders, and shell, network, edit, and external-directory tools are denied. Secret detection is pattern-based, so an unknown secret format can still reach the model; use deterministic-only mode if you need a hard guarantee. Review your provider's data-handling policy.

## Secret handling

- Secrets are stored encrypted in the [[Vault]].
- Reports, logs, prompts, and artifacts use placeholders and masked previews.
- The secret scanner avoids globally redacting common words; it redacts values that look like credentials and common words only in credential contexts.
- Vault reveal/download is limited to administrators and the project owner and is audited.

## Reporting vulnerabilities

If you find a vulnerability in HelioScan itself, open a private security advisory or contact the maintainer. Do not include live credentials in public issues.

## False positives

If you identify a false positive, open an issue with the finding ID, target, and evidence so it can be reviewed and remediated.

## Related pages

- [[Architecture]]
- [[Vault]]
- [[Configuration]]
- [[Troubleshooting]]
