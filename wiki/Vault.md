# Vault

The Vault stores secrets found during review so they can be reviewed and rotated without leaking into
reports, logs, or AI prompts. Static Android reviews include credentials found in decoded
`res/values/*.xml` and `assets` alongside DEX string hits; resource entries link back to the decoded
source line.

## What is captured

- Private keys and certificate material.
- Cloud and SaaS tokens.
- JWTs, bearer tokens, basic auth, and connection-string passwords.
- Assignment and query-parameter secrets.
- High-entropy values in sensitive contexts.
- Runtime credentials captured during dynamic verification and Android testing.

## Encryption

Vault entries are encrypted with `VAULT_MASTER_KEY` (32 bytes base64 or 64 hex) or a local `DATA_DIR/vault.key` generated with `0600` permissions.

For shared or production installs, set a stable key and back it up separately from the database. Without the key, entries cannot be decrypted.

## Masking and placeholders

Values are stored encrypted. Reports, logs, prompts, and artifacts use:

- A stable placeholder such as `[VAULT:SEC-01]` or `[REDACTED:SEC-01]`.
- A masked preview such as `s3****t!`.

The original value is only available through an authorized reveal/download action.

## Reveal and download

Only administrators and the project owner can reveal values. Reveal, download, delete, and clear actions are audited.

## Capture sources

- Static source and configuration files.
- Package/DEX strings.
- Runtime dynamic verification output.
- Android device and API captures.
- Environment audits.

## Backups

Back up the database and the vault key together. A database backup without the key cannot decrypt entries. A key without the database is also insufficient.

## Related pages

- [[Configuration]]
- [[Security Model]]
- [[Findings and Reports]]
