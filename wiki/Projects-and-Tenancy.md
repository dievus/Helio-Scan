# Projects and Tenancy

HelioScan uses a single local workspace. It does not use organizations, invitations, billing, or self-signup.

## Workspace

The first-run setup creates the workspace name and the first administrator. The setup endpoint is permanently disabled afterward.

## Users and roles

| Role | Capabilities |
|---|---|
| `member` | Create and manage their own projects and reviews |
| `administrator` | Manage users, all projects/reviews, settings, runners, Playground, and the Vault |

Administrators can:

- Create users with a temporary password.
- Change roles.
- Disable/enable accounts.
- Reset passwords.
- Delete accounts.

The last active administrator cannot be disabled or deleted. A user who owns projects must have those projects removed or reassigned before deletion.

## Projects

A project groups related reviews and settings:

- Project name, client, app name.
- Repository URL and branch.
- Start/due dates.
- Engagement notes.
- Default scan speed.
- AI-only/deterministic preference.
- Project metadata.

Reviews inherit project metadata and can be rerun from the retained source.

## Review lifecycle

```text
draft -> queued -> extracting -> collecting -> auditing -> syntax
      -> analyzing/llm -> enriching -> validating -> report -> completed
```

A review can be cancelled, paused/resumed, restarted, or rerun from its source. Failed reviews keep their logs and upload for retry.

Uploads are fingerprinted with SHA-256. A new review or rerun in the same project compares its source hash with prior versions. Identical source reuses cached decompilation, resource decoding, APK/iOS facts, package inventory, request map, and web-defense inventory. Every scan still runs all vulnerability identification fresh — dependency/application advisories, syntax checks, opengrep SAST, route controls, malware checks, deterministic rules, AI analysis, enrichment, validation, and rendering — so repeated scans of the same source can be compared for consistency. Pass `fresh: true` on start/rerun to bypass cached facts.

## Access control

- Members can access their projects and reviews.
- Administrators can access everything.
- Review reports and findings are served through authenticated API routes.
- Reports are served from the authenticated application origin with a dedicated CSP.

## Deleting data

Deleting a review removes its review directory, workspace, and vault entries. The original upload is removed with the review. Test reviews can be deleted from the review page or the API.

## Related pages

- [[Getting Started]]
- [[API and Automation]]
- [[Findings and Reports]]
