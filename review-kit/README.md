# review-kit

Deterministic reporting and validation support for HelioScan.

The server uses this directory at runtime for:

- APK/AAB static analysis (`scripts/apk-analyze.py`)
- source walking (`scripts/lib.mjs`)
- findings validation (`scripts/validate.mjs`)
- the findings JSON schema (`schema/findings.schema.json`)
- the HTML report template (`templates/`)

## Runtime files

| Path | Purpose |
|------|---------|
| `schema/findings.schema.json` | JSON contract for findings and report metadata. |
| `scripts/apk-analyze.py` | Static Android package analysis. |
| `scripts/lib.mjs` | Shared filesystem and source-walking helpers. |
| `scripts/validate.mjs` | Required fields, unique IDs, paths, line ranges, and excerpt checks. |
| `templates/report.mjs` | Deterministic HTML report renderer. |
| `templates/styles.css` | Self-contained report styles. |
| `templates/filter.js` | Severity filter used by the report. |

## Validation

```bash
node review-kit/scripts/validate.mjs findings.json --repo <repo>
```

## Report rendering

The server renders reports with `templates/report.mjs` through
`server/src/review/report.js`. There is no separate CLI renderer.

## Content rules

- Every finding has at least one evidence item.
- Every evidence path exists and stays inside the repository.
- Line ranges are valid.
- The excerpt exists within the cited line range.
- IDs are unique and match `XX-00`.
- Severity, category, effort, confidence, and status are from fixed sets.
- Counts are computed by the renderer, not typed by the model.
