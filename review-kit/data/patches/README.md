# Application advisory patches

Drop vendor patch files here when you want the review to correlate a detected
application version with the actual fix diff.

Naming:

```text
CVE-YYYY-NNNNN.patch
CVE-YYYY-NNNNN.diff
```

The application CVE finding includes the first 120 lines of a matching patch in
its `patch_context` field. This lets the reviewer compare the vulnerable code
against the fixed code instead of relying only on the version range.

Patch files are optional. The deterministic version check and the OSV advisory
lookup work without them.
