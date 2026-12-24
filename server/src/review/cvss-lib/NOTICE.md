CVSS calculations are vendored from @pandatix/js-cvss 0.4.4 (MIT).
Source: https://github.com/pandatix/js-cvss
The only modification is the import extension (./errors.mjs) so Node can load
the files as ES modules without rewriting the upstream algorithms.
