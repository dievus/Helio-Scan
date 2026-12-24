// Generic APK capability checks. These are useful as baseline coverage but
// are not specific vulnerabilities: nearly every app references logging,
// contacts, storage, clipboard, SDKs, and old platform APIs. Marking them
// separately stops the findings list from looking identical for every APK.
//
// Vulnerability-shaped APK rules (trust-all, dynamic code, JS bridge, SQL
// injection, world-readable storage, etc.) stay in the findings list so
// purposely vulnerable and high-signal packages are not under-reported.

const BASELINE_RULES = new Set([
  "det.apk.logging",
  "det.apk.pii_logging",
  "det.app.weak_crypto",
  "det.apk.weak_crypto",
  "det.apk.weak_tls",
  "det.apk.min_sdk",
  "det.apk.device_ids",
  "det.apk.license",
  "det.apk.staging",
  "det.apk.insecure_random",
  "det.apk.temp_files",
  "det.apk.clipboard",
  "det.apk.sdks",
  "det.apk.external_storage",
  "det.apk.permissions",
  "det.apk.high_value_assets",
  "det.apk.predictable_key",
  "det.apk.pinning",
  "det.apk.command",
  "det.apk.sms",
  "det.apk.contacts",
  "det.apk.loopback",
]);

const BASELINE_TITLES = [
  /^APK references /i,
  /^APK reads persistent device identifiers/i,
  /^APK supports outdated Android versions/i,
  /^APK reads or writes external storage/i,
  /^APK contains development-oriented manifest flags/i,
  /^Client-side license or premium check detected/i,
  /^High-value assets are packaged in the APK/i,
  /^Logging APIs and PII strings are present together/i,
  /^Legacy TLS\/SSL protocol identifiers are present/i,
  /^Legacy TLS protocol names are present/i,
  /^Staging or development endpoint is referenced/i,
  /^Build properties co-occur with key derivation APIs/i,
  /^Sensitive Android permissions lack documented purpose limitation/i,
  /^Analytics and advertising SDKs can collect personal data/i,
  /^Third-party SDKs and telemetry libraries detected/i,
  /^APK references contacts provider APIs/i,
  /^APK contains emulator or loopback network addresses/i,
];

// Titles that look inventory-shaped ("APK references …") but are specific
// vulnerability candidates and must stay in findings.
const PROMOTE_TITLES = [
  /^APK references trust-all/i,
  /^Trust-all TLS certificate validation is implemented/i,
  /^APK enables JavaScript in WebView/i,
  /^APK contains potentially risky WebView/i,
  /^WebView exposes a native JavaScript bridge/i,
  /^WebView loads content with JavaScript enabled/i,
  /^WebView allows mixed content/i,
  /^Dynamic code loading/i,
  /^SQL (?:statement|query) is built with string concatenation/i,
  /^SQL statement uses a non-literal query argument/i,
  /^Raw SQL query is built with string concatenation/i,
  /^Insecure world-readable/i,
  /^World-readable (?:SharedPreferences|local storage|file)/i,
  /^Sensitive data stored in plaintext SharedPreferences/i,
  /^Sensitive value is placed in a URL query/i,
  /^Shell command (?:uses a non-literal argument|is built with string concatenation)/i,
  /^Network security config permits cleartext traffic/i,
  /^Network security config trusts user-installed CAs/i,
  /^WebView allows file-URL cross-origin access/i,
  /^Local file is made world-readable/i,
  /^Credentials written to a temporary file/i,
  /^Password field may be cached by the keyboard/i,
];

const SOURCE_EVIDENCE = /\.(?:java|kt|kts|js|jsx|ts|tsx|mjs|cjs|py|rb|php|go|cs|swift)$/i;
const DECOMPILED_PATH = /(?:^|\/)_decompiled\//i;

function hasSourceEvidence(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  return evidence.some((item) => {
    const path = String(item?.path || "");
    return DECOMPILED_PATH.test(path) || SOURCE_EVIDENCE.test(path);
  });
}

function isInventoryTitle(title) {
  return /^APK references /i.test(title) || /\bco-?occur\b/i.test(title);
}

export function markBaselineFindings(findings) {
  let marked = 0;
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || finding.baseline || finding.false_positive) continue;
    // A finding produced or promoted by the AI, or backed by runtime/effect
    // evidence, is a result, not a blind baseline check.
    if (["llm", "ai", "opencode", "agent"].includes(String(finding.source || "").toLowerCase())) continue;
    if (finding.impact_status === "demonstrated") continue;
    if (finding.dynamic_validation || finding.android_scan_validation) continue;
    const rule = String(finding.rule_id || "");
    const title = String(finding.title || "");
    if (PROMOTE_TITLES.some((pattern) => pattern.test(title))) continue;
    if (hasSourceEvidence(finding) && !isInventoryTitle(title)) continue;
    if (finding.promoted || finding.apk_promoted) continue;
    if (BASELINE_RULES.has(rule) || BASELINE_TITLES.some((pattern) => pattern.test(title))) {
      finding.baseline = true;
      finding.baseline_group = "apk";
      marked += 1;
    }
  }
  return marked;
}
