// Curated iOS MASTG catalog. IDs are taken from the current OWASP MASTG iOS
// index. Deprecated v1 tests are intentionally omitted; when a v2 replacement
// is not yet available the MASVS category is still reported, but no fake test
// ID is invented.

export const MASTG_IOS_TESTS = [
  { id: "MASTG-TEST-0204", masvs: "MASVS-CRYPTO-2", title: "Insecure Random API Usage", runtime_only: false },
  { id: "MASTG-TEST-0205", masvs: "MASVS-CRYPTO-2", title: "Non-random Sources Usage", runtime_only: false },
  { id: "MASTG-TEST-0206", masvs: "MASVS-PRIVACY-1", title: "Undeclared PII in Network Traffic Capture", runtime_only: true },
  { id: "MASTG-TEST-0212", masvs: "MASVS-CRYPTO-2", title: "Use of Hardcoded Cryptographic Keys in Code", runtime_only: false },
  { id: "MASTG-TEST-0214", masvs: "MASVS-CRYPTO-2", title: "Hardcoded Cryptographic Keys in Files", runtime_only: false },
  { id: "MASTG-TEST-0215", masvs: "MASVS-STORAGE-2", title: "Sensitive Data Not Marked For Backup Exclusion", runtime_only: false },
  { id: "MASTG-TEST-0217", masvs: "MASVS-NETWORK-1", title: "Insecure TLS Protocols Explicitly Allowed in Code", runtime_only: false },
  { id: "MASTG-TEST-0219", masvs: "MASVS-RESILIENCE-1", title: "Testing for Debugging Symbols", runtime_only: false },
  { id: "MASTG-TEST-0220", masvs: "MASVS-RESILIENCE-1", title: "Usage of Outdated Code Signature Format", runtime_only: false },
  { id: "MASTG-TEST-0228", masvs: "MASVS-CODE-1", title: "Position Independent Code (PIC) not Enabled", runtime_only: false },
  { id: "MASTG-TEST-0229", masvs: "MASVS-CODE-1", title: "Stack Canaries Not Enabled", runtime_only: false },
  { id: "MASTG-TEST-0230", masvs: "MASVS-CODE-1", title: "Automatic Reference Counting (ARC) not Enabled", runtime_only: false },
  { id: "MASTG-TEST-0231", masvs: "MASVS-STORAGE-1", title: "References to Logging APIs", runtime_only: false },
  { id: "MASTG-TEST-0232", masvs: "MASVS-CRYPTO-1", title: "Broken Symmetric Encryption Modes", runtime_only: false },
  { id: "MASTG-TEST-0233", masvs: "MASVS-NETWORK-1", title: "Hardcoded HTTP URLs", runtime_only: false },
  { id: "MASTG-TEST-0240", masvs: "MASVS-RESILIENCE-1", title: "Jailbreak Detection in Code", runtime_only: false },
  { id: "MASTG-TEST-0245", masvs: "MASVS-CODE-1", title: "References to Platform Version APIs", runtime_only: false },
  { id: "MASTG-TEST-0247", masvs: "MASVS-AUTH-1", title: "References to APIs for Detecting Secure Screen Lock", runtime_only: false },
  { id: "MASTG-TEST-0258", masvs: "MASVS-STORAGE-1", title: "References to Keyboard Caching Attributes in UI Elements", runtime_only: false },
  { id: "MASTG-TEST-0261", masvs: "MASVS-RESILIENCE-1", title: "Debuggable Entitlement Enabled in the entitlements.plist", runtime_only: false },
  { id: "MASTG-TEST-0266", masvs: "MASVS-AUTH-1", title: "References to APIs for Event-Bound Biometric Authentication", runtime_only: false },
  { id: "MASTG-TEST-0268", masvs: "MASVS-AUTH-1", title: "References to APIs Allowing Fallback to Non-Biometric Authentication", runtime_only: false },
  { id: "MASTG-TEST-0276", masvs: "MASVS-STORAGE-1", title: "Use of the iOS General Pasteboard", runtime_only: false },
  { id: "MASTG-TEST-0299", masvs: "MASVS-STORAGE-1", title: "Data Protection Classes for Files in Private Storage", runtime_only: true },
  { id: "MASTG-TEST-0300", masvs: "MASVS-STORAGE-1", title: "References to APIs for Storing Unencrypted Data in Private Storage", runtime_only: false },
  { id: "MASTG-TEST-0370", masvs: "MASVS-PLATFORM-1", title: "Missing Input Validation in Custom URL Scheme Handlers", runtime_only: false },
  { id: "MASTG-TEST-0388", masvs: "MASVS-STORAGE-1", title: "References to Sensitive Data Stored Unprotected in Shared App Group Containers", runtime_only: false },
  { id: "MASTG-TEST-0395", masvs: "MASVS-PLATFORM-1", title: "Missing Input Validation in Universal Link Handlers", runtime_only: false },
];

const BY_ID = new Map(MASTG_IOS_TESTS.map((test) => [test.id, test]));

const PATTERNS = [
  [/ats|arbitrary loads|insecure http|cleartext|hardcoded http|tls/i, ["MASTG-TEST-0217", "MASTG-TEST-0233"]],
  [/get-task-allow|debuggable entitlement|debugger attachment|debug provisioning/i, ["MASTG-TEST-0261"]],
  [/expired|provisioning profile|code signature|signed/i, ["MASTG-TEST-0220"]],
  [/keychain|file protection|unencrypted|private storage|nsfileprotection/i, ["MASTG-TEST-0300", "MASTG-TEST-0299"]],
  [/app group|shared container|extension/i, ["MASTG-TEST-0388"]],
  [/url scheme|universal link|associated domain/i, ["MASTG-TEST-0370", "MASTG-TEST-0395"]],
  [/pasteboard/i, ["MASTG-TEST-0276"]],
  [/logging|nslog|os_log/i, ["MASTG-TEST-0231"]],
  [/weak crypt|md5|sha-?1|des|3des|rc4|ecb/i, ["MASTG-TEST-0232"]],
  [/random|rand\(|drand48|srand/i, ["MASTG-TEST-0204", "MASTG-TEST-0205"]],
  [/hardcoded|embedded credential|secret|api key|private key/i, ["MASTG-TEST-0212", "MASTG-TEST-0214"]],
  [/jailbreak|frida|cycript|anti-debug|tamper|obfuscat/i, ["MASTG-TEST-0240", "MASTG-TEST-0219"]],
  [/pie|stack canar|arc|hardening/i, ["MASTG-TEST-0228", "MASTG-TEST-0229", "MASTG-TEST-0230"]],
  [/biometric|face id|touch id/i, ["MASTG-TEST-0266", "MASTG-TEST-0268"]],
  [/backup/i, ["MASTG-TEST-0215"]],
  [/privacy|tracking|idfa|att/i, ["MASTG-TEST-0206"]],
  [/keyboard|cache/i, ["MASTG-TEST-0258"]],
  [/webview|javascript bridge|uiwebview/i, []],
];

export function mastgIosForFinding(finding = {}) {
  const text = [
    finding.title,
    finding.category,
    finding.impact,
    finding.recommendation,
    ...(Array.isArray(finding.evidence) ? finding.evidence.map((item) => `${item?.excerpt || ""} ${item?.claim || ""}`) : []),
  ].filter(Boolean).join(" ");
  const selected = [];
  const seen = new Set();
  for (const [pattern, ids] of PATTERNS) {
    if (!pattern.test(text)) continue;
    for (const id of ids) {
      if (!BY_ID.has(id) || seen.has(id)) continue;
      seen.add(id);
      selected.push(BY_ID.get(id));
    }
  }
  return selected;
}

export function mastgIosStaticCoverage(findings = []) {
  const covered = new Map();
  for (const finding of findings) {
    for (const item of Array.isArray(finding.mastg) ? finding.mastg : []) {
      if (item?.id && BY_ID.has(item.id)) covered.set(item.id, item);
    }
  }
  return MASTG_IOS_TESTS.map((test) => ({
    id: test.id,
    title: test.title,
    masvs: test.masvs,
    static: covered.has(test.id) && !test.runtime_only ? "finding" : "not_covered",
    dynamic: test.runtime_only ? "unavailable" : "manual",
    runtime_only: test.runtime_only,
  }));
}

export function mastgIosTestsForFinding(finding) {
  return mastgIosForFinding(finding);
}
