export const MASTG_TESTS = [
  { id: "MASTG-TEST-0001", masvs: "MASVS-STORAGE-1", title: "Testing Local Storage for Sensitive Data", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0003", masvs: "MASVS-STORAGE-1", title: "Testing Logs for Sensitive Data", modules: ["storage", "storage_deep", "logging", "crashes"], automated: true },
  { id: "MASTG-TEST-0004", masvs: "MASVS-PRIVACY-1", title: "Determining Whether Sensitive Data Is Shared with Third Parties via Embedded Services", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0009", masvs: "MASVS-STORAGE-2", title: "Testing Backups for Sensitive Data", modules: ["backup"], automated: true },
  { id: "MASTG-TEST-0200", masvs: "MASVS-STORAGE-1", title: "Files Written to External Storage", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0201", masvs: "MASVS-STORAGE-1", title: "Runtime Use of APIs to Access External Storage", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0202", masvs: "MASVS-STORAGE-1", title: "References to APIs and Permissions for Accessing External Storage", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0203", masvs: "MASVS-STORAGE-1", title: "Runtime Use of Logging APIs", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0207", masvs: "MASVS-STORAGE-1", title: "Runtime Storage of Unencrypted Data in the App Sandbox", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0216", masvs: "MASVS-STORAGE-2", title: "Sensitive Data Not Excluded From Backup", modules: ["backup"], automated: true },
  { id: "MASTG-TEST-0231", masvs: "MASVS-STORAGE-1", title: "References to Logging APIs", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0262", masvs: "MASVS-STORAGE-2", title: "References to Backup Configurations Not Excluding Sensitive Data", modules: ["backup"], automated: true },
  { id: "MASTG-TEST-0287", masvs: "MASVS-STORAGE-1", title: "Runtime Storage of Unencrypted Data via the SharedPreferences API", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0013", masvs: "MASVS-CRYPTO-1", title: "Testing Symmetric Cryptography", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0014", masvs: "MASVS-CRYPTO-1", title: "Testing the Configuration of Cryptographic Standard Algorithms", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0015", masvs: "MASVS-CRYPTO-2", title: "Testing the Purposes of Keys", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0016", masvs: "MASVS-CRYPTO-2", title: "Testing Random Number Generation", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0204", masvs: "MASVS-CRYPTO-2", title: "Insecure Random API Usage", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0205", masvs: "MASVS-CRYPTO-2", title: "Non-random Sources Usage", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0208", masvs: "MASVS-CRYPTO-2", title: "Insufficient Key Sizes", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0212", masvs: "MASVS-CRYPTO-2", title: "Use of Hardcoded Cryptographic Keys in Code", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0221", masvs: "MASVS-CRYPTO-1", title: "Broken Symmetric Encryption Algorithms", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0232", masvs: "MASVS-CRYPTO-1", title: "Broken Symmetric Encryption Modes", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0350", masvs: "MASVS-CRYPTO-1", title: "Runtime Use of Broken Symmetric Encryption Modes", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0019", masvs: "MASVS-NETWORK-1", title: "Testing Data Encryption on the Network", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0020", masvs: "MASVS-NETWORK-1", title: "Testing the TLS Settings", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0021", masvs: "MASVS-NETWORK-1", title: "Testing Endpoint Identity Verification", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0022", masvs: "MASVS-NETWORK-2", title: "Testing Custom Certificate Stores and Certificate Pinning", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0023", masvs: "MASVS-NETWORK-1", title: "Testing the Security Provider", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0217", masvs: "MASVS-NETWORK-1", title: "Insecure TLS Protocols Explicitly Allowed in Code", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0218", masvs: "MASVS-NETWORK-1", title: "Insecure TLS Protocols in Network Traffic", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0233", masvs: "MASVS-NETWORK-1", title: "Hardcoded HTTP URLs", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0234", masvs: "MASVS-NETWORK-1", title: "Missing Implementation of Server Hostname Verification with SSLSockets", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0235", masvs: "MASVS-NETWORK-1", title: "Android App Configurations Allowing Cleartext Traffic", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0236", masvs: "MASVS-NETWORK-1", title: "Cleartext Traffic Observed on the Network", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0238", masvs: "MASVS-NETWORK-1", title: "Runtime Use of Network APIs Transmitting Cleartext Traffic", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0242", masvs: "MASVS-NETWORK-2", title: "Missing Certificate Pinning in Network Security Configuration", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0244", masvs: "MASVS-NETWORK-2", title: "Missing Certificate Pinning in Network Traffic", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0282", masvs: "MASVS-NETWORK-1", title: "Unsafe Custom Trust Evaluation", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0283", masvs: "MASVS-NETWORK-1", title: "Incorrect Implementation of Server Hostname Verification", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0284", masvs: "MASVS-NETWORK-1", title: "Incorrect SSL Error Handling in WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0285", masvs: "MASVS-NETWORK-1", title: "Outdated Android Version Allowing Trust in User-Provided CAs", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0286", masvs: "MASVS-NETWORK-1", title: "Network Security Configuration Allowing Trust in User-Provided CAs", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0295", masvs: "MASVS-NETWORK-1", title: "GMS Security Provider Not Updated", modules: ["network", "api_calls", "idor", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0007", masvs: "MASVS-PLATFORM-1", title: "Determining Whether Sensitive Stored Data Has Been Exposed via IPC Mechanisms", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0024", masvs: "MASVS-PRIVACY-2", title: "Testing for App Permissions", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0026", masvs: "MASVS-PLATFORM-1", title: "Testing Implicit Intents", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0028", masvs: "MASVS-PLATFORM-3", title: "Testing Deep Links", modules: ["deep_links"], automated: true },
  { id: "MASTG-TEST-0029", masvs: "MASVS-PLATFORM-1", title: "Testing for Sensitive Functionality Exposure Through IPC", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0030", masvs: "MASVS-PLATFORM-1", title: "Testing for Vulnerable Implementation of PendingIntent", modules: ["components", "pending_intents"], automated: false },
  { id: "MASTG-TEST-0031", masvs: "MASVS-PLATFORM-2", title: "Testing JavaScript Execution in WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0032", masvs: "MASVS-PLATFORM-2", title: "Testing WebView Protocol Handlers", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0033", masvs: "MASVS-PLATFORM-2", title: "Testing for Java Objects Exposed Through WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0037", masvs: "MASVS-PLATFORM-2", title: "Testing WebViews Cleanup", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0250", masvs: "MASVS-PLATFORM-2", title: "References to Content Provider Access in WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0251", masvs: "MASVS-PLATFORM-2", title: "Runtime Use of Content Provider Access APIs in WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0252", masvs: "MASVS-PLATFORM-2", title: "References to Local File Access in WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0253", masvs: "MASVS-PLATFORM-2", title: "Runtime Use of Local File Access APIs in WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0334", masvs: "MASVS-PLATFORM-2", title: "Native Code Exposed Through WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0355", masvs: "MASVS-PLATFORM-1", title: "References to Unauthorized Database Access through Content Providers", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0356", masvs: "MASVS-PLATFORM-1", title: "Runtime Verification of Unauthorized Database Access through Content Providers", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0357", masvs: "MASVS-PLATFORM-1", title: "References to Oversharing of File-Based Content Providers", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0364", masvs: "MASVS-PLATFORM-1", title: "Exported And Unprotected Activities That Expose Sensitive Functionality", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0365", masvs: "MASVS-PLATFORM-1", title: "Exported And Unprotected Services That Expose Sensitive Functionality", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0366", masvs: "MASVS-PLATFORM-1", title: "Exported And Unprotected Broadcast Receivers That Expose Sensitive Functionality", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0381", masvs: "MASVS-PLATFORM-1", title: "References to Insecure PendingIntent Creation", modules: ["components", "pending_intents"], automated: false },
  { id: "MASTG-TEST-0393", masvs: "MASVS-PLATFORM-3", title: "Use of Unverified App Links", modules: ["deep_links"], automated: true },
  { id: "MASTG-TEST-0394", masvs: "MASVS-PLATFORM-3", title: "Missing Input Validation in Custom URL Scheme Handlers", modules: ["deep_links"], automated: true },
  { id: "MASTG-TEST-0002", masvs: "MASVS-CODE-4", title: "Testing Local Storage for Input Validation", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0025", masvs: "MASVS-CODE-4", title: "Testing for Injection Flaws", modules: ["components", "pending_intents"], automated: true },
  { id: "MASTG-TEST-0027", masvs: "MASVS-CODE-1", title: "Testing for URL Loading in WebViews", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0034", masvs: "MASVS-CODE-1", title: "Testing Object Persistence", modules: ["components", "pending_intents"], automated: false },
  { id: "MASTG-TEST-0036", masvs: "MASVS-CODE-1", title: "Testing Enforced Updating", modules: ["components", "pending_intents"], automated: false },
  { id: "MASTG-TEST-0042", masvs: "MASVS-CODE-1", title: "Checking for Weaknesses in Third Party Libraries", modules: ["native", "native_hooks", "library_load"], automated: true },
  { id: "MASTG-TEST-0043", masvs: "MASVS-CODE-1", title: "Memory Corruption Bugs", modules: ["crashes", "native"], automated: true },
  { id: "MASTG-TEST-0044", masvs: "MASVS-CODE-1", title: "Make Sure That Free Security Features Are Activated", modules: ["native", "native_hooks", "library_load"], automated: true },
  { id: "MASTG-TEST-0222", masvs: "MASVS-CODE-1", title: "Position Independent Code (PIC) Not Enabled", modules: ["native", "native_hooks", "library_load"], automated: true },
  { id: "MASTG-TEST-0223", masvs: "MASVS-CODE-1", title: "Stack Canaries Not Enabled", modules: ["native", "native_hooks", "library_load"], automated: true },
  { id: "MASTG-TEST-0245", masvs: "MASVS-CODE-1", title: "References to Platform Version APIs", modules: ["native", "native_hooks", "library_load"], automated: true },
  { id: "MASTG-TEST-0272", masvs: "MASVS-CODE-1", title: "Identify Dependencies with Known Vulnerabilities in the Android Project", modules: ["native", "native_hooks", "library_load"], automated: true },
  { id: "MASTG-TEST-0274", masvs: "MASVS-CODE-1", title: "Dependencies with Known Vulnerabilities in the App's SBOM", modules: ["native", "native_hooks", "library_load", "supply_chain"], automated: true },
  // Current MASTG Android index additions. These close the MASVS-AUTH,
  // MASVS-RESILIENCE, privacy, and newer storage/crypto/platform gaps.
  { id: "MASTG-TEST-0304", masvs: "MASVS-STORAGE-1", title: "Sensitive Data Stored Unencrypted via SQLite", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0305", masvs: "MASVS-STORAGE-1", title: "Sensitive Data Stored Unencrypted via DataStore", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0306", masvs: "MASVS-STORAGE-1", title: "Sensitive Data Stored Unencrypted via Android Room DB", modules: ["storage", "storage_deep"], automated: true },
  { id: "MASTG-TEST-0307", masvs: "MASVS-CRYPTO-2", title: "References to Asymmetric Key Pairs Used For Multiple Purposes", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0308", masvs: "MASVS-CRYPTO-2", title: "Runtime Use of Asymmetric Key Pairs Used For Multiple Purposes", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0309", masvs: "MASVS-CRYPTO-2", title: "References to Reused Initialization Vectors in Symmetric Encryption", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0310", masvs: "MASVS-CRYPTO-2", title: "Runtime Use of Reused Initialization Vectors in Symmetric Encryption", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0312", masvs: "MASVS-CRYPTO-1", title: "References to Explicit Security Provider in Cryptographic APIs", modules: ["crypto"], automated: true },
  { id: "MASTG-TEST-0326", masvs: "MASVS-AUTH-2", title: "References to APIs Allowing Fallback to Non-Biometric Authentication", modules: ["java_hooks", "method_tamper"], automated: false },
  { id: "MASTG-TEST-0327", masvs: "MASVS-AUTH-2", title: "References to APIs for Event-Bound Biometric Authentication", modules: ["java_hooks", "method_tamper"], automated: false },
  { id: "MASTG-TEST-0328", masvs: "MASVS-AUTH-2", title: "References to APIs Detecting Biometric Enrollment Changes", modules: ["java_hooks", "method_tamper"], automated: false },
  { id: "MASTG-TEST-0329", masvs: "MASVS-AUTH-3", title: "References to APIs Enforcing Authentication without Explicit User Action", modules: ["java_hooks", "method_tamper"], automated: false },
  { id: "MASTG-TEST-0330", masvs: "MASVS-AUTH-2", title: "References to APIs for Keys used in Biometric Authentication with Extended Validity Duration", modules: ["java_hooks", "method_tamper"], automated: false },
  { id: "MASTG-TEST-0237", masvs: "MASVS-NETWORK-1", title: "Cross-Platform Framework Configurations Allowing Cleartext Traffic", modules: ["network", "api_calls", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0239", masvs: "MASVS-NETWORK-1", title: "Using low-level APIs (e.g. Socket) to set up a custom HTTP connection", modules: ["network", "api_calls", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0243", masvs: "MASVS-NETWORK-2", title: "Expired Certificate Pins in the Network Security Configuration", modules: ["network", "ssl_pinning"], automated: true },
  { id: "MASTG-TEST-0258", masvs: "MASVS-PLATFORM-3", title: "References to Keyboard Caching Attributes in UI Elements", modules: ["clipboard", "screenshot"], automated: false },
  { id: "MASTG-TEST-0289", masvs: "MASVS-PLATFORM-3", title: "Runtime Verification of Sensitive Content Exposure in Screenshots During App Backgrounding", modules: ["screenshot"], automated: true },
  { id: "MASTG-TEST-0291", masvs: "MASVS-PLATFORM-3", title: "References to Screen Capturing Prevention APIs", modules: ["screenshot"], automated: true },
  { id: "MASTG-TEST-0292", masvs: "MASVS-PLATFORM-3", title: "setRecentsScreenshotEnabled Not Used to Prevent Screenshots When Backgrounded", modules: ["screenshot"], automated: true },
  { id: "MASTG-TEST-0293", masvs: "MASVS-PLATFORM-3", title: "setSecure Not Used to Prevent Screenshots in SurfaceViews", modules: ["screenshot"], automated: true },
  { id: "MASTG-TEST-0294", masvs: "MASVS-PLATFORM-3", title: "SecureOn Not Used to Prevent Screenshots in Compose Dialogs", modules: ["screenshot"], automated: true },
  { id: "MASTG-TEST-0315", masvs: "MASVS-PLATFORM-3", title: "Sensitive Data Exposed via Notifications", modules: ["pending_intents"], automated: false },
  { id: "MASTG-TEST-0316", masvs: "MASVS-PLATFORM-3", title: "App Exposing User Authentication Data in Text Input Fields", modules: ["clipboard", "screenshot"], automated: false },
  { id: "MASTG-TEST-0320", masvs: "MASVS-PLATFORM-2", title: "WebViews Not Cleaning Up Sensitive Data", modules: ["webview"], automated: true },
  { id: "MASTG-TEST-0224", masvs: "MASVS-RESILIENCE-1", title: "Usage of Insecure APK Signature Version", modules: ["bypass", "supply_chain"], automated: true },
  { id: "MASTG-TEST-0225", masvs: "MASVS-RESILIENCE-1", title: "Usage of Insecure APK Signature Key Size", modules: ["bypass", "supply_chain"], automated: true },
  { id: "MASTG-TEST-0226", masvs: "MASVS-RESILIENCE-1", title: "Debuggable Flag Enabled in the AndroidManifest", modules: ["bypass"], automated: true },
  { id: "MASTG-TEST-0227", masvs: "MASVS-RESILIENCE-1", title: "Debugging Enabled for WebViews", modules: ["webview", "bypass"], automated: true },
  { id: "MASTG-TEST-0247", masvs: "MASVS-RESILIENCE-1", title: "References to APIs for Detecting Secure Screen Lock", modules: ["method_tamper", "bypass"], automated: true },
  { id: "MASTG-TEST-0249", masvs: "MASVS-RESILIENCE-1", title: "Runtime Use of Secure Screen Lock Detection APIs", modules: ["method_tamper", "bypass"], automated: true },
  { id: "MASTG-TEST-0263", masvs: "MASVS-RESILIENCE-2", title: "Logging of StrictMode Violations", modules: ["crashes", "logging"], automated: true },
  { id: "MASTG-TEST-0264", masvs: "MASVS-RESILIENCE-2", title: "Runtime Use of StrictMode APIs", modules: ["crashes", "logging"], automated: true },
  { id: "MASTG-TEST-0265", masvs: "MASVS-RESILIENCE-2", title: "References to StrictMode APIs", modules: ["crashes"], automated: true },
  { id: "MASTG-TEST-0288", masvs: "MASVS-RESILIENCE-3", title: "Debugging Symbols in Native Binaries", modules: ["native"], automated: true },
  { id: "MASTG-TEST-0324", masvs: "MASVS-RESILIENCE-4", title: "References to Root Detection Mechanisms", modules: ["bypass"], automated: true },
  { id: "MASTG-TEST-0325", masvs: "MASVS-RESILIENCE-4", title: "Runtime Use of Root Detection Techniques", modules: ["bypass"], automated: true },
  { id: "MASTG-TEST-0206", masvs: "MASVS-PRIVACY-1", title: "Undeclared PII in Network Traffic Capture", modules: ["network", "api_calls"], automated: true },
  { id: "MASTG-TEST-0254", masvs: "MASVS-PRIVACY-2", title: "Dangerous App Permissions", modules: ["components", "telephony"], automated: false },
  { id: "MASTG-TEST-0255", masvs: "MASVS-PRIVACY-2", title: "Permission Requests Not Minimized", modules: ["components", "telephony"], automated: false },
  { id: "MASTG-TEST-0256", masvs: "MASVS-PRIVACY-2", title: "Missing Permission Rationale", modules: ["components", "telephony"], automated: false },
  { id: "MASTG-TEST-0257", masvs: "MASVS-PRIVACY-2", title: "Not Resetting Unused Permissions", modules: ["components", "telephony"], automated: false },
  { id: "MASTG-TEST-0318", masvs: "MASVS-PRIVACY-2", title: "References to SDK APIs Known to Handle Sensitive User Data", modules: ["supply_chain", "telephony"], automated: true },
  { id: "MASTG-TEST-0319", masvs: "MASVS-PRIVACY-2", title: "Runtime Use of SDK APIs Known to Handle Sensitive User Data", modules: ["supply_chain", "telephony", "api_calls"], automated: true },
];

const BY_ID = new Map(MASTG_TESTS.map((test) => [test.id, test]));

// Tests that require observing the running app. They stay in the dynamic
// suite, but they must not be reported as static findings just because a
// related static finding exists.
export const MASTG_RUNTIME_ONLY = new Set([
  "MASTG-TEST-0019",
  "MASTG-TEST-0201",
  "MASTG-TEST-0203",
  "MASTG-TEST-0207",
  "MASTG-TEST-0218",
  "MASTG-TEST-0236",
  "MASTG-TEST-0238",
  "MASTG-TEST-0244",
  "MASTG-TEST-0251",
  "MASTG-TEST-0253",
  "MASTG-TEST-0287",
  "MASTG-TEST-0350",
  "MASTG-TEST-0356",
  "MASTG-TEST-0206",
  "MASTG-TEST-0216",
  "MASTG-TEST-0249",
  "MASTG-TEST-0263",
  "MASTG-TEST-0264",
  "MASTG-TEST-0289",
  "MASTG-TEST-0308",
  "MASTG-TEST-0310",
  "MASTG-TEST-0319",
  "MASTG-TEST-0320",
  "MASTG-TEST-0325",
]);

export function mastgTestsForModule(moduleId) {
  const coverage = MASTG_MODULE_COVERAGE[moduleId] || {};
  return [...(coverage.automated || []), ...(coverage.partial || [])]
    .map((id) => BY_ID.get(id))
    .filter(Boolean);
}

export function mastgForFinding(finding = {}) {
  const evidenceText = Array.isArray(finding.evidence)
    ? finding.evidence.map((item) => `${item?.excerpt || ""} ${item?.claim || ""}`).join(" ")
    : "";
  const text = [
    finding.title,
    finding.category,
    finding.impact,
    finding.recommendation,
    evidenceText,
  ].filter(Boolean).join(" ");
  const patterns = [
    [/content provider|provider|database access|sql injection|raw sql|sqlite/i, ["MASTG-TEST-0355", "MASTG-TEST-0356", "MASTG-TEST-0357", "MASTG-TEST-0025", "MASTG-TEST-0002"]],
    [/exported|component|ipc|service|receiver/i, ["MASTG-TEST-0364", "MASTG-TEST-0365", "MASTG-TEST-0366", "MASTG-TEST-0026", "MASTG-TEST-0029"]],
    [/deep.?link|browsable|url scheme|app link|intent filter/i, ["MASTG-TEST-0028", "MASTG-TEST-0393", "MASTG-TEST-0394"]],
    [/url forwarding|untrusted url|url extra|url loading|open redirect|redirect target/i, ["MASTG-TEST-0027", "MASTG-TEST-0029", "MASTG-TEST-0394"]],
    [/webview|javascript bridge|javascript interface/i, ["MASTG-TEST-0031", "MASTG-TEST-0032", "MASTG-TEST-0033", "MASTG-TEST-0037", "MASTG-TEST-0250", "MASTG-TEST-0252", "MASTG-TEST-0334"]],
    [/webview.*file|file access|universal access|local file/i, ["MASTG-TEST-0252", "MASTG-TEST-0253"]],
    [/webview.*ssl|ssl error|onreceivedsslerror/i, ["MASTG-TEST-0284"]],
    [/backup/i, ["MASTG-TEST-0009", "MASTG-TEST-0216", "MASTG-TEST-0262"]],
    [/external storage|shared storage|sdcard/i, ["MASTG-TEST-0200", "MASTG-TEST-0202"]],
    [/logging|log output|log line|logcat/i, ["MASTG-TEST-0003", "MASTG-TEST-0231"]],
    [/clipboard/i, ["MASTG-TEST-0007"]],
    [/secret|credential|hardcoded key|keystore|key material/i, ["MASTG-TEST-0001", "MASTG-TEST-0212", "MASTG-TEST-0015", "MASTG-TEST-0208"]],
    [/cleartext|hardcoded ip|loopback|emulator address|http url/i, ["MASTG-TEST-0233", "MASTG-TEST-0235", "MASTG-TEST-0236"]],
    [/trust.?all|hostname verif|certificate validation|pinning|tls|security provider/i, ["MASTG-TEST-0020", "MASTG-TEST-0021", "MASTG-TEST-0022", "MASTG-TEST-0023", "MASTG-TEST-0242", "MASTG-TEST-0282", "MASTG-TEST-0283", "MASTG-TEST-0285", "MASTG-TEST-0286", "MASTG-TEST-0295"]],
    [/weak crypt|md5|sha-?1|ecb|des\b|symmetric|encryption mode/i, ["MASTG-TEST-0013", "MASTG-TEST-0014", "MASTG-TEST-0221", "MASTG-TEST-0232"]],
    [/insecure random|random number|non-random/i, ["MASTG-TEST-0016", "MASTG-TEST-0204", "MASTG-TEST-0205"]],
    [/raw sql|sqlite|sql injection|injection/i, ["MASTG-TEST-0025", "MASTG-TEST-0002"]],
    [/dynamic code|dexclassloader|command exec|runtime.exec|processbuilder/i, ["MASTG-TEST-0043"]],
    [/native|jni|elf|stack canar|pic\b/i, ["MASTG-TEST-0222", "MASTG-TEST-0223", "MASTG-TEST-0042", "MASTG-TEST-0043"]],
    [/debuggable|debug certificate|test.?only|root|tamper/i, ["MASTG-TEST-0044"]],
    [/min.?sdk|outdated android/i, ["MASTG-TEST-0245", "MASTG-TEST-0285"]],
    [/sdk|tracker|analytics|advertis|privacy/i, ["MASTG-TEST-0004"]],
    [/permission/i, ["MASTG-TEST-0024"]],
    [/crash|anr/i, ["MASTG-TEST-0043"]],
    [/pending.?intent/i, ["MASTG-TEST-0030", "MASTG-TEST-0381"]],
    [/idor|object reference|authorization bypass/i, ["MASTG-TEST-0025", "MASTG-TEST-0355"]],
    [/token|jwt|bearer|session token/i, ["MASTG-TEST-0016", "MASTG-TEST-0232"]],
    [/hook|frida|tamper|instrument/i, ["MASTG-TEST-0044"]],
    [/serializ|object persistence|deserial/i, ["MASTG-TEST-0034"]],
    [/update|installer|install package/i, ["MASTG-TEST-0036"]],
    [/dependency|sbom|third.?party librar/i, ["MASTG-TEST-0042", "MASTG-TEST-0272", "MASTG-TEST-0274"]],
    [/biometric|fingerprint|face.?id|biometricprompt/i, ["MASTG-TEST-0326", "MASTG-TEST-0327", "MASTG-TEST-0328", "MASTG-TEST-0329", "MASTG-TEST-0330"]],
    [/signature version|signing key|apk signature|signing scheme/i, ["MASTG-TEST-0224", "MASTG-TEST-0225"]],
    [/debuggable|webview debug|debugging enabled/i, ["MASTG-TEST-0226", "MASTG-TEST-0227"]],
    [/strictmode|strict mode/i, ["MASTG-TEST-0263", "MASTG-TEST-0264", "MASTG-TEST-0265"]],
    [/root detection|emulator detection|tamper detection/i, ["MASTG-TEST-0324", "MASTG-TEST-0325"]],
    [/screenshot|screen capture|flag_secure|recents screenshot/i, ["MASTG-TEST-0289", "MASTG-TEST-0291", "MASTG-TEST-0292", "MASTG-TEST-0293", "MASTG-TEST-0294"]],
    [/notification.*(sensitive|content)|sensitive.*notification/i, ["MASTG-TEST-0315"]],
    [/keyboard.?cach|input field.*auth|autofill/i, ["MASTG-TEST-0258", "MASTG-TEST-0316"]],
    [/permission.*(minimi|rationale|reset|dangerous)/i, ["MASTG-TEST-0254", "MASTG-TEST-0255", "MASTG-TEST-0256", "MASTG-TEST-0257"]],
    [/sdk.*(sensitive|user data)|tracker.*(sensitive|pii)/i, ["MASTG-TEST-0318", "MASTG-TEST-0319"]],
    [/datastore|room db|sqlite.*unencrypted|unencrypted.*sqlite/i, ["MASTG-TEST-0304", "MASTG-TEST-0305", "MASTG-TEST-0306"]],
    [/initialization vector|reused iv|iv reuse/i, ["MASTG-TEST-0309", "MASTG-TEST-0310"]],
    [/key pair.*purpose|asymmetric key.*purpose/i, ["MASTG-TEST-0307", "MASTG-TEST-0308"]],
    [/security provider.*explicit|explicit security provider/i, ["MASTG-TEST-0312"]],
    [/pii.*(traffic|network)|undeclared.*(pii|data)/i, ["MASTG-TEST-0206"]],
  ];
  const matches = patterns.filter(([pattern]) => pattern.test(text)).flatMap(([, ids]) => ids);
  const selected = matches.length ? matches : ["MASTG-TEST-0044"];
  const seen = new Set();
  return selected
    .filter((id) => {
      if (seen.has(id)) return false;
      seen.add(id);
      return true;
    })
    .map((id) => ({ id, title: BY_ID.get(id)?.title || id, masvs: BY_ID.get(id)?.masvs || null }));
}

export function mastgModulesForFinding(finding = {}) {
  const modules = new Set();
  const declared = Array.isArray(finding.mastg) ? finding.mastg : [];
  const tests = declared.length
    ? declared.map((item) => BY_ID.get(typeof item === "string" ? item : item?.id)).filter(Boolean)
    : mastgForFinding(finding).map((item) => BY_ID.get(item.id)).filter(Boolean);
  for (const entry of tests) {
    for (const module of entry?.modules || []) modules.add(module);
  }
  return [...modules];
}

export function mastgCoverage(modules = []) {
  const rows = [];
  for (const module of modules) {
    const testedIds = Array.isArray(module.mastg) && module.mastg.length
      ? module.mastg
      : mastgTestsForModule(module.id).map((test) => test.id);
    const manualIds = Array.isArray(module.mastg_manual) && module.mastg_manual.length
      ? module.mastg_manual
      : mastgManualForModule(module.id).map((test) => test.id);
    for (const id of testedIds) {
      const test = BY_ID.get(id);
      rows.push({
        id,
        title: test?.title || id,
        masvs: test?.masvs || null,
        automated: test?.automated ?? true,
        module: module.id,
        coverage: "tested",
        status: module.status || "unknown",
      });
    }
    for (const id of manualIds) {
      const test = BY_ID.get(id);
      rows.push({
        id,
        title: test?.title || id,
        masvs: test?.masvs || null,
        automated: false,
        module: module.id,
        coverage: "manual",
        status: "not_tested",
      });
    }
  }
  const unique = new Map();
  for (const row of rows) {
    const existing = unique.get(row.id);
    if (!existing
      || row.coverage === "tested" && existing.coverage === "manual"
      || row.status === "confirmed" && existing.status !== "confirmed"
      || row.status === "skipped" && existing.status !== "confirmed") {
      unique.set(row.id, row);
    }
  }
  return [...unique.values()];
}

export function mastgStaticCoverage(findings = []) {
  const covered = new Map();
  for (const finding of findings) {
    for (const item of Array.isArray(finding.mastg) ? finding.mastg : []) {
      if (item?.id) covered.set(item.id, item);
    }
  }
  return MASTG_TESTS.map((test) => {
    const runtimeOnly = MASTG_RUNTIME_ONLY.has(test.id);
    return {
      id: test.id,
      title: test.title,
      masvs: test.masvs,
      automated: test.automated,
      runtime_only: runtimeOnly,
      static: covered.has(test.id) && !runtimeOnly ? "finding" : "not_covered",
      dynamic: test.modules.length ? "available" : "manual",
    };
  });
}

export const MASTG_MODULE_COVERAGE = {
  supply_chain: {
    automated: [],
    partial: [],
    static: ["MASTG-TEST-0272", "MASTG-TEST-0274", "MASTG-TEST-0318"],
    manual: ["MASTG-TEST-0224", "MASTG-TEST-0225", "MASTG-TEST-0319"],
  },
  components: {
    automated: ["MASTG-TEST-0364", "MASTG-TEST-0365", "MASTG-TEST-0366", "MASTG-TEST-0356"],
    partial: ["MASTG-TEST-0029", "MASTG-TEST-0007"],
    static: ["MASTG-TEST-0024", "MASTG-TEST-0254", "MASTG-TEST-0255", "MASTG-TEST-0256", "MASTG-TEST-0257"],
    manual: ["MASTG-TEST-0026", "MASTG-TEST-0030", "MASTG-TEST-0355", "MASTG-TEST-0357", "MASTG-TEST-0381", "MASTG-TEST-0002", "MASTG-TEST-0025", "MASTG-TEST-0034", "MASTG-TEST-0036"],
  },
  deep_links: {
    automated: ["MASTG-TEST-0028"],
    partial: ["MASTG-TEST-0394"],
    static: [],
    manual: ["MASTG-TEST-0393"],
  },
  storage: {
    automated: ["MASTG-TEST-0001"],
    partial: ["MASTG-TEST-0003", "MASTG-TEST-0207", "MASTG-TEST-0287", "MASTG-TEST-0304", "MASTG-TEST-0305", "MASTG-TEST-0306"],
    static: ["MASTG-TEST-0200", "MASTG-TEST-0201", "MASTG-TEST-0202", "MASTG-TEST-0203", "MASTG-TEST-0231"],
    manual: [],
  },
  storage_deep: {
    automated: [],
    partial: ["MASTG-TEST-0304", "MASTG-TEST-0305", "MASTG-TEST-0306"],
    static: ["MASTG-TEST-0200", "MASTG-TEST-0201", "MASTG-TEST-0202", "MASTG-TEST-0203", "MASTG-TEST-0231", "MASTG-TEST-0287"],
    manual: [],
  },
  backup: {
    automated: [],
    partial: ["MASTG-TEST-0216"],
    static: ["MASTG-TEST-0009", "MASTG-TEST-0262"],
    manual: [],
  },
  crashes: {
    automated: [],
    partial: ["MASTG-TEST-0043"],
    static: [],
    manual: ["MASTG-TEST-0263", "MASTG-TEST-0264", "MASTG-TEST-0265"],
  },
  webview: {
    automated: ["MASTG-TEST-0031", "MASTG-TEST-0033", "MASTG-TEST-0253", "MASTG-TEST-0284", "MASTG-TEST-0027", "MASTG-TEST-0320", "MASTG-TEST-0227"],
    partial: ["MASTG-TEST-0252", "MASTG-TEST-0334"],
    static: [],
    manual: ["MASTG-TEST-0032", "MASTG-TEST-0037", "MASTG-TEST-0250", "MASTG-TEST-0251"],
  },
  network: {
    automated: ["MASTG-TEST-0019", "MASTG-TEST-0236", "MASTG-TEST-0238", "MASTG-TEST-0004", "MASTG-TEST-0237", "MASTG-TEST-0239", "MASTG-TEST-0206"],
    partial: ["MASTG-TEST-0020", "MASTG-TEST-0021", "MASTG-TEST-0022", "MASTG-TEST-0242", "MASTG-TEST-0244", "MASTG-TEST-0282", "MASTG-TEST-0283", "MASTG-TEST-0243"],
    static: ["MASTG-TEST-0233", "MASTG-TEST-0235"],
    manual: ["MASTG-TEST-0023", "MASTG-TEST-0295", "MASTG-TEST-0217", "MASTG-TEST-0218", "MASTG-TEST-0234", "MASTG-TEST-0285", "MASTG-TEST-0286"],
  },
  crypto: {
    automated: ["MASTG-TEST-0013", "MASTG-TEST-0014", "MASTG-TEST-0016", "MASTG-TEST-0221", "MASTG-TEST-0232", "MASTG-TEST-0350", "MASTG-TEST-0307", "MASTG-TEST-0308", "MASTG-TEST-0309", "MASTG-TEST-0310", "MASTG-TEST-0312"],
    partial: ["MASTG-TEST-0015"],
    static: ["MASTG-TEST-0204", "MASTG-TEST-0212"],
    manual: ["MASTG-TEST-0205", "MASTG-TEST-0208"],
  },
  native: {
    automated: [],
    partial: [],
    static: ["MASTG-TEST-0288"],
    manual: ["MASTG-TEST-0042", "MASTG-TEST-0043", "MASTG-TEST-0044", "MASTG-TEST-0222", "MASTG-TEST-0223", "MASTG-TEST-0245", "MASTG-TEST-0272", "MASTG-TEST-0274"],
  },
  native_hooks: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0042", "MASTG-TEST-0043", "MASTG-TEST-0044", "MASTG-TEST-0222", "MASTG-TEST-0223", "MASTG-TEST-0245", "MASTG-TEST-0272", "MASTG-TEST-0274", "MASTG-TEST-0288"],
  },
  library_load: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0042", "MASTG-TEST-0043", "MASTG-TEST-0044", "MASTG-TEST-0222", "MASTG-TEST-0223", "MASTG-TEST-0245", "MASTG-TEST-0272", "MASTG-TEST-0274", "MASTG-TEST-0288"],
  },
  logging: {
    automated: [],
    partial: ["MASTG-TEST-0263"],
    static: ["MASTG-TEST-0231"],
    manual: ["MASTG-TEST-0264"],
  },
  bypass: {
    automated: [],
    partial: ["MASTG-TEST-0044", "MASTG-TEST-0226"],
    static: ["MASTG-TEST-0224", "MASTG-TEST-0225"],
    manual: ["MASTG-TEST-0247", "MASTG-TEST-0249", "MASTG-TEST-0324", "MASTG-TEST-0325"],
  },
  play_requirements: {
    automated: [],
    partial: ["MASTG-TEST-0224", "MASTG-TEST-0225", "MASTG-TEST-0226", "MASTG-TEST-0227"],
    static: [],
    manual: [],
  },
  telephony: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0254", "MASTG-TEST-0255", "MASTG-TEST-0256", "MASTG-TEST-0257", "MASTG-TEST-0318", "MASTG-TEST-0319"],
  },
  clipboard: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0258", "MASTG-TEST-0316"],
  },
  screenshot: {
    automated: ["MASTG-TEST-0289", "MASTG-TEST-0291", "MASTG-TEST-0292", "MASTG-TEST-0293", "MASTG-TEST-0294"],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0258", "MASTG-TEST-0316"],
  },
  pending_intents: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0315"],
  },
  auth_token: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0326", "MASTG-TEST-0327", "MASTG-TEST-0328", "MASTG-TEST-0329", "MASTG-TEST-0330"],
  },
  java_hooks: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0326", "MASTG-TEST-0327", "MASTG-TEST-0328", "MASTG-TEST-0329", "MASTG-TEST-0330", "MASTG-TEST-0318", "MASTG-TEST-0319", "MASTG-TEST-0258", "MASTG-TEST-0316"],
  },
  method_tamper: {
    automated: [],
    partial: [],
    static: [],
    manual: ["MASTG-TEST-0326", "MASTG-TEST-0327", "MASTG-TEST-0328", "MASTG-TEST-0329", "MASTG-TEST-0330", "MASTG-TEST-0247", "MASTG-TEST-0249"],
  },
  api_calls: {
    automated: ["MASTG-TEST-0019", "MASTG-TEST-0206", "MASTG-TEST-0237", "MASTG-TEST-0239", "MASTG-TEST-0319"],
    partial: [],
    static: [],
    manual: [],
  },
  idor: {
    automated: [],
    partial: ["MASTG-TEST-0025", "MASTG-TEST-0355"],
    static: [],
    manual: [],
  },
};

export function mastgManualForModule(moduleId) {
  const coverage = MASTG_MODULE_COVERAGE[moduleId] || {};
  return [...(coverage.static || []), ...(coverage.manual || [])]
    .map((id) => BY_ID.get(id))
    .filter(Boolean);
}

export function mastgModuleCoverage(moduleId) {
  return MASTG_MODULE_COVERAGE[moduleId] || { automated: [], partial: [], static: [], manual: [] };
}
