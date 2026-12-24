import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { config } from "../config.js";

const execFileAsync = promisify(execFile);

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function truncate(value, limit = 320) {
  const text = String(value ?? "").replace(/\s+/g, " ").trim();
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

function relative(root, file) {
  return path.relative(root, file).split(path.sep).join("/");
}

export function iosSummary(ios) {
  if (!ios || typeof ios !== "object") return null;
  const app = ios.app || {};
  const signing = ios.signing || {};
  const entitlements = ios.entitlements || {};
  const ats = app.ats || {};
  const defenses = ios.defenses || {};
  const apiHits = ios.api_hits || {};
  const profiles = asArray(signing.profiles);
  const counts = {
    frameworks: asArray(ios.frameworks).length,
    extensions: asArray(ios.extensions).length,
    profiles: profiles.length,
    url_schemes: asArray(app.url_schemes).length,
    binaries: asArray(ios.binaries).length,
    managed_assemblies: asArray(ios.managed_assemblies).length,
    config_values: asArray(ios.config_hits).length,
    secrets: asArray(ios.secret_hits).filter((hit) => hit.kind !== "config").length,
  };
  return {
    format: ios.format || "ipa",
    bundle_id: app.bundle_id || null,
    app_name: app.name || null,
    version: app.version || null,
    build: app.build || null,
    min_os: app.min_os || null,
    platform: app.platform || null,
    sdk: app.sdk || null,
    device_families: asArray(app.device_families),
    component_counts: counts,
    signing: {
      profile_count: profiles.length,
      profile_types: [...new Set(profiles.map((item) => item.type).filter(Boolean))],
      expired: profiles.some((item) => item.expired),
      get_task_allow: Boolean(entitlements.get_task_allow) || profiles.some((item) => item.get_task_allow),
      encrypted: Boolean(signing.encrypted),
      code_signature: Boolean(signing.code_signature),
      team_ids: [...new Set(profiles.map((item) => item.team_id).filter(Boolean))],
    },
    entitlements: {
      app_groups: asArray(entitlements.app_groups),
      keychain_groups: asArray(entitlements.keychain_groups),
      associated_domains: asArray(entitlements.associated_domains),
      aps_environment: entitlements.aps_environment || null,
      get_task_allow: Boolean(entitlements.get_task_allow),
    },
    ats: {
      allows_arbitrary_loads: Boolean(ats.allows_arbitrary_loads),
      allows_arbitrary_loads_in_web_content: Boolean(ats.allows_arbitrary_loads_in_web_content),
      allows_local_networking: Boolean(ats.allows_local_networking),
      insecure_exception_domains: asArray(ats.insecure_exception_domains),
      minimum_tls: asArray(ats.minimum_tls),
    },
    privacy: ios.privacy || null,
    file_sharing: Boolean(app.file_sharing),
    open_documents_in_place: Boolean(app.open_documents_in_place),
    pinning: Boolean(apiHits.pinning) || Boolean(apiHits.ssl_pinning) || Boolean(defenses.certificate_pinning),
    defenses,
    trackers: asArray(apiHits.trackers),
    ip_addresses: asArray(apiHits.ip_addresses),
    http_urls: asArray(ios.urls).filter((item) => item.scheme === "http").length,
    urls: asArray(ios.urls).slice(0, 30),
    coverage: ios.coverage || null,
    errors: asArray(ios.errors).slice(0, 20),
  };
}

export async function analyzeIos({ filePath, onCommand = () => {}, timeoutMs = config.iosTimeoutMs, evidenceDir = null }) {
  const script = path.join(config.reviewKitDir, "scripts", "ios-analyze.py");
  const secretsFile = path.join(os.tmpdir(), `ios-secrets-${crypto.randomUUID()}.json`);
  const command = `${config.iosPythonBin} ${script} <package>`;
  const started = Date.now();
  onCommand({ phase: "start", command, cwd: path.dirname(filePath), kind: "ios" });
  try {
    const { stdout, stderr } = await execFileAsync(config.iosPythonBin, [script, filePath, secretsFile], {
      timeout: timeoutMs,
      maxBuffer: 32 * 1024 * 1024,
      env: {
        ...process.env,
        ...(evidenceDir ? { IOS_EVIDENCE_DIR: evidenceDir } : {}),
        ...(config.iosMaxBinaryBytes ? { IOS_MAX_BINARY_BYTES: String(config.iosMaxBinaryBytes) } : {}),
      },
    });
    let parsed;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      throw new Error(`iOS analyzer returned invalid JSON${stderr ? `: ${String(stderr).slice(-400)}` : "."}`);
    }
    if (parsed?.error) throw new Error(parsed.error);
    try {
      const sideChannel = JSON.parse(fs.readFileSync(secretsFile, "utf8"));
      // The analyzer keeps secret values out of stdout. Rehydrate the finding
      // metadata from the 0600 side channel so the Vault can capture it.
      parsed.secret_hits = (Array.isArray(sideChannel) ? sideChannel : [])
        .filter((hit) => hit && (hit.value || hit.redacted))
        .map((hit) => ({
          type: hit.type || "secret",
          kind: hit.kind || "secret",
          source: hit.source || "iOS package",
          redacted: hit.redacted || "<redacted>",
          value: hit.value || null,
        }));
    } catch {
      parsed.secret_hits = Array.isArray(parsed?.secret_hits) ? parsed.secret_hits : [];
    }
    onCommand({
      phase: "finish",
      command,
      cwd: path.dirname(filePath),
      kind: "ios",
      status: "passed",
      exit_code: 0,
      duration_ms: Date.now() - started,
    });
    return parsed;
  } catch (error) {
    onCommand({
      phase: "finish",
      command,
      cwd: path.dirname(filePath),
      kind: "ios",
      status: "failed",
      exit_code: Number(error?.code) || 1,
      duration_ms: Date.now() - started,
      error: truncate(error?.message || error, 600),
    });
    throw error;
  } finally {
    try { fs.rmSync(secretsFile, { force: true }); } catch { /* ignore */ }
  }
}

function evidence(pathValue, excerpt, claim, location = "iOS package artifact") {
  return [{
    path: pathValue,
    line_start: 1,
    line_end: 1,
    location,
    excerpt: truncate(excerpt, 2000),
    claim,
    artifact: true,
  }];
}

function stringSource(ios, pattern) {
  const hits = asArray(ios.string_hits);
  const hit = hits.find((item) => pattern.test((item.reasons || []).join(" ")) || pattern.test(item.preview || ""));
  return hit?.source || hits[0]?.source || "binary";
}

function stringEvidence(ios, source, excerpt, claim) {
  const hits = asArray(ios.string_hits).filter((item) => item.source === source);
  const index = hits.length ? Math.max(1, Math.min(...hits.map((item) => Number(item.index) || 1))) : 1;
  return [{
    path: source,
    line_start: index,
    line_end: index,
    location: `string #${index}`,
    excerpt: truncate(excerpt, 2000),
    claim,
    artifact: true,
  }];
}

function manualPoc({ title, commands, expectedVulnerable, expectedFixed, steps = [] }) {
  return {
    type: "manual",
    title,
    language: "bash",
    code: commands.join("\n"),
    expected_vulnerable: expectedVulnerable,
    expected_fixed: expectedFixed,
    safety: "read_only",
    status: "ready_for_manual_validation",
    confidence: "high",
    preconditions: ["Use a macOS host or an authorized analysis environment with the IPA extracted."],
    steps,
    notes: ["Static iOS testing is enabled. Dynamic iOS execution is not available in this build."],
    evidence_refs: [],
    cleanup: [],
  };
}

function finding({ key, title, severity, impact, recommendation, evidence: findingEvidence, wstg = [], owasp = [], cwe = [], confidence = "medium", status = "needs_validation", poc = null, remediation = null }) {
  return {
    key,
    title,
    severity,
    category: "security",
    impact,
    evidence: findingEvidence,
    recommendation,
    effort: "S",
    owner: "Mobile",
    verification: "The configuration or binary artifact is absent, or the control is present and verified on the built package.",
    confidence,
    status,
    source: "deterministic",
    wstg,
    owasp,
    cwe,
    ...(poc ? { proof_of_concept: poc } : {}),
    ...(remediation ? { remediation } : {}),
  };
}

export function iosFindings(context, repo, limits = {}) {
  const ios = context?.ios;
  if (!ios || typeof ios !== "object") return [];
  if (asArray(ios.errors).length && !ios.app?.bundle_id && !asArray(ios.frameworks).length) return [];
  const app = ios.app || {};
  const ats = app.ats || {};
  const signing = ios.signing || {};
  const entitlements = ios.entitlements || {};
  const api = ios.api_hits || {};
  const findings = [];
  const infoPath = ios.info_path || "Info.plist";
  const profilePath = asArray(signing.profiles).find((item) => item.path)?.path || "embedded.mobileprovision";
  const bundleId = app.bundle_id || "";
  const add = (item) => findings.push(item);

  if (ats.allows_arbitrary_loads) {
    add(finding({
      key: "det.ios.ats.arbitrary_loads",
      title: "App Transport Security allows arbitrary insecure loads",
      severity: "high",
      impact: "NSAllowsArbitraryLoads is enabled, so the app may connect over cleartext HTTP or to servers with weak TLS. A network attacker can intercept or modify traffic.",
      recommendation: "Remove NSAllowsArbitraryLoads. Use HTTPS with TLS 1.2 or later and add narrowly scoped NSExceptionDomains only for documented legacy hosts.",
      evidence: evidence(infoPath, 'NSAllowsArbitraryLoads = true', "The Info.plist enables ATS arbitrary loads."),
      wstg: ["WSTG-NETWORK-1"],
      owasp: ["A02"],
      cwe: ["CWE-319"],
      confidence: "high",
      status: "confirmed",
      poc: manualPoc({
        title: "Inspect the ATS configuration",
        commands: [`plutil -p ${ios.app_prefix || `Payload/${app.name || "App"}.app`}/Info.plist | grep -A 20 NSAppTransportSecurity`],
        expectedVulnerable: "NSAllowsArbitraryLoads is true.",
        expectedFixed: "NSAllowsArbitraryLoads is absent or false.",
      }),
    }));
  }
  if (ats.allows_arbitrary_loads_in_web_content) {
    add(finding({
      key: "det.ios.ats.web_content",
      title: "ATS allows insecure loads in WebView content",
      severity: "medium",
      impact: "NSAllowsArbitraryLoadsInWebContent weakens transport security for WKWebView content loaded by the app.",
      recommendation: "Remove the exception and serve WebView content over HTTPS with a valid certificate chain.",
      evidence: evidence(infoPath, 'NSAllowsArbitraryLoadsInWebContent = true', "The Info.plist relaxes ATS for WebView content."),
      wstg: ["WSTG-NETWORK-1"],
      owasp: ["A02"],
      cwe: ["CWE-319"],
    }));
  }
  if (asArray(ats.insecure_exception_domains).length) {
    add(finding({
      key: "det.ios.ats.insecure_domains",
      title: "ATS exception domains allow insecure HTTP",
      severity: "medium",
      impact: `The app permits insecure HTTP loads for: ${asArray(ats.insecure_exception_domains).join(", ")}. Traffic to these domains is not protected by ATS.`,
      recommendation: "Remove insecure exception domains. If a legacy host cannot support TLS, isolate it and document the exception with a migration plan.",
      evidence: evidence(infoPath, `Insecure exception domains: ${asArray(ats.insecure_exception_domains).join(", ")}`, "One or more ATS exception domains allow insecure HTTP."),
      wstg: ["WSTG-NETWORK-1"],
      owasp: ["A02"],
      cwe: ["CWE-319"],
      confidence: "high",
      status: "confirmed",
    }));
  }
  const weakTls = asArray(ats.minimum_tls).filter((value) => /TLSv1(?:\.0|\.1)?$/i.test(String(value)));
  if (weakTls.length) {
    add(finding({
      key: "det.ios.ats.weak_tls",
      title: "ATS exception permits obsolete TLS",
      severity: "medium",
      impact: `The app configures an ATS exception minimum TLS version of ${weakTls.join(", ")}. Obsolete TLS versions have known weaknesses.`,
      recommendation: "Require TLS 1.2 or later and remove per-domain overrides that lower the minimum version.",
      evidence: evidence(infoPath, `NSExceptionMinimumTLSVersion: ${weakTls.join(", ")}`, "An ATS exception lowers the minimum TLS version."),
      wstg: ["WSTG-NETWORK-1"],
      owasp: ["A02"],
      cwe: ["CWE-326"],
      confidence: "high",
      status: "confirmed",
    }));
  }

  const profiles = asArray(signing.profiles);
  const getTaskAllow = Boolean(entitlements.get_task_allow) || profiles.some((item) => item.get_task_allow);
  if (getTaskAllow) {
    add(finding({
      key: "det.ios.signing.get_task_allow",
      title: "Provisioning profile allows debugger attachment",
      severity: "medium",
      impact: "The provisioning profile or entitlements enable get-task-allow. A debugger can attach to the app process, inspect memory, and bypass some client-side controls.",
      recommendation: "Use a distribution profile with get-task-allow disabled for release builds. Keep debug provisioning separate and never distribute those builds.",
      evidence: evidence(profilePath, "get-task-allow = true", "The provisioning profile allows debugger attachment."),
      wstg: ["WSTG-RESILIENCE-1"],
      owasp: ["A05"],
      cwe: ["CWE-489"],
      confidence: "high",
      status: "needs_validation",
      remediation: { kind: "manual", summary: "Switch the release target to a distribution provisioning profile where get-task-allow is false.", status: "needs_validation" },
    }));
  }
  if (ios.format !== "source" && signing.code_signature === false) {
    add(finding({
      key: "det.ios.signing.code_signature",
      title: "Code signature metadata is missing",
      severity: "medium",
      impact: "The package does not contain a recognizable code-signature resource or Mach-O signature. This can indicate an unsigned, repackaged, or tampered build.",
      recommendation: "Sign the release with the distribution certificate and profile, and verify the signature on the built IPA before distribution.",
      evidence: evidence(profilePath, "No _CodeSignature/CodeResources or Mach-O code signature was found.", "Code-signature metadata was not detected."),
      wstg: ["WSTG-RESILIENCE-1"],
      owasp: ["A08"],
      cwe: ["CWE-345"],
      confidence: "medium",
      status: "needs_validation",
    }));
  }
  const expired = profiles.filter((item) => item.expired);
  if (expired.length) {
    add(finding({
      key: "det.ios.signing.expired_profile",
      title: "Provisioning profile is expired",
      severity: "medium",
      impact: `The embedded provisioning profile expired on ${expired[0].expires || "an unknown date"}. Expired profiles can break installation and may indicate a stale release pipeline.`,
      recommendation: "Renew the provisioning profile, re-sign the app, and verify the expiration date in the release artifact.",
      evidence: evidence(profilePath, `ExpirationDate: ${expired[0].expires || "unknown"}`, "The embedded provisioning profile is expired."),
      wstg: ["WSTG-RESILIENCE-1"],
      owasp: ["A05"],
      cwe: ["CWE-295"],
      confidence: "high",
      status: "confirmed",
    }));
  }
  const mismatch = profiles.find((item) => {
    const appId = String(item.application_identifier || "");
    if (!appId || !bundleId) return false;
    if (appId.endsWith("*")) return false;
    return !appId.endsWith(bundleId);
  });
  if (mismatch) {
    add(finding({
      key: "det.ios.signing.bundle_mismatch",
      title: "Bundle identifier does not match the provisioning profile",
      severity: "medium",
      impact: "The profile application identifier does not match the app bundle identifier. This can indicate an incorrectly signed build or a profile reused across targets.",
      recommendation: "Re-sign the app with a profile whose application-identifier matches the bundle identifier.",
      evidence: evidence(profilePath, `application-identifier: ${mismatch.application_identifier || "unknown"}; CFBundleIdentifier: ${bundleId}`, "The profile application identifier and bundle identifier differ."),
      wstg: ["WSTG-RESILIENCE-1"],
      owasp: ["A05"],
      cwe: ["CWE-295"],
      confidence: "high",
      status: "confirmed",
    }));
  }

  if (app.file_sharing) {
    add(finding({
      key: "det.ios.storage.file_sharing",
      title: "App file sharing is enabled",
      severity: "medium",
      impact: "UIFileSharingEnabled exposes the app's Documents directory through Finder and iTunes/Finder file sharing. Sensitive files in that directory can be copied off the device.",
      recommendation: "Disable file sharing unless it is a documented product requirement, and keep sensitive data outside the Documents directory or protect it with file protection.",
      evidence: evidence(infoPath, "UIFileSharingEnabled = true", "The Info.plist enables app file sharing."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A01"],
      cwe: ["CWE-200"],
      confidence: "high",
      status: "confirmed",
    }));
  }
  if (app.open_documents_in_place) {
    add(finding({
      key: "det.ios.storage.open_in_place",
      title: "App opens documents in place",
      severity: "low",
      impact: "LSSupportsOpeningDocumentsInPlace lets the app open files from other providers in place, expanding the set of untrusted documents and locations it processes.",
      recommendation: "Enable in-place opening only when required, validate imported documents, and use security-scoped bookmarks carefully.",
      evidence: evidence(infoPath, "LSSupportsOpeningDocumentsInPlace = true", "The Info.plist enables opening documents in place."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A01"],
      cwe: ["CWE-200"],
    }));
  }
  if (api.keychain_accessible_always) {
    add(finding({
      key: "det.ios.storage.keychain_always",
      title: "Keychain item uses an always-accessible protection class",
      severity: "high",
      impact: "kSecAttrAccessibleAlways keeps keychain items available even when the device is locked, weakening protection for credentials and tokens.",
      recommendation: "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly or kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly for sensitive items.",
      evidence: stringEvidence(ios, stringSource(ios, /kSecAttrAccessibleAlways/), "kSecAttrAccessibleAlways", "The binary references an always-accessible keychain class."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A01", "A02"],
      cwe: ["CWE-312"],
      confidence: "medium",
    }));
  } else if (api.keychain_after_first_unlock) {
    add(finding({
      key: "det.ios.storage.keychain_after_first_unlock",
      title: "Keychain item remains available after first unlock",
      severity: "medium",
      impact: "kSecAttrAccessibleAfterFirstUnlock keeps keychain items available while the device is locked after the first unlock, increasing exposure if the device is lost or compromised.",
      recommendation: "Prefer kSecAttrAccessibleWhenUnlockedThisDeviceOnly for high-value credentials.",
      evidence: stringEvidence(ios, stringSource(ios, /kSecAttrAccessibleAfterFirstUnlock/), "kSecAttrAccessibleAfterFirstUnlock", "The binary references after-first-unlock keychain access."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A01", "A02"],
      cwe: ["CWE-312"],
      confidence: "medium",
    }));
  }
  if (api.file_protection_none) {
    add(finding({
      key: "det.ios.storage.file_protection_none",
      title: "File protection is disabled for app data",
      severity: "high",
      impact: "NSFileProtectionNone leaves files readable even when the device is locked, weakening at-rest protection for app data.",
      recommendation: "Use NSFileProtectionComplete or NSFileProtectionCompleteUnlessOpen for sensitive files.",
      evidence: stringEvidence(ios, stringSource(ios, /NSFileProtectionNone/), "NSFileProtectionNone", "The binary references disabled file protection."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A01", "A02"],
      cwe: ["CWE-312"],
      confidence: "medium",
    }));
  }
  if (api.uiwebview) {
    add(finding({
      key: "det.ios.platform.uiwebview",
      title: "App uses the deprecated UIWebView",
      severity: "medium",
      impact: "UIWebView is deprecated, no longer receives security fixes, and has weaker isolation than WKWebView. It also increases exposure to malicious web content.",
      recommendation: "Replace UIWebView with WKWebView and review JavaScript, file access, and navigation policy.",
      evidence: stringEvidence(ios, stringSource(ios, /UIWebView/), "UIWebView", "The binary references UIWebView."),
      wstg: ["WSTG-PLATFORM-2"],
      owasp: ["A06"],
      cwe: ["CWE-1104"],
      confidence: "high",
    }));
  }
  if (api.javascript_bridge) {
    add(finding({
      key: "det.ios.platform.webview_bridge",
      title: "WebView exposes a JavaScript message bridge",
      severity: "medium",
      impact: "The app registers a WKScriptMessageHandler or evaluates JavaScript with native access. If remote or untrusted content reaches the WebView, it may invoke native handlers.",
      recommendation: "Restrict the WebView to trusted origins, validate every message, expose the minimum native API, and avoid loading remote content with the bridge enabled.",
      evidence: stringEvidence(ios, stringSource(ios, /addScriptMessageHandler|WKScriptMessageHandler|evaluateJavaScript/), "addScriptMessageHandler", "The binary references a WebView JavaScript bridge."),
      wstg: ["WSTG-PLATFORM-2"],
      owasp: ["A03", "A04"],
      cwe: ["CWE-749"],
      confidence: "medium",
    }));
  }
  if (asArray(api.weak_crypto).length) {
    add(finding({
      key: "det.ios.crypto.weak",
      title: "Weak cryptographic algorithms are referenced",
      severity: "medium",
      impact: `The binary references weak cryptography: ${asArray(api.weak_crypto).join(", ")}. MD5, SHA-1, DES, 3DES, RC4, and ECB mode are unsuitable for protecting credentials or sensitive data.`,
      recommendation: "Use AES-GCM or ChaCha20-Poly1305 with keys from the Keychain, and use SHA-256 or stronger for integrity.",
      evidence: stringEvidence(ios, stringSource(ios, /CC_MD5|CC_SHA1|kCCAlgorithmDES|kCCOptionECBMode/), asArray(api.weak_crypto).join(", "), "The binary references weak cryptographic algorithms."),
      wstg: ["WSTG-CRYPTO-1"],
      owasp: ["A02"],
      cwe: ["CWE-327"],
      confidence: "medium",
    }));
  }
  if (api.insecure_random) {
    add(finding({
      key: "det.ios.crypto.insecure_random",
      title: "Insecure random number generation is referenced",
      severity: "medium",
      impact: "The binary references rand, random, srand, or drand48. These APIs are not suitable for tokens, nonces, keys, or security decisions.",
      recommendation: "Use SecRandomCopyBytes or a cryptographically secure system RNG.",
      evidence: stringEvidence(ios, stringSource(ios, /rand\(|random\(|srand\(|drand48/), "rand/random", "The binary references non-cryptographic randomness."),
      wstg: ["WSTG-CRYPTO-2"],
      owasp: ["A02"],
      cwe: ["CWE-338"],
      confidence: "medium",
    }));
  }
  if (api.dynamic_loading) {
    add(finding({
      key: "det.ios.code.dynamic_loading",
      title: "Dynamic loading or runtime class lookup is referenced",
      severity: "medium",
      impact: "The app uses dlopen, dlsym, NSClassFromString, objc_getClass, or performSelector. Dynamic resolution can hide behavior from static review and bypass compile-time checks.",
      recommendation: "Use static imports for security-relevant code, validate dynamically loaded content, and document any plugin mechanism.",
      evidence: stringEvidence(ios, stringSource(ios, /dlopen|dlsym|NSClassFromString|objc_getClass|performSelector/), "dlopen/NSClassFromString", "The binary references dynamic code loading or runtime lookup."),
      wstg: ["WSTG-CODE-1"],
      owasp: ["A08"],
      cwe: ["CWE-470"],
      confidence: "medium",
    }));
  }
  if (api.pasteboard) {
    add(finding({
      key: "det.ios.storage.pasteboard",
      title: "App reads or writes the general pasteboard",
      severity: "medium",
      impact: "The app references UIPasteboard. Sensitive values placed on the general pasteboard can be read by other apps or persisted longer than intended.",
      recommendation: "Avoid the general pasteboard for credentials, set an expiration date, and clear values after use.",
      evidence: stringEvidence(ios, stringSource(ios, /UIPasteboard|generalPasteboard/), "UIPasteboard", "The binary references the general pasteboard."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A01"],
      cwe: ["CWE-200"],
      confidence: "medium",
    }));
  }
  if (api.logging) {
    add(finding({
      key: "det.ios.storage.logging",
      title: "App references logging APIs",
      severity: "low",
      impact: "The binary references NSLog, os_log, or print. Sensitive values written to logs can be collected from the device or crash reports.",
      recommendation: "Remove sensitive values from release logs and use privacy-aware os_log formatting.",
      evidence: stringEvidence(ios, stringSource(ios, /NSLog|os_log|print\(/), "NSLog/os_log", "The binary references logging APIs."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A09"],
      cwe: ["CWE-532"],
      confidence: "low",
    }));
  }
  if (api.tracking && !app.usage_descriptions?.NSUserTrackingUsageDescription) {
    add(finding({
      key: "det.ios.privacy.tracking_without_att",
      title: "Tracking APIs are used without an ATT usage description",
      severity: "medium",
      impact: "The app references ATTrackingManager, ASIdentifierManager, or advertisingIdentifier but does not declare NSUserTrackingUsageDescription. Tracking may be blocked or the app may be rejected by App Store review.",
      recommendation: "Add NSUserTrackingUsageDescription, request ATT authorization before tracking, and honor a denied status.",
      evidence: stringEvidence(ios, stringSource(ios, /ATTrackingManager|ASIdentifierManager|advertisingIdentifier/), "ATTrackingManager/ASIdentifierManager", "The binary references tracking APIs without a usage description."),
      wstg: ["WSTG-PRIVACY-1"],
      owasp: ["A01"],
      cwe: ["CWE-359"],
      confidence: "medium",
    }));
  }
  if (!ios.privacy && (api.tracking || api.user_defaults || api.sqlite)) {
    add(finding({
      key: "det.ios.privacy.privacy_manifest",
      title: "No privacy manifest is embedded",
      severity: "medium",
      impact: "The package does not contain PrivacyInfo.xcprivacy. Apple requires privacy manifests for apps that use certain APIs and third-party SDKs; missing declarations can block distribution and hide data-collection behavior.",
      recommendation: "Add PrivacyInfo.xcprivacy with required-reason API declarations, collected data types, and tracking domains.",
      evidence: evidence(ios.app_prefix ? `${ios.app_prefix}/PrivacyInfo.xcprivacy` : "PrivacyInfo.xcprivacy", "PrivacyInfo.xcprivacy was not found in the package.", "No privacy manifest was found."),
      wstg: ["WSTG-PRIVACY-1"],
      owasp: ["A01"],
      cwe: ["CWE-359"],
      confidence: "medium",
    }));
  }
  if (!api.pinning && !api.ssl_pinning && !ios.defenses?.certificate_pinning && asArray(ios.urls).some((item) => item.scheme === "https")) {
    add(finding({
      key: "det.ios.network.pinning_absent",
      title: "Certificate pinning indicators were not detected",
      severity: "low",
      impact: "The package references HTTPS endpoints but no certificate pinning implementation was detected. A user who trusts an attacker-controlled CA, or a compromised device, can intercept TLS traffic.",
      recommendation: "Implement certificate pinning with a controlled backup pin, preferably through a maintained library, and test rotation before release.",
      evidence: stringEvidence(ios, asArray(ios.string_hits)[0]?.source || "binary", "No TrustKit, AFSecurityPolicy, ServerTrustPolicy, or SecTrustEvaluate pinning indicator was found.", "Certificate pinning indicators were not detected."),
      wstg: ["WSTG-NETWORK-2"],
      owasp: ["A02"],
      cwe: ["CWE-295"],
      confidence: "low",
    }));
  }
  for (const secret of asArray(ios.secret_hits).slice(0, 6)) {
    const isConfig = secret.kind === "config";
    const keySuffix = crypto.createHash("sha256")
      .update(`${secret.type || "value"}|${secret.source || ""}|${secret.value || secret.redacted || ""}`)
      .digest("hex")
      .slice(0, 8);
    add(finding({
      key: `det.ios.secret.${String(secret.type || "value").replace(/[^a-z0-9]+/gi, "_").toLowerCase()}.${keySuffix}`,
      title: isConfig
        ? `Embedded configuration value: ${secret.type || "configuration"}`
        : `Embedded credential material: ${secret.type || "secret"}`,
      severity: isConfig ? "medium" : "high",
      impact: isConfig
        ? "The package contains an embedded configuration key or endpoint. If the value is environment-specific or grants access, anyone with the IPA can extract and reuse it."
        : "The package contains a value that matches a credential pattern. If it is live, anyone with the IPA can extract and reuse it.",
      recommendation: isConfig
        ? "Confirm the value is not a secret. Move privileged endpoints and environment-specific identifiers server-side, and keep only public configuration in the package."
        : "Remove the credential from the package, rotate it, and obtain the value from a server-side token exchange or secure provisioning service.",
      evidence: stringEvidence(ios, secret.source || "binary", secret.redacted || "<redacted>", "A secret or configuration pattern matched in the iOS package."),
      wstg: ["WSTG-STORAGE-1"],
      owasp: ["A02", "A05"],
      cwe: ["CWE-798"],
      confidence: isConfig ? "medium" : "high",
      status: "needs_validation",
    }));
  }
  const insecureUrls = asArray(ios.urls).filter((item) => item.scheme === "http");
  if (insecureUrls.length) {
    add(finding({
      key: "det.ios.network.http_urls",
      title: "Embedded HTTP endpoints are referenced",
      severity: "medium",
      impact: `The package references cleartext HTTP endpoints: ${insecureUrls.slice(0, 5).map((item) => `${item.host}${item.path}`).join(", ")}.`,
      recommendation: "Use HTTPS for every endpoint and remove cleartext URLs from release builds.",
      evidence: stringEvidence(ios, stringSource(ios, /http:\/\//), insecureUrls[0].host, "The package contains an HTTP URL."),
      wstg: ["WSTG-NETWORK-1"],
      owasp: ["A02"],
      cwe: ["CWE-319"],
      confidence: "medium",
    }));
  }
  if (asArray(api.private_ips).length) {
    add(finding({
      key: "det.ios.network.private_ips",
      title: "Package contains private or loopback network addresses",
      severity: "medium",
      impact: `The package references private or loopback addresses: ${asArray(api.private_ips).slice(0, 8).join(", ")}. These can indicate debug backends or SSRF-style targets that should not ship.`,
      recommendation: "Remove development and loopback addresses from release builds and route traffic through configured HTTPS hostnames.",
      evidence: stringEvidence(ios, stringSource(ios, /(?:\d{1,3}\.){3}\d{1,3}/), asArray(api.private_ips).join(", "), "The package contains private or loopback addresses."),
      wstg: ["WSTG-NETWORK-1"],
      owasp: ["A05"],
      cwe: ["CWE-200"],
      confidence: "medium",
    }));
  }
  return findings;
}

export function iosCoverage(ios) {
  if (!ios) return null;
  const coverage = ios.coverage || {};
  const total = Number(coverage.files_total) || 0;
  const scanned = Number(coverage.files_scanned) || 0;
  return {
    format: ios.format || "ipa",
    files_total: total,
    files_scanned: scanned,
    bytes_scanned: Number(coverage.bytes_scanned) || 0,
    percent: total ? Math.round((scanned / total) * 1000) / 10 : 0,
    plists_parsed: Number(coverage.plists_parsed) || 0,
    binaries_parsed: Number(coverage.binaries_parsed) || 0,
    binaries_failed: Number(coverage.binaries_failed) || 0,
    managed_assemblies: Number(coverage.managed_assemblies) || 0,
    managed_bytes: Number(coverage.managed_bytes) || 0,
    config_values: Number(coverage.config_values) || 0,
    frameworks: Number(coverage.frameworks) || 0,
    extensions: Number(coverage.extensions) || 0,
    privacy_manifests: Number(coverage.privacy_manifests) || 0,
    strings_scanned: Number(coverage.strings_scanned) || 0,
    class_names: Number(coverage.class_names) || 0,
    encrypted: Boolean(ios.signing?.encrypted),
  };
}
