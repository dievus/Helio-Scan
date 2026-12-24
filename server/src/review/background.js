// Plain-language context for findings. This is intentionally separate from the
// impact: the background explains the vulnerability class and the limits of the
// evidence so a reader is not left guessing what the title means.

const APK_STATIC_EVIDENCE = /\.review-evidence\/(?:dex-strings|apk-assessment|manifest)|_decompiled\//i;

const TEMPLATES = [
  {
    pattern: /regexp|regular expression|redos|denial.of.service|catastrophic backtracking/i,
    background: "This finding is about regular-expression handling. A regex built from untrusted input can cause catastrophic backtracking, blocking the event loop or worker and degrading availability. The practical risk depends on whether user-controlled input reaches the pattern and whether the regex is bounded.",
  },
  {
    pattern: /credential.*replay|session credential|replay.*outside the app|captured.*credential/i,
    background: "This finding is about a replayable bearer credential. A request captured from the app was replayed from outside the app and accepted, so the token or cookie is not bound to the device, app instance, or a proof-of-possession key. Anyone who can capture it through a local proxy, compromised device, debug build, or network path can reuse it until it expires or is revoked. The replay endpoints and status codes are the evidence; this does not by itself prove a full account takeover.",
  },
  {
    pattern: /java method hooking|methods are hookable|runtime hooking|hookable/i,
    background: "This finding is about runtime instrumentation. Frida can hook Java methods in a debuggable or rooted app and observe or change their arguments and return values. The evidence should name the classes, methods, and values that were actually observed; a generic count of String.equals calls is not a security weakness by itself.",
  },
  {
    pattern: /client-side authentication|authentication bypass|license.*bypass/i,
    background: "This finding is about a client-side gate. If the app trusts a local boolean or method return value for authentication, PIN, license, or entitlement decisions, instrumentation can flip that value and unlock the corresponding UI or feature. The evidence must show the specific check that was changed and the behavior it unlocked; a hooked method returning true by itself is not proof of an authentication bypass.",
  },
  {
    pattern: /device (?:identifier|data)|imei|meid|subscriber (?:id|identity)|telephony/i,
    background: "This finding is about device-identifier collection and data minimization. The app references a stable device identifier and a remote or HTTP endpoint; the risk is that a reachable code path sends that identifier without adequate transport protection or authorization, making it observable or replayable. It is a different issue from command execution or generic HTTP usage.",
  },
  {
    pattern: /command|shell|system commands|process builder|runtime\.exec/i,
    background: "This finding is about a command or process-execution API reference. The risky case is command injection: an attacker influences the command or its arguments and the app executes them. A bare reference to android.os.Process, Runtime, or ProcessBuilder does not prove that untrusted input reaches a shell.",
  },
  {
    pattern: /trust.?all|certificate handling|trust manager|hostname verifier/i,
    background: "This finding is about TLS certificate validation. A trust-all TrustManager or disabled hostname verifier accepts certificates the platform would reject, which enables man-in-the-middle interception if it protects sensitive traffic. A bare X509TrustManager or hostname-verifier reference does not prove the app actually trusts all certificates.",
  },
  {
    pattern: /pending.?intent|mutable.*intent/i,
    background: "This finding is about a mutable PendingIntent. A PendingIntent lets one app hand a pre-authorized intent to another app. If it is mutable, the recipient can fill in or change the wrapped intent's action, data, component, or extras, which can make another app invoke components or perform actions with the sender's identity and permissions. FLAG_IMMUTABLE prevents the recipient from changing the wrapped intent. The evidence should show the create call, the mutability flag, and the wrapped intent fields.",
  },
  {
    pattern: /exported|component.*permission|ipc|content provider/i,
    background: "This finding is about an Android component that other apps can reach. android:exported=\"true\" makes an activity, service, receiver, or provider invokable outside the app; whether that is dangerous depends on the component's permission checks, input validation, and the action it performs. Reachability alone is not proof of data exposure.",
  },
  {
    pattern: /debuggable/i,
    background: "This finding is about a debug build flag. A debuggable package allows adb/run-as and a debugger to reach app-private data and code paths. It is primarily a release-engineering and local-attacker risk, not a remotely exploitable vulnerability by itself.",
  },
  {
    pattern: /location|movement history|flight record|plaintext.*file|jsonl|retention/i,
    background: "This finding is about sensitive-data retention. The app records location batches to plaintext JSONL files and keeps them for a retention window; anyone with root, a forensic image, backup extraction, or a compromised device can reconstruct movement history. The issue is at-rest protection and retention, not transport security.",
  },
  {
    pattern: /backup/i,
    background: "This finding is about Android backup exposure. android:allowBackup controls whether app data can be included in device or adb backups; when enabled, a local attacker with backup access or a forensic image may recover files and preferences. The real exposure depends on what the app stores.",
  },
  {
    pattern: /pinning|certificate/i,
    background: "This finding is about certificate pinning. Pinning restricts which certificates the app trusts and makes local TLS interception harder; missing or bypassable pinning does not break TLS by itself, but it weakens the app's resistance to a proxy or compromised device.",
  },
  {
    pattern: /cleartext|http\b|network traffic|tls/i,
    background: "This finding is about transport security. Cleartext HTTP or weak TLS means a network attacker may read or modify traffic; the finding is materially risky only if the affected endpoint carries credentials, identifiers, or other sensitive data.",
  },
  {
    pattern: /webview|javascript bridge|file access|remote debugging/i,
    background: "This finding is about WebView configuration. JavaScript bridges, file access, and remote debugging expand what loaded web content can do to the app. The risk becomes concrete when untrusted content or a hostile origin can reach those interfaces; the configuration alone is a capability, not an exploit.",
  },
  {
    pattern: /weak crypt|sha-?1|md5|ecb|\bdes\b/i,
    background: "This finding is about cryptography. Weak or deprecated algorithms and modes can expose data to recovery or tampering; the practical risk depends on what is protected, how long the data must stay secret, and whether an attacker can observe or influence the ciphertext.",
  },
  {
    pattern: /insecure random|predictable|random number/i,
    background: "This finding is about randomness. A non-cryptographic random source can produce guessable tokens, keys, or identifiers; the finding is serious only where the value is used for security-sensitive decisions rather than non-security UI or sampling.",
  },
  {
    pattern: /log|logging/i,
    background: "This finding is about data written to logs. Sensitive values in logcat can leak through debug builds, bug reports, support bundles, or privileged apps. Modern Android restricts log access, so the exposure depends on the audience that can read those logs.",
  },
  {
    pattern: /external storage|shared storage|sdcard/i,
    background: "This finding is about shared external storage. Files written there may be readable by other apps, backups, or a local attacker, especially on older Android versions. The impact depends on whether the files contain sensitive data and whether scoped storage is used.",
  },
  {
    pattern: /root|emulator|debugger|tamper|integrity|attestation/i,
    background: "This finding is about client-side platform defenses. Root, emulator, debugger, tamper, and integrity checks raise the cost of analysis, but a controlled device can usually bypass them. They are defense-in-depth, not a security boundary on their own.",
  },
  {
    pattern: /hardcoded (?:ip|ip addresses?)|ip addresses? in dex|emulator (?:host )?ip|loopback (?:ip|address)|internal emulator ip/i,
    background: "This finding is about a hardcoded IP address or loopback/emulator endpoint embedded in the app. Hardcoded hosts can pin the client to a fixed backend, expose internal or staging infrastructure in a production build, or point at 10.0.2.2 (the Android emulator host loopback), which is normally only appropriate for debug builds. The string reference proves the value is packaged; it does not prove that traffic is sent to it or that the endpoint is exploitable.",
  },
  {
    pattern: /hardcoded (?:url|uri|endpoint|domain|host)|(?:url|endpoint|host).*in dex strings|truncated url|staging or development endpoint|cleartext endpoint/i,
    background: "This finding is about an embedded URL, host, or endpoint string. Hardcoded or stale endpoints can expose internal or staging services, and a cleartext HTTP endpoint can be observed or modified on a hostile network. The string or manifest reference proves the endpoint appears in the package; it does not prove that the app actively connects to it or that an attacker can influence the destination.",
  },
  {
    pattern: /hardcoded (?:secret|password|credential|api.?key|key)|secret material|secret:.*|api key|credential/i,
    background: "This finding is about secret material embedded in the app. Anyone who can obtain the APK can extract a hardcoded value; the impact depends on what the secret protects, whether it is shared with other users, and whether it can be rotated.",
  },
  {
    pattern: /sql|raw query|sqli/i,
    background: "This finding is about SQL or query construction. Raw or concatenated queries can become SQL injection when untrusted input reaches them; the finding shows the sink, while the impact depends on reachability, parameterization, and the privileges of the database connection.",
  },
  {
    pattern: /sms|send.?text/i,
    background: "This finding is about SMS APIs. Sending or reading SMS can enable premium-rate fraud or data disclosure if triggered without clear user action. The permission and API references show capability; the risk depends on reachability and user consent.",
  },
];

function staticCaveat(finding) {
  const evidence = (Array.isArray(finding?.evidence) ? finding.evidence : [])
    .map((item) => String(item?.path || ""))
    .join(" ");
  return APK_STATIC_EVIDENCE.test(evidence)
    ? " The evidence is static (APK, DEX, manifest, or decompiled code), so it shows the API or code path exists; it does not by itself prove a runtime exploit."
    : "";
}

export function findingBackground(finding = {}) {
  const title = String(finding.title || "");
  const impact = String(finding.impact || "");
  for (const template of TEMPLATES) {
    if (template.pattern.test(title)) {
      const extra = /http|cleartext|endpoint/i.test(title) && /device|identifier/i.test(title)
        ? " The HTTP endpoint matters because cleartext or weakly validated transport can expose the identifier to a network attacker."
        : "";
      return `${template.background}${extra}${staticCaveat(finding)}`;
    }
  }
  for (const template of TEMPLATES) {
    if (template.pattern.test(impact)) {
      return `${template.background}${staticCaveat(finding)}`;
    }
  }
  const category = String(finding.category || "security").toLowerCase();
  const base = category === "privacy"
    ? "This finding describes a privacy or data-handling behavior. The title names the pattern, the impact explains the potential exposure, and the evidence shows where it appears. Treat it as a lead until the data flow is validated in context."
    : category === "reliability"
      ? "This finding describes a reliability or availability issue. The title names the failure mode, the impact explains the user-visible consequence, and the evidence shows where it was observed. It is not necessarily a security vulnerability."
      : category === "dependencies"
        ? "This finding is a dependency or supply-chain risk. A bundled library version is associated with a known advisory; exploitability depends on whether the vulnerable code path is reachable and how the library is used."
        : "This finding describes a security weakness. The title names the risky pattern, the impact explains the potential consequence, and the evidence shows where it appears. Treat it as a lead until the code path and inputs are validated.";
  return `${base}${staticCaveat(finding)}`;
}

export function backfillBackgrounds(document, { force = false } = {}) {
  const generic = /^This finding describes a security weakness\. The title names the risky pattern/i;
  const staleSecret = /secret material embedded in the app/i;
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    const dynamic = finding.source === "android_scan"
      || finding.source === "web_scan"
      || finding.dynamic_validation?.kind === "android_scan"
      || finding.dynamic_validation?.kind === "web_scan";
    const title = String(finding.title || "");
    const mismatch = staleSecret.test(String(finding.background || ""))
      && /(?:hardcoded (?:ip|url|uri|endpoint|domain|host)|ip addresses? in dex|url.*dex strings|endpoint.*dex strings)/i.test(title);
    if (force || dynamic || !finding.background || generic.test(String(finding.background || "")) || mismatch) {
      finding.background = findingBackground(finding);
    }
  }
  return document;
}
