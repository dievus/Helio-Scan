function snippetsOf(pack) {
  return Array.isArray(pack?.snippets) ? pack.snippets : [];
}

function evidenceRef(snippet) {
  return `${snippet.path}:${snippet.line_start}-${snippet.line_end}`;
}

function textOf(pack) {
  return snippetsOf(pack).map((snippet) => snippet.file_code || snippet.code).join("\n").slice(0, 120000);
}

function firstSnippet(pack, pattern) {
  return snippetsOf(pack).find((snippet) => pattern.test(snippet.code)) || null;
}

function apiFlag(apk, name) {
  const hits = apk?.dex?.api_hits || {};
  return Boolean(hits[name]);
}

/**
 * Provider-independent validation from actual decompiled call sites. This is
 * deliberately conservative: it only confirms when the source shows the sink
 * and the boundary, and rejects only with a concrete mitigating control.
 */
export function buildSourceDispositions(findings, evidencePacks = {}, apk = null) {
  const results = [];
  for (const finding of Array.isArray(findings) ? findings : []) {
    const pack = evidencePacks[finding.id];
    if (!pack) continue;
    const title = String(finding.title || "");
    const snippets = snippetsOf(pack);
    const code = textOf(pack);
    const manifest = Array.isArray(pack.manifest) ? pack.manifest : [];
    const evidence = snippets.map(evidenceRef).slice(0, 6);

    if (/root detection|jailbreak detection|emulator detection/i.test(title)) {
      results.push({
        id: finding.id,
        verdict: "false_positive",
        confidence: "high",
        basis: "mitigating_control",
        reason: "Root, jailbreak, or emulator detection is a defensive control, not a vulnerability. The finding does not describe a bypass or show that the check can be evaded.",
        supporting_evidence: [],
        counterevidence: ["The finding names a defensive check rather than an attacker-reachable weakness."],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
      continue;
    }

    if (/command injection|shell command|caller-supplied host|command exec|process execution/i.test(title)) {
      const exec = firstSnippet(pack, /Runtime\.getRuntime\(\)\.exec|ProcessBuilder/);
      if (!exec) continue;
      // Only the file containing the sink can establish where the command
      // argument came from. Looking at every snippet creates false positives
      // when a different activity in the package reads intent extras.
      const execFile = String(exec.file_code || exec.code || "");
      // Bare getIntent() is not attacker input. Require an extra/data getter.
      const intentInput = /getStringExtra|getData\(|getSerializableExtra|getParcelableExtra|getIntExtra|getBooleanExtra|getBundleExtra/.test(execFile);
      const uiInput = /EditText|getText\(\)/.test(execFile);
      if (intentInput) {
        const uiGated = /setOnClickListener|onClick|Button/.test(execFile);
        results.push({
          id: finding.id,
          verdict: "confirmed",
          confidence: uiGated ? "medium" : "high",
          basis: "direct_code_path",
          reason: `${exec.path} reads a host from an intent extra and passes it into a shell command.${uiGated ? " The command runs when the activity's action button is pressed; the emulator can deliver that tap, so the exported activity and the payload remain reachable in dynamic validation." : " No local confirmation appears before the command runs."}`,
          supporting_evidence: [evidenceRef(exec)],
          counterevidence: ["No allowlist or shell escaping appears before the command sink."],
          missing_evidence: [],
          next_steps: [],
          runtime_probe: null,
          pass: 2,
        });
      } else if (uiInput) {
        results.push({
          id: finding.id,
          verdict: "false_positive",
          confidence: "medium",
          basis: "mitigating_control",
          reason: `${exec.path} reads the host from a local EditText, not from an intent extra. An external app cannot set that text remotely; only the local user can inject a command, which is not the claimed caller-supplied path.`,
          supporting_evidence: [],
          counterevidence: [evidenceRef(exec), `The file contains EditText/getText and no getIntent/getStringExtra path.`],
          missing_evidence: [],
          next_steps: [],
          runtime_probe: null,
          pass: 2,
        });
      }
      continue;
    }

    if (/embedded flag|sensitive information|hardcoded|secret|credential/i.test(title)) {
      const secrets = Array.isArray(pack.apk_facts?.secret_hits) ? pack.apk_facts.secret_hits : [];
      if (!secrets.length) continue;
      const locations = secrets.slice(0, 8).map((hit) => `${hit.path || "APK"}:${hit.kind || "secret"}`);
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: "medium",
        basis: "static_artifact",
        reason: `The APK contains ${secrets.length} embedded credential/flag pattern(s). The values are extractable from the package; live validity is not proven from the artifact. Locations: ${locations.join("; ")}.`,
        supporting_evidence: locations,
        counterevidence: ["The embedded values are redacted in the review but remain recoverable from the APK."],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
      continue;
    }

    if (/license|premium|entitlement/i.test(title)) {
      const license = firstSnippet(pack, /LicenseManager|isProUnlocked|proUnlocked/);
      if (!license) continue;
      const full = textOf(pack);
      const local = /static boolean proUnlocked|return proUnlocked|SharedPreferences/.test(full);
      if (!local) continue;
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: "medium",
        basis: "direct_code_path",
        reason: `${license.path} gates premium content on a process-local boolean (proUnlocked) with no server-side entitlement check in the inspected path. Patching the client value unlocks the premium state.`,
        supporting_evidence: [evidenceRef(license)],
        counterevidence: ["No server-side license validation appears in the inspected call path."],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
      continue;
    }

    if (/pinning/i.test(title) && /not|no|absent|missing|without/i.test(title)) {
      // Absence of pinning is the claim. The claim checker states that
      // directly. It is not a false positive when no pin configuration exists.
      continue;
    }

    if (/dynamic code|class loader|dexclassloader|loadclass/i.test(title)) {
      const loader = firstSnippet(pack, /DexClassLoader|PathClassLoader|InMemoryDexClassLoader/);
      if (!loader) continue;
      const integrity = /(MessageDigest|SHA-?1|SHA-?256|digest|checkSignature|signature|PackageManager|getPackageInfo|verify|checksum|\bhash\b)/i.test(code)
        || apiFlag(apk, "integrity_check")
        || apiFlag(apk, "tamper_check");
      if (integrity) {
        results.push({
          id: finding.id,
          verdict: "false_positive",
          confidence: "medium",
          basis: "mitigating_control",
          reason: "The decompiled loader path is accompanied by an integrity/signature check, so the claimed missing verification is not supported.",
          supporting_evidence: [],
          counterevidence: evidence,
          missing_evidence: [],
          next_steps: [],
          runtime_probe: null,
          pass: 2,
        });
        continue;
      }
      const external = /getExternalFilesDir|getExternalCacheDir|getCacheDir|getFilesDir|getIntent|getStringExtra|getData|Uri\.parse|new File\(/i.test(code);
      if (!external) continue;
      const attackerControlled = /getIntent|getStringExtra|getData|Uri\.parse/i.test(code);
      const exported = manifest.some((item) => /activity|service/i.test(item.kind) && item.exported);
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: attackerControlled ? "high" : "medium",
        basis: "direct_code_path",
        reason: `${loader.path} loads code from ${external ? "a file path" : "an unresolved path"} with no hash, signature, or package verification before execution.${attackerControlled ? " The path is read from the intent, so an external caller controls it." : " The file must be placed in the app's writable directory; an attacker needs a file-write primitive or ADB/file-manager access."}${exported ? " The loading component is exported." : ""}`,
        supporting_evidence: [evidenceRef(loader), ...evidence.slice(0, 4)],
        counterevidence: [
          `No integrity check appears before the loader in ${loader.path}:${loader.line_start}-${loader.line_end}.`,
          ...(exported ? ["The manifest marks the loading component exported without a permission."] : []),
        ],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
      continue;
    }

    if (/binder|aidl|exported service/i.test(title)) {
      const binder = firstSnippet(pack, /onBind|Stub|Binder|IBinder/i);
      const service = manifest.find((item) => /service/i.test(item.kind) && item.exported && !item.permission);
      const serviceClass = String(service?.name || "").split(".").pop();
      const serviceCode = serviceClass
        ? snippets.filter((snippet) => snippet.path.includes(serviceClass)).map((snippet) => snippet.code).join("\n")
        : code;
      const callerCheck = /getCallingUid|getCallingPackage|checkCallingPermission|enforceCallingPermission|checkSelfPermission/i.test(serviceCode)
        || apiFlag(apk, "binder_caller_check");
      if (!binder || !service || callerCheck) continue;
      const sensitive = /(key|token|secret|credential|password|account|device)/i.test(`${code} ${title}`);
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: sensitive ? "high" : "medium",
        basis: "missing_control",
        reason: `${service.name} is exported with no permission, and ${binder.path} returns a Binder/Stub without getCallingUid, getCallingPackage, or a calling-permission check.`,
        supporting_evidence: [evidenceRef(binder), ...evidence.slice(0, 4)],
        counterevidence: [
          `The manifest service ${service.name} is exported and has no permission.`,
          "No caller identity or permission check appears in the Binder implementation.",
        ],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
      continue;
    }

    if (/logging|logcat|pii|sensitive/i.test(title)) {
      const logCall = snippets.find((snippet) => /Log\.[dweiv]\(/.test(snippet.file_code || snippet.code)) || null;
      const sensitiveLog = snippets.find((snippet) => /Log\.[dweiv]\([^;]*(token|password|email|location|contacts|ssn|pii|api key)/is.test(snippet.file_code || snippet.code)) || null;
      if (!logCall || !sensitiveLog) continue;
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: "medium",
        basis: "direct_code_path",
        reason: `${sensitiveLog.path} writes a sensitive value to the Android log.`,
        supporting_evidence: [evidenceRef(sensitiveLog)],
        counterevidence: ["No redaction or removal of the sensitive value appears at the log call."],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
      continue;
    }

    if (/build (?:properties|data|values)|predictable key|key material|device.*(?:key|derived)/i.test(title)) {
      // The build property and the cryptographic derivation must appear in the
      // same inspected snippet. Co-occurrence across different files is a lead,
      // not a confirmed data flow.
      const crypto = snippets.find((snippet) => {
        const source = String(snippet.file_code || snippet.code || "");
        return /Build\.(MODEL|MANUFACTURER|FINGERPRINT|SERIAL|ID|DEVICE|PRODUCT)/i.test(source)
          && /(Cipher|SecretKeySpec|KeyGenerator|KeyFactory|MessageDigest|digest\(|doFinal\(|init\()/i.test(source);
      }) || null;
      if (!crypto) continue;
      const source = String(crypto.file_code || crypto.code || "");
      if (/SecureRandom/i.test(source)) continue;
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: "medium",
        basis: "direct_code_path",
        reason: `${crypto.path} uses device/build properties in the same inspected cryptographic path, with no SecureRandom source.`,
        supporting_evidence: [evidenceRef(crypto)],
        counterevidence: ["No SecureRandom or server-provided secret appears in the inspected derivation path."],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
      continue;
    }

    if (/cleartext|http:\/\//i.test(title)) {
      const request = snippets.find((snippet) => /(HttpURLConnection|OkHttp|URL\(|loadUrl|WebView)/.test(snippet.file_code || snippet.code)) || null;
      const full = textOf(pack);
      if (!request || !/http:\/\//i.test(full)) continue;
      const deviceData = /Build\.(MODEL|MANUFACTURER|DEVICE|PRODUCT|SERIAL|FINGERPRINT)/.test(full);
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: deviceData ? "medium" : "low",
        basis: "direct_code_path",
        reason: `${request.path} performs an HTTP request to a cleartext endpoint${deviceData ? " while sending device/build data" : ""}.`,
        supporting_evidence: [evidenceRef(request)],
        counterevidence: ["No HTTPS upgrade or cleartext rejection appears in the inspected call path."],
        missing_evidence: [],
        next_steps: [],
        runtime_probe: null,
        pass: 2,
      });
    }
  }
  // Mark the origin so later claim checks can preserve a call-site decision
  // instead of re-deriving a generic claim and regressing it.
  return results.map((result) => ({ ...result, source: "source_rules" }));
}
