import fs from "node:fs";
import path from "node:path";

// Severity is graded from the effect the artifact actually demonstrates, not
// from a global ceiling. A finding can move up or down here. Findings we
// cannot inspect keep the severity the review assigned and are left alone.

const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const COMPONENT_RE = /\b([A-Z][A-Za-z0-9_$]*(?:Activity|Service|Provider|Receiver|WebView|Bridge|Manager|Helper|Client))\b/g;
const COMPONENT_ELEMENT_RE = /<(activity|service|provider|receiver)\b[^>]*\bname="([^"]+)"[^>]*>/gi;

function rank(value) {
  return RANK[String(value || "").toLowerCase()] || 0;
}

function textOf(finding) {
  return [
    finding?.title,
    finding?.impact,
    finding?.background,
    finding?.description,
    ...(Array.isArray(finding?.evidence) ? finding.evidence.slice(0, 4).map((item) => `${item?.path || ""} ${item?.excerpt || ""}`) : []),
  ].filter(Boolean).join(" ");
}

function componentNames(finding) {
  const names = new Set();
  for (const match of textOf(finding).matchAll(COMPONENT_RE)) names.add(match[1]);
  return [...names];
}

function readSource(file) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > 400_000) return null;
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

function buildSourceIndex(root) {
  const index = new Map();
  if (!root || !fs.existsSync(root)) return index;
  const stack = [root];
  let visited = 0;
  while (stack.length && visited < 20_000) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!["node_modules", ".git", "build", "dist", "__MACOSX"].includes(entry.name)) stack.push(full);
        continue;
      }
      if (!/\.(java|kt|kts|js|jsx|ts|tsx|py|rb|php|go|cs|swift|m|mm)$/i.test(entry.name)) continue;
      const base = entry.name.replace(/\.[^.]+$/, "").toLowerCase();
      if (!index.has(base)) index.set(base, full);
      visited += 1;
    }
  }
  return index;
}

function sourceForComponent(index, name) {
  const base = String(name || "").split(".").pop().toLowerCase();
  if (!base) return null;
  return index.get(base) || index.get(base.replace(/\$.*$/, "")) || null;
}

function manifestForComponent(manifestXml, lineStart) {
  if (!manifestXml) return null;
  const lines = String(manifestXml).split(/\r?\n/);
  const start = Math.max(0, (Number(lineStart) || 1) - 4);
  const end = Math.min(lines.length, (Number(lineStart) || 1) + 3);
  const windowText = lines.slice(start, end).join("\n");
  let name = null;
  let tag = null;
  for (const match of windowText.matchAll(COMPONENT_ELEMENT_RE)) {
    name = match[2];
    tag = match[1].toLowerCase();
  }
  const exported = /android:exported="true"/i.test(windowText);
  const permission = /android:permission="([^"]+)"/i.exec(windowText)?.[1] || null;
  const grantUriPermissions = /android:grantUriPermissions="true"/i.test(windowText);
  const browsable = /BROWSABLE/i.test(windowText);
  return { name, tag, exported, permission, grantUriPermissions, browsable };
}

function manifestByName(manifestXml, name) {
  if (!manifestXml || !name) return null;
  const lines = String(manifestXml).split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (!new RegExp(`name="[^"]*${name.replace(/[$]/g, "\\$")}"`, "i").test(lines[i])) continue;
    const windowText = lines.slice(i, i + 8).join("\n");
    const tag = /<(activity|service|provider|receiver)\b/i.exec(lines[i])?.[1]?.toLowerCase() || null;
    return {
      name,
      tag,
      exported: /android:exported="true"/i.test(windowText),
      permission: /android:permission="([^"]+)"/i.exec(windowText)?.[1] || null,
      grantUriPermissions: /android:grantUriPermissions="true"/i.test(windowText),
      browsable: /BROWSABLE/i.test(windowText),
      line: i + 1,
    };
  }
  return null;
}

function analyzeSource(source, finding, manifest, bridgeSource = "") {
  const text = `${String(source || "")}\n${String(bridgeSource || "")}`;
  const claimText = `${textOf(finding)} ${(finding?.claims || []).map((item) => item?.statement || "").join(" ")}`;
  const kind = manifest?.tag
    || (/ContentProvider/.test(text) ? "provider" : /Service/.test(text) ? "service" : /BroadcastReceiver/.test(text) ? "receiver" : /Activity/.test(text) ? "activity" : null);
  const exported = Boolean(manifest?.exported) && !manifest?.permission;
  const codeInput = /getIntent\(|getQueryParameter|getStringExtra|getParcelableExtra|getSerializableExtra|getLongExtra|getIntExtra|getBooleanExtra|getBundleExtra|Bundle\s+\w+/i.test(text);
  const providerInput = kind === "provider" && /\b(?:query|call)\s*\(/i.test(text);
  const serviceInput = kind === "service" && /onBind\s*\(/i.test(text);
  const input = codeInput || providerInput || serviceInput;
  const webViewLoad = /loadUrl\(|loadDataWithBaseURL\(/i.test(text);
  const bridge = /addJavascriptInterface\(/i.test(text);
  const bridgeSensitive = /getToken\s*\(|getPassword\s*\(|readFile\s*\(|getSecret\s*\(|@JavascriptInterface[\s\S]{0,300}(token|password|readFile|secret|credential)/i.test(text);
  const sqlConcat = /rawQuery\([^;]{0,400}\+/i.test(text) || /execSQL\([^;]{0,400}\+/i.test(text) || /LIKE\s*'%"?\s*\+/i.test(text);
  const sqlSink = /rawQuery\(|execSQL\(/i.test(text);
  // State changes must be real writes, not activity results or navigation.
  const stateChange = /execSQL\(\s*"(?:UPDATE|INSERT|DELETE)|getWritableDatabase\(|\bupdate\(|\bdelete\(|call\(\s*"withdraw|openFileOutput|edit\(\)\.put/i.test(text);
  const returnedToCaller = /setResult\([^;]{0,200}(Intent|data|extras)|setResult\(/i.test(text) && /getIntent|Extra|getData/i.test(text);
  const fileRead = /FileReader|FileInputStream|openFileInput|readFile\s*\(/i.test(text);
  const sensitiveData = /account|balance|owner|password|token|device_key|ssn|card|iban|private|secret/i.test(text)
    || /account|balance|payment|bank/i.test(claimText);

  if (!exported) {
    if (/hardcoded|embedded|credential|token|api[ -]?key|secret/i.test(claimText) && /Authorization|Bearer|\/api\/login/i.test(text)) {
      return { effect: "credential_used_for_auth", severity: "critical", basis: "Embedded credential is used in an authentication request." };
    }
    return null;
  }

  if (kind === "provider") {
    if (sqlConcat && sensitiveData) {
      return { effect: "unauthenticated_data_return", severity: "critical", basis: "Exported provider passes caller input into concatenated SQL and returns sensitive rows." };
    }
    if (stateChange && input && sensitiveData) {
      return { effect: "unauthenticated_state_change", severity: "critical", basis: "Exported provider performs a caller-driven change to sensitive state." };
    }
    if (sqlSink && sensitiveData) {
      return { effect: "unauthenticated_data_return", severity: "high", basis: "Exported provider returns sensitive rows without a permission." };
    }
    return { effect: "exported_capability", severity: "medium", basis: "Provider is exported without permission; no sensitive sink was found." };
  }

  if (kind === "service") {
    if (bridgeSensitive || /getString\(\s*"[^"]*(?:key|token|secret)|device_key/i.test(text)) {
      return { effect: "credential_exposure", severity: "high", basis: "Exported service returns credentials or keys to any binding app." };
    }
    if (stateChange && input && sensitiveData) {
      return { effect: "caller_state_change", severity: "high", basis: "Exported service performs a caller-driven sensitive change." };
    }
    return { effect: "exported_capability", severity: "medium", basis: "Service is exported without permission; no sensitive action was found." };
  }

  if (kind === "receiver") {
    if (stateChange && input) {
      return { effect: "caller_state_change", severity: "high", basis: "Exported receiver performs a caller-driven change." };
    }
    return { effect: "exported_capability", severity: "medium", basis: "Receiver is exported without permission; no sensitive action was found." };
  }

  // Activity or WebView surface.
  if (webViewLoad && bridge && bridgeSensitive && codeInput) {
    return { effect: "credential_and_file_exposure", severity: "critical", basis: "Exported activity loads caller content into a WebView whose JavaScript bridge returns credentials and files." };
  }
  if (returnedToCaller && sensitiveData) {
    return { effect: "returned_data_to_caller", severity: "high", basis: "Exported activity returns caller-selected sensitive data through a result." };
  }
  if (codeInput && (fileRead || sqlSink) && sensitiveData) {
    return { effect: "data_display_path", severity: "medium", basis: "Exported activity reads sensitive data with caller input but does not return it to the caller." };
  }
  if (/DexClassLoader|PathClassLoader/i.test(text)
    && /getExternalFilesDir|getExternalStorage|external storage|new File\(/i.test(text)
    && !/MessageDigest|Signature|checksum|verify/i.test(text)) {
    return { effect: "untrusted_code_loading", severity: "high", basis: "Code is loaded from an external path without an integrity check." };
  }
  return { effect: "exported_capability", severity: "medium", basis: "Component is exported without permission; no caller-controlled effect was found." };
}

function credentialIdentifiers(finding) {
  const haystack = [
    ...(Array.isArray(finding?.evidence) ? finding.evidence.map((item) => item?.excerpt || "") : []),
    finding?.impact,
    finding?.title,
  ].join(" ");
  // Resource and variable names are the only reliable link between a bundled
  // value and a code path. Generic words such as "token" match everything.
  return [...new Set(
    [...haystack.matchAll(/\b([a-z][a-z0-9_]*(?:token|api_key|apikey|admin_key|crypto_key|secret|password)[a-z0-9_]*)\b/gi)]
      .map((match) => match[1])
      .filter((name) => name.includes("_"))
      .map((name) => name.toLowerCase()),
  )];
}

function networkProfile(finding) {
  const title = String(finding?.title || "");
  if (!/cleartext|unencrypted http|http traffic|plain ?http/i.test(title)) return null;
  const text = textOf(finding);
  const hosts = [...text.matchAll(/https?:\/\/([^"'\s/]+)/gi)]
    .map((match) => match[1].toLowerCase().replace(/[<>,;"')\]]+$/, "").replace(/:\d+$/, ""));
  const credentials = /token|credential|api[ -]?key|authorization|bearer/i.test(text);
  const nonLabHost = hosts.some((host) => !/^(?:10\.0\.2\.2|127\.0\.0\.1|localhost|host\.docker\.internal|\[::1\])$/i.test(host));
  if (credentials) {
    return {
      effect: "cleartext_credentials",
      severity: nonLabHost ? "critical" : "high",
      basis: nonLabHost
        ? "Credentials are sent over cleartext to a non-lab host; a network attacker can capture them."
        : "Credentials are sent over cleartext to a loopback, emulator, or lab endpoint; interception is realistic but the host is not production.",
      hosts,
    };
  }
  return { effect: "cleartext_transport", severity: "medium", basis: "Traffic is unencrypted without evidence of credentials in the request." };
}

function credentialProfile(finding, sourceIndex, sourceOf) {
  const names = credentialIdentifiers(finding);
  if (!names.length) {
    return { effect: "credential_present_unused", severity: "high", basis: "Credential is present in the artifact; no application reference to it was found.", identifiers: 0 };
  }
  // Reading an entire large source tree for every credential finding is too
  // expensive. Scan a bounded number of files and stop.
  let files = 0;
  let bytes = 0;
  let referenced = false;
  const matches = (source) => names.some((name) => new RegExp(`\\b${name}\\b`, "i").test(source));
  for (const file of sourceIndex.values()) {
    if (files >= 3000 || bytes >= 60_000_000) break;
    const source = sourceOf(file);
    if (!source) continue;
    files += 1;
    bytes += source.length;
    if (!matches(source)) continue;
    referenced = true;
    if (/Authorization|Bearer/i.test(source)) {
        return { effect: "credential_used_for_auth", severity: "critical", basis: "Embedded credential is used in the code path that builds an authentication request.", identifiers: names.length };
    }
  }
  if (referenced) {
    return { effect: "credential_referenced", severity: "high", basis: "Embedded credential is referenced by application code, but no authentication use was found.", identifiers: names.length };
  }
  return { effect: "credential_present_unused", severity: "high", basis: "Credential is present in the artifact, but no code path references it.", identifiers: names.length };
}

export function adjudicateSeverities({ findings = [], sourceRoot = null, repo = null, manifestXml = null, onEvent = () => {} } = {}) {
  const list = Array.isArray(findings) ? findings : [];
  if (!list.length) return { checked: 0, changed: 0 };
  const index = buildSourceIndex(sourceRoot || repo);
  const cache = new Map();
  const sourceOf = (file) => {
    if (!file) return null;
    if (!cache.has(file)) cache.set(file, readSource(file));
    return cache.get(file);
  };
  const candidates = [];
  for (const finding of list) {
    if (finding?.false_positive) continue;
    const sourceRule = finding.source === "opengrep"
      && /\bAWS\b|access key|secret|credential|api[ -]?key|private key|weak crypt|md5|sha-?1|ecb|\bdes\b/i.test(String(finding?.title || ""));
    // A secret or crypto rule match in CloudServicesActivity.java is not an
    // exported-component finding. Clear the inferred component so the
    // credential profile owns the severity instead of exported_capability.
    const names = sourceRule ? [] : componentNames(finding);
    const credentialLike = /hardcoded|embedded|packaged|bundled|stored|resource|apk|detected/i.test(`${finding?.title || ""} ${finding?.category || ""}`)
      && /credential|token|api[ -]?key|access key|secret|password|crypto key|admin key|private key|\bAWS\b/i.test(`${finding?.title || ""}`)
      && !/ip address|ip addresses|hostname|endpoint|cleartext|http/i.test(`${finding?.title || ""}`);
    const network = !names.length && !credentialLike ? networkProfile(finding) : null;
    if (!names.length && !credentialLike && !network) continue;
    const manifest = names.length ? manifestByName(manifestXml, names[0]) : null;
    let profile = null;
    let component = names[0] || null;
    for (const name of names) {
      const file = sourceForComponent(index, name);
      const source = file ? sourceOf(file) : null;
      if (!source) continue;
      const bridgeName = /addJavascriptInterface\(new\s+[\w.$]*?([A-Z][A-Za-z0-9_$]*)/.exec(source)?.[1] || null;
      const bridgeFile = bridgeName ? sourceForComponent(index, bridgeName) : null;
      const binderNames = [...String(source).matchAll(/new\s+([\w.$]+)\s*\(/g)]
        .map((match) => match[1])
        .filter((nameMatch) => /\$|Stub|Binder/i.test(nameMatch))
        .slice(0, 2);
      const binderSources = binderNames
        .map((nameMatch) => sourceForComponent(index, nameMatch))
        .filter(Boolean)
        .map((fileMatch) => sourceOf(fileMatch) || "");
      const bridgeSource = [bridgeFile ? sourceOf(bridgeFile) : "", ...binderSources].filter(Boolean).join("\n");
      const next = analyzeSource(source, finding, manifest?.name && name === manifest.name ? manifest : manifestByName(manifestXml, name), bridgeSource);
      if (next) { profile = next; component = name; break; }
    }
    if (!profile && credentialLike) {
      profile = credentialProfile(finding, index, sourceOf);
      component = null;
    }
    if (!profile && network) {
      profile = network;
      component = network.hosts?.length ? `network:${[...network.hosts].sort().join(",")}` : "network";
    }
    if (!profile) continue;
    // Unresolved credentials are only raised to high; never used to pull a
    // critical finding down on missing identifiers.
    if (profile.effect.startsWith("credential_") && profile.identifiers === 0
      && rank(finding.severity) >= rank("critical")) continue;
    const title = String(finding.title || "");
    const specific = component
      ? new RegExp(`\\b${component.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(title)
      : false;
    candidates.push({ finding, profile, component, specific });
  }

  // One severity verdict per component and effect. Prefer the finding whose
  // title names the component; leave the duplicate at its claimed severity.
  candidates.sort((left, right) => (
    Number(right.specific) - Number(left.specific)
    || rank(right.profile.severity) - rank(left.profile.severity)
    || (right.finding?.evidence?.length || 0) - (left.finding?.evidence?.length || 0)
  ));
  const covered = new Map();
  let checked = 0;
  let changed = 0;
  for (const { finding, profile, component } of candidates) {
    checked += 1;
    const key = `${String(component || "credential").toLowerCase()}|${profile.effect}`;
    const previous = String(finding.severity || "").toLowerCase();
    if (covered.has(key)) {
      // Another finding already carries the verdict for this component and
      // effect. Leave the duplicate at its claimed severity rather than
      // counting the same issue twice.
      continue;
    }
    const next = profile.severity;
    if (!next) continue;
    covered.set(key, { id: finding.id, severity: next });
    if (next === previous) continue;
    finding.severity_adjudication = {
      previous,
      severity: next,
      effect: profile.effect,
      basis: profile.basis,
      at: new Date().toISOString(),
    };
    finding.severity_adjudicated = true;
    finding.severity = next;
    changed += 1;
    onEvent({
      level: rank(next) > rank(previous) ? "warn" : "info",
      message: `Severity adjusted: ${finding.id} ${previous} -> ${next} (${profile.effect}) - ${profile.basis}`,
    });
  }

  if (checked) {
    onEvent({
      level: "info",
      message: `Severity adjudication: ${checked} finding(s) checked against the artifact; ${changed} adjusted.`,
    });
  }
  return { checked, changed };
}
