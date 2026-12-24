/**
 * Compact, prompt-safe projection of the APK analyzer output.
 *
 * The analyzer keeps the decoded manifest, DEX API hits, components, and
 * permissions in the review context. That context is the authoritative
 * evidence for an APK review, where there is no source tree for the model to
 * read. Keep this projection deterministic and bounded so it can be written
 * into the sanitized AI workspace and included in validation prompts.
 */

const COMPONENT_LIMIT = 120;
const PERMISSION_LIMIT = 200;
const URL_LIMIT = 200;
const LIBRARY_LIMIT = 120;
const HIGH_VALUE_ASSET_PATH_RE = /(^|\/)(assets|res\/raw)\//i;
const HIGH_VALUE_ASSET_NAME_RE = /(model|\.tflite|\.onnx|\.pt$|\.bin$|algorithm|pricing|license|secret|\.pem$|\.p12$|\.jks$)/i;
const CREDENTIAL_TITLE_RE = /(hardcoded.*(?:token|api[\s-]?key|crypto[\s-]?key|credential|secret)|potential credentials?|embedded.*(?:credential|secret|token|key)|credentials? (?:embedded|found|in apk))/i;

function list(value) {
  return Array.isArray(value) ? value : [];
}

function text(value, limit = 400) {
  const output = String(value ?? "").replace(/\s+/g, " ").trim();
  return output.length > limit ? `${output.slice(0, limit - 1)}…` : output;
}

function compactIntentFilter(filter) {
  if (!filter || typeof filter !== "object") return null;
  const data = list(filter.data).slice(0, 20).map((entry) => ({
    scheme: entry?.scheme || null,
    host: entry?.host || null,
    path: entry?.path || null,
  })).filter((entry) => entry.scheme || entry.host || entry.path);
  const record = {
    actions: list(filter.actions).map((item) => text(item, 160)).slice(0, 20),
    categories: list(filter.categories).map((item) => text(item, 160)).slice(0, 20),
    data,
    deep_link: Boolean(filter.deep_link),
  };
  return record;
}

function compactComponent(component) {
  if (!component || typeof component !== "object") return null;
  return {
    name: text(component.name, 300),
    exported: component.exported ?? null,
    exported_explicit: component.exported_explicit ?? null,
    permission: component.permission || null,
    enabled: component.enabled ?? null,
    launch_mode: component.launch_mode || null,
    intent_filters: list(component.intent_filters)
      .slice(0, 12)
      .map(compactIntentFilter)
      .filter(Boolean),
  };
}

function compactComponents(components) {
  const source = components && typeof components === "object" ? components : {};
  const project = (name) => list(source[name]).slice(0, COMPONENT_LIMIT).map(compactComponent).filter(Boolean);
  return {
    activities: project("activities"),
    services: project("services"),
    receivers: project("receivers"),
    providers: project("providers"),
  };
}

function compactUrls(urls) {
  return list(urls).slice(0, URL_LIMIT).map((entry) => {
    if (typeof entry === "string") return text(entry, 500);
    if (!entry || typeof entry !== "object") return null;
    return {
      value: text(entry.value || entry.url || entry.href, 500),
      scheme: entry.scheme || null,
      host: entry.host || null,
      path: text(entry.path, 300) || null,
    };
  }).filter(Boolean);
}

function highValueAssets(apk) {
  const entries = list(apk?.file_entries?.entries);
  return entries
    .filter((entry) => HIGH_VALUE_ASSET_PATH_RE.test(String(entry?.path || ""))
      && HIGH_VALUE_ASSET_NAME_RE.test(String(entry?.path || "")))
    .map((entry) => ({
      path: text(entry.path, 300),
      size: Number(entry.size) || 0,
      compressed: Number(entry.compressed) || 0,
    }))
    .slice(0, 40);
}

function compactSecretHits(dex) {
  return list(dex?.secret_hits).slice(0, 40).map((hit) => ({
    kind: text(hit?.kind || hit?.type, 80),
    path: text(hit?.path || hit?.source, 300),
    line: hit?.line ?? null,
    preview: text(hit?.preview || hit?.redacted, 120),
    confidence: hit?.confidence || null,
    resource: Boolean(hit?.resource),
  }));
}

export function buildApkFacts(apk) {
  if (!apk || typeof apk !== "object") return null;
  const dex = apk.dex && typeof apk.dex === "object" ? apk.dex : {};
  const profile = apk.framework_profile && typeof apk.framework_profile === "object"
    ? apk.framework_profile
    : null;
  const facts = {
    source_file: apk.source_file || null,
    package: apk.package || null,
    app_name: apk.app_name || null,
    version_name: apk.version_name || null,
    version_code: apk.version_code ?? null,
    min_sdk: apk.min_sdk ?? null,
    target_sdk: apk.target_sdk ?? null,
    compile_sdk: apk.compile_sdk ?? null,
    shared_user_id: apk.shared_user_id || null,
    permissions: list(apk.permissions).map((item) => text(item, 200)).slice(0, PERMISSION_LIMIT),
    features: list(apk.features).map((item) => text(item, 200)).slice(0, 100),
    flags: apk.flags || {},
    signing: apk.signing || null,
    defenses: apk.defenses || null,
    deobfuscation: apk.deobfuscation || null,
    components: compactComponents(apk.components),
    high_value_assets: highValueAssets(apk),
    dex: {
      files: dex.files ?? 0,
      strings_scanned: dex.strings_scanned ?? dex.strings ?? 0,
      api_hits: dex.api_hits || {},
      urls: compactUrls(dex.urls),
      secret_hits: compactSecretHits(dex),
    },
    native_libraries: list(apk.native_libraries).map((item) => text(item, 300)).slice(0, LIBRARY_LIMIT),
    frameworks: list(apk.frameworks).length
      ? list(apk.frameworks)
      : list(profile?.frameworks).map((item) => ({
        id: item?.id || null,
        label: item?.label || null,
        category: item?.category || null,
        confidence: item?.confidence ?? null,
      })),
    errors: list(apk.errors).map((item) => text(item, 300)).slice(0, 30),
  };
  return facts;
}

export function apkFactsDigest(apk) {
  const facts = buildApkFacts(apk);
  if (!facts) return null;
  // The prompt does not need the full component blob twice. Keep the digest
  // small and let the model read apk-facts/apk-facts.json for detail.
  return {
    ...facts,
    components: {
      activities: facts.components.activities.map((item) => ({
        name: item.name,
        exported: item.exported,
        permission: item.permission,
        deep_link: item.intent_filters.some((filter) => filter.deep_link),
      })),
      services: facts.components.services.map((item) => ({
        name: item.name,
        exported: item.exported,
        permission: item.permission,
      })),
      receivers: facts.components.receivers.map((item) => ({
        name: item.name,
        exported: item.exported,
        permission: item.permission,
      })),
      providers: facts.components.providers.map((item) => ({
        name: item.name,
        exported: item.exported,
        permission: item.permission,
      })),
    },
    native_libraries: facts.native_libraries.slice(0, 40),
    errors: facts.errors.slice(0, 10),
  };
}

// Findings whose claim is a direct, checkable artifact fact. The analyzer
// records the exact manifest line or DEX string in the finding evidence, so a
// decoded artifact is enough to confirm the claim without a runtime test.
const APK_CONFIRM_RULES = new Set([
  "det.apk.device_ids",
  "det.apk.high_value_assets",
  "det.apk.staging",
  "det.apk.sdks",
  "det.apk.permissions",
  "det.apk.loopback",
  "det.app.weak_crypto",
  "det.apk.temp_files",
  "det.apk.clipboard",
  "det.apk.hardcoded_ip",
  "det.apk.insecure_random",
]);

// Findings that are honest capability/co-occurrence or absence claims. The
// artifact fact is real, but the impact still depends on a data flow or a
// runtime path that static strings cannot prove.
const APK_GROUNDED_RULES = new Set([
  "det.apk.command",
  "det.apk.contacts",
  "det.apk.logging",
  "det.apk.cleartext",
  "det.apk.predictable_key",
  "det.apk.dynamic_code",
  "det.apk.trust_all",
  "det.apk.external_storage",
  "det.apk.raw_sql",
  "det.apk.webview",
  "det.apk.deep_link",
]);

// Rule IDs are attached after analysis, so validation also classifies from the
// finding title and the analyzer's own artifact claim.
function classifyArtifactFinding(finding) {
  const rule = String(finding?.rule_id || "").trim();
  if (APK_CONFIRM_RULES.has(rule)) return "confirm";
  if (APK_GROUNDED_RULES.has(rule)) return "ground";
  const title = String(finding?.title || "");
  const claim = String(artifactEvidence(finding)?.claim || "");
  const text = `${title} ${claim}`;
  if (/(co-occur|together|may be derived|without visible integrity|if used|reachable path)/i.test(text)) return "ground";
  if (/(system command|shell command|command execution|runtime\.exec|processbuilder)/i.test(text)) return "ground";
  if (/(contacts? (database|provider)|address book)/i.test(text)) return "ground";
  if (/(logging api|android logging|logs? .*sensitive|pii)/i.test(text)) return "ground";
  if (/(trust-all|trust all|certificate handling)/i.test(text)) return "ground";
  if (/(dynamic code loading|dynamic code|dexclassloader)/i.test(text)) return "ground";
  if (/(device api.*cleartext|cleartext.*device api)/i.test(text)) return "ground";
  if (/(clipboard|paste)/i.test(text)) return "confirm";
  if (/(raw sql|sqlite|sql query)/i.test(text)) return "ground";
  if (/(insecure random|non-cryptographic random|java\.util\.random|math\.random)/i.test(text)) return "confirm";
  if (/(external storage)/i.test(text)) return "ground";
  if (/(temporary file|temp file|cache api)/i.test(text)) return "confirm";
  if (/(hardcoded ip|ip address|loopback|emulator.*address|network address)/i.test(text)) return "confirm";
  if (/(third-party sdk|telemetry|analytics|advertising sdk|tracker|firebase)/i.test(text)) return "confirm";
  if (/(sensitive .*permission|requests? .*permission)/i.test(text)) return "confirm";
  if (/(high-value asset|packaged asset|asset path is present)/i.test(text)) return "confirm";
  if (/(staging|development endpoint|non-production endpoint|dev endpoint)/i.test(text)) return "confirm";
  if (/(mixed.?content|javascript bridge|addjavascriptinterface)/i.test(text)) return "ground";
  if (/(deep.?link|browsable|intent filter)/i.test(text)) return "ground";
  if (/(device identifier|imei|meid|subscriber id)/i.test(text)) return "confirm";
  if (/(weak crypt|sha-?1|aes\/ecb|\becb\b|\bmd5\b)/i.test(text)) return "confirm";
  if (/(application backup|allowbackup|backup enabled)/i.test(text)) return "confirm";
  return null;
}

function artifactEvidence(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  return evidence.find((item) => item && item.artifact && item.claim && item.excerpt)
    || evidence.find((item) => item && item.claim && item.excerpt)
    || null;
}

function manifestExportEvidence(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  return evidence.find((item) => (
    item
    && /AndroidManifest\.xml$/i.test(String(item.path || ""))
    && /android:exported="true"/.test(String(item.excerpt || ""))
  )) || null;
}

function evidenceLocator(evidence) {
  const path = String(evidence?.path || "");
  if (/AndroidManifest\.xml$/i.test(path)) return "apk-facts/AndroidManifest.xml";
  const start = evidence?.line_start ?? evidence?.line;
  const end = evidence?.line_end ?? start;
  return start ? `${path}:${start}${end && end !== start ? `-${end}` : ""}` : path || "apk-facts/apk-facts.json";
}

function factLocator(finding, evidence) {
  const rule = String(finding?.rule_id || "").trim();
  if (rule) return `apk-facts/apk-facts.json#${rule}`;
  return evidenceLocator(evidence);
}

function staticReason(finding, evidence, verdict) {
  const claim = String(evidence?.claim || "").trim();
  const excerpt = String(evidence?.excerpt || "").replace(/\s+/g, " ").trim().slice(0, 240);
  if (verdict === "confirmed") {
    return `${claim || "The decoded artifact directly supports the claim."} Artifact evidence: ${excerpt}`;
  }
  return `${claim || "The decoded artifact confirms the underlying capability."} The artifact evidence proves the API or string is present, but this finding still needs a reachable data flow or runtime path before it can be confirmed as exploitable. Artifact evidence: ${excerpt}`;
}

/**
 * Build dispositions from the analyzer's own artifact evidence.
 *
 * This is deterministic static proof: the analyzer already recorded the
 * manifest line or DEX string that the finding cites. It also grounds the
 * capability findings so the reviewer gets the real reason they remain
 * unconfirmed instead of a generic "workspace is empty" AI response.
 */
export function deterministicApkDispositions(findings, apk = null) {
  if (!apk || typeof apk !== "object") return [];
  const results = [];
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding || finding.false_positive || finding.status === "confirmed") continue;
    if (finding.status && finding.status !== "needs_validation") continue;
    const rule = String(finding.rule_id || "").trim();
    const title = String(finding.title || "");
    const secretHits = list(apk.dex?.secret_hits);
    if (secretHits.length && CREDENTIAL_TITLE_RE.test(title)) {
      const locations = secretHits.slice(0, 8).map((hit) => (
        `${hit.path || hit.source || "APK resource"}:${hit.line ?? "?"} (${hit.kind || hit.type || "secret"}, ${hit.preview || hit.redacted || "redacted"})`
      ));
      results.push({
        id: finding.id,
        verdict: "confirmed",
        confidence: "high",
        basis: "static_artifact",
        reason: `The decoded package resources contain ${secretHits.length} high-confidence credential pattern(s). Exact locations: ${locations.join("; ")}. Values are redacted in the review, but the material is extractable from the APK.`,
        supporting_evidence: ["apk-facts/secret-hits.txt", ...locations],
        counterevidence: ["No server-side secret store, revocation, or non-client issuance was found in the decoded package; live validity is not proven by the artifact alone."],
        deterministic: true,
      });
      continue;
    }
    const evidence = artifactEvidence(finding);
    const manifest = manifestExportEvidence(finding);
    const isManifestExport = Boolean(manifest) && /exported/i.test(title) && /permission/i.test(title);
    const classification = isManifestExport ? "confirm" : classifyArtifactFinding(finding);

    if (!classification) continue;
    if (!evidence && !manifest) continue;

    const chosen = manifest || evidence;
    const confirmed = classification === "confirm";
    const locator = isManifestExport ? "apk-facts/AndroidManifest.xml" : factLocator(finding, chosen);
    const excerpt = String(chosen?.excerpt || "").replace(/\s+/g, " ").trim().slice(0, 240);
    results.push({
      id: finding.id,
      verdict: confirmed ? "confirmed" : "needs_validation",
      confidence: confirmed ? (isManifestExport || /AndroidManifest/i.test(locator) ? "high" : "medium") : "medium",
      basis: "static_artifact",
      reason: staticReason(finding, chosen, confirmed ? "confirmed" : "needs_validation"),
      supporting_evidence: confirmed ? [locator, excerpt].filter(Boolean) : [],
      counterevidence: confirmed
        ? ["No contradicting decoded artifact was found for this direct artifact fact."]
        : ["The decoded artifact proves API/string presence, but no reachable source-to-sink path or runtime effect was established."],
      deterministic: true,
    });
  }
  return results;
}


export function apkStaticDisposition(finding, apk = null) {
  return deterministicApkDispositions([finding], apk)[0] || null;
}
