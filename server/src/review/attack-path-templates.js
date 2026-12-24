// Reusable attack-path templates. Each template is a small, deterministic
// chain assembled from facts the review already proved or observed. Templates
// are intentionally conservative: they test reachability or compare two
// concrete requests, and they never claim impact that the chain cannot prove.

const SENSITIVE_COMPONENT = /(?:admin|debug|diag|internal|settings|preference|webview|preview|account|profile|upload|export|sync|test|lab|developer|console)/i;
const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1|10\.0\.2\.2|10\.0\.2\.3|host\.docker\.internal)$/i;
// Static DEX inventories contain documentation, XML namespaces, and SDK
// placeholders. They are not app endpoints and must not become attack paths.
const PLACEHOLDER_URL = /\{|\}|<|>|example\.(?:com|org|net)|schemas?\.(?:android|microsoft)\.com|developer\.android\.com|netservices|servicebus|w3\.org|xmlsoap\.org|adobe\.com|purl\.org|after\.start|efmockserver|send-beacons|googleapis|google-analytics|googletagmanager|app-measurement|crashlytics|doubleclick|googlesyndication|facebook\.com|^[a-z][a-z0-9+.-]*:\/\/\/?$/i;

function findingCorpus(document = null, review = null) {
  const parts = [];
  for (const finding of Array.isArray(document?.findings) ? document.findings : []) {
    parts.push(finding?.title, finding?.impact, finding?.description, finding?.recommendation);
    for (const evidence of Array.isArray(finding?.evidence) ? finding.evidence : []) {
      parts.push(evidence?.path, evidence?.claim, evidence?.excerpt);
    }
  }
  for (const scan of [review?.android_scan, review?.web_scan, review?.dynamic]) {
    for (const module of Array.isArray(scan?.modules) ? scan.modules : []) {
      for (const observation of Array.isArray(module?.observations) ? module.observations : []) {
        parts.push(observation?.url, observation?.request_url, observation?.reason);
      }
    }
  }
  return parts.filter(Boolean).join("\n");
}

function endpointIsRelevant(url, document, review) {
  if (PLACEHOLDER_URL.test(url)) return false;
  const corpus = findingCorpus(document, review);
  if (!corpus) return false;
  try {
    const parsed = new URL(url);
    return corpus.includes(parsed.host) || corpus.includes(parsed.pathname) || corpus.includes(url);
  } catch {
    return false;
  }
}

function tStep(kind, target, action, { safety = "read_only", expected = "", consumes = "", produces = "", ...extra } = {}) {
  return {
    kind,
    target: String(target || "").trim().slice(0, 600),
    action: String(action || "").trim().slice(0, 600),
    safety,
    expected_evidence: String(expected || "").slice(0, 400),
    stop_condition: "",
    consumes,
    produces,
    ...extra,
  };
}

function tPath({ id, title, goal, impact, confidence = "medium", severity = "medium", preconditions = [], requiredFacts = [], steps = [], successCriteria = "", why = "" }) {
  return {
    id,
    title: String(title || "").trim().slice(0, 240),
    goal: String(goal || "").trim().slice(0, 600),
    impact: String(impact || "").trim().slice(0, 1000),
    confidence: ["low", "medium", "high"].includes(confidence) ? confidence : "medium",
    severity_if_successful: ["critical", "high", "medium", "low"].includes(severity) ? severity : "medium",
    preconditions: preconditions.map((item) => String(item || "").trim()).filter(Boolean).slice(0, 8),
    required_facts: requiredFacts.map((item) => String(item || "").trim()).filter(Boolean).slice(0, 20),
    steps: steps.map((item, index) => ({
      ...item,
      depends_on: index === 0 ? [] : [index],
    })),
    success_criteria: String(successCriteria || "").trim().slice(0, 600),
    why_this_path: String(why || "").trim().slice(0, 800),
    origin: "deterministic",
    status: "proposed",
    linear: true,
  };
}

function hostOf(value) {
  try { return new URL(String(value || "")).hostname.toLowerCase(); } catch { return ""; }
}

function packageNameOf(graph, review, context) {
  return String(graph?.summary?.package || review?.partial?.apk?.package || context?.apk?.package || "").trim();
}

function componentClass(packageName, name) {
  const value = String(name || "");
  if (!value) return "";
  return packageName && value.startsWith(`${packageName}.`) ? value.slice(packageName.length) : value;
}

function quote(value) {
  return `'${String(value || "").replace(/'/g, `'\\''`)}'`;
}

function cleartextTemplates({ graph, packageName, document, review }) {
  // Web reviews already have captured HTTP evidence. Treating every endpoint
  // as a transport finding produces noisy HTTPS comparisons against a server
  // that may not listen on TLS at all.
  if (!packageName) return [];
  const paths = [];
  const endpoints = (Array.isArray(graph?.nodes) ? graph.nodes : [])
    .filter((node) => node?.type === "endpoint" && /^http:\/\//i.test(String(node.label || "")))
    .filter((node) => {
      const host = hostOf(node.label);
      return host
        && !LOCAL_HOST.test(host)
        && !/\.invalid$/i.test(host)
        && !PLACEHOLDER_URL.test(String(node.label || ""))
        && endpointIsRelevant(node.label, document, review);
    })
    .slice(0, 3);
  for (const [index, node] of endpoints.entries()) {
    const httpUrl = String(node.label || "");
    let httpsUrl = "";
    try {
      const parsed = new URL(httpUrl);
      parsed.protocol = "https:";
      httpsUrl = parsed.href;
    } catch { continue; }
    const host = hostOf(httpUrl);
    paths.push(tPath({
      id: `AP-T${String(index + 1).padStart(2, "0")}`,
      title: `Test cleartext transport for ${host}${new URL(httpUrl).pathname}`,
      goal: "Compare the cleartext endpoint with the same path over HTTPS to determine whether the HTTP path exposes data or behavior that TLS does not.",
      impact: "If the HTTP request returns application data or accepts a sensitive request, the path proves that the cleartext transport is usable rather than merely referenced.",
      confidence: "medium",
      severity: "medium",
      preconditions: ["The endpoint is reachable from the authorized test environment."],
      requiredFacts: [node.id, packageName ? `package:${packageName}` : null].filter(Boolean),
      steps: [
        tStep("http", httpUrl, "Request the cleartext endpoint and record status, headers, body, and redirects.", {
          expected: "An HTTP response, a redirect to HTTPS, or a clear transport rejection.",
          consumes: "the cleartext endpoint from the APK facts",
          produces: "the cleartext response and redirect behavior",
        }),
        tStep("http", httpsUrl, "Request the same path over HTTPS and compare status, headers, body, and redirect behavior with the cleartext response.", {
          expected: "A response difference or transport difference between HTTP and HTTPS.",
          consumes: "the response and path from step 1",
          produces: "evidence that HTTP exposes data or behavior not available over TLS",
        }),
      ],
      successCriteria: "The cleartext request returns data or accepts a request that the HTTPS path does not, or the HTTP path is reachable without a transport-level rejection.",
      why: `The APK references ${httpUrl}, which is a concrete cleartext endpoint. The paired HTTPS request is derived from the same host and path.`,
    }));
  }
  return paths;
}

function deepLinkTemplates({ graph, packageName }) {
  if (!packageName) return [];
  const paths = [];
  const links = (Array.isArray(graph?.nodes) ? graph.nodes : [])
    .filter((node) => node?.type === "deep_link" && node.id)
    .filter((node) => !PLACEHOLDER_URL.test(String(node.label || "")))
    .slice(0, 3);
  for (const [index, node] of links.entries()) {
    const uri = String(node.label || "").trim();
    if (!uri || uri === "://") continue;
    const edge = (graph.edges || []).find((item) => item.from === node.id && /^component:/.test(String(item.to || "")));
    const component = edge ? (graph.nodes || []).find((item) => item.id === edge.to) : null;
    if (component && component.exported === false) continue;
    paths.push(tPath({
      id: `AP-T${String(index + 4).padStart(2, "0")}`,
      title: `Test deep link handling for ${uri}`,
      goal: "Launch the discovered deep link directly and record which component or route handles it.",
      impact: "If the deep link opens a sensitive screen, WebView, or authenticated route without validation, the path supplies a concrete reachability chain for follow-up testing. Reachability alone is not proof of impact.",
      confidence: "medium",
      severity: "medium",
      preconditions: ["The package is installed on the authorized emulator."],
      requiredFacts: [node.id, component?.id, `package:${packageName}`].filter(Boolean),
      steps: [
        tStep("deeplink", node.id, "Launch the exported deep link directly and record the resulting activity, route, or error.", {
          expected: "The target activity/route opens, or the intent is rejected with a clear error.",
          consumes: "the deep link from the APK manifest",
          produces: "the component and route selected by the deep link",
        }),
        tStep("adb", packageName, `adb shell logcat -d -t 200 | grep -F ${packageName}`, {
          expected: "A log line from the app that names the activity or route opened by the deep link.",
          consumes: "the deep-link launch from step 1",
          produces: "the app's own log line for the route selected by the deep link",
        }),
      ],
      successCriteria: "The deep link reaches a component and the runtime log or UI identifies the route it selected.",
      why: `The APK exports ${uri}${component?.label ? ` to ${component.label}` : ""}. The launch and observation commands are concrete.`,
    }));
  }
  return paths;
}

function exportedActivityTemplates({ graph, packageName }) {
  if (!packageName) return [];
  const paths = [];
  const activities = (Array.isArray(graph?.nodes) ? graph.nodes : [])
    .filter((node) => node?.type === "activity" && node.exported === true)
    .filter((node) => SENSITIVE_COMPONENT.test(`${node.label || ""} ${node.name || ""}`))
    .slice(0, 3);
  for (const [index, node] of activities.entries()) {
    const name = String(node.label || node.name || "");
    const cls = componentClass(packageName, name);
    if (!cls) continue;
    paths.push(tPath({
      id: `AP-T${String(index + 7).padStart(2, "0")}`,
      title: `Test exported activity ${name} for unauthenticated UI access`,
      goal: "Launch the sensitive exported activity directly and inspect the UI it exposes without going through the app's normal navigation.",
      impact: "If the activity opens without a permission or authentication gate and renders sensitive content, the path proves reachability of that surface. Data exposure still depends on what the UI actually renders.",
      confidence: "medium",
      severity: "medium",
      preconditions: ["The package is installed on the authorized emulator."],
      requiredFacts: [node.id, `package:${packageName}`],
      steps: [
        tStep("adb", `component:activities:${name}`, "Launch the exported activity directly and record whether it opens without a permission prompt.", {
          expected: "The activity starts, or a permission denial/security exception is returned.",
          consumes: "the exported component from the manifest",
          produces: "direct access to the activity surface",
        }),
        tStep("adb", packageName, "adb shell uiautomator dump --compressed /sdcard/window_dump.xml >/dev/null; cat /sdcard/window_dump.xml", {
          expected: "The UI hierarchy of the opened activity.",
          consumes: "the activity launch from step 1",
          produces: "the visible fields, controls, and content of the activity",
        }),
      ],
      successCriteria: "The activity opens without a permission prompt and the UI dump shows the sensitive surface.",
      why: `The manifest exports ${name} without a permission guard, and the component name matches a sensitive surface.`,
    }));
  }
  return paths;
}

function findingReplayTemplates({ graph, packageName, document, review }) {
  if (!packageName || !document) return [];
  const paths = [];
  const findings = (Array.isArray(document.findings) ? document.findings : [])
    .filter((finding) => !finding?.false_positive)
    .filter((finding) => String(finding?.proof_of_concept?.type || "").toLowerCase() === "adb")
    .slice(0, 3);
  for (const [index, finding] of findings.entries()) {
    const lines = String(finding?.proof_of_concept?.code || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith("#"));
    const commands = lines.filter((line) => /^(?:adb\s+shell\s+)?(?:am|content|dumpsys|pm|run-as|cmd|settings|logcat)\b/i.test(line));
    if (commands.length !== 1) continue;
    const command = commands[0];
    const expected = String(finding?.proof_of_concept?.expected_vulnerable || "The captured payload produces its reported runtime output.").slice(0, 300);
    paths.push(tPath({
      id: `AP-T${String(index + 10).padStart(2, "0")}`,
      title: `Replay ${finding.id || "finding"} and capture runtime evidence`,
      goal: "Re-run the captured Android proof of concept and capture its runtime output without asserting impact beyond what the output shows.",
      impact: "This path confirms or refutes the captured runtime behavior. It does not by itself prove data disclosure or privilege gain unless the output contains the claimed data.",
      confidence: "medium",
      severity: ["critical", "high", "medium", "low"].includes(finding.severity) ? finding.severity : "medium",
      preconditions: ["The package is installed on the authorized emulator."],
      requiredFacts: [finding.id ? `finding:${finding.id}` : null, `package:${packageName}`].filter(Boolean),
      steps: [
        tStep("adb", packageName, command, {
          expected,
          consumes: `the captured proof of concept from ${finding.id || "the finding"}`,
          produces: "the runtime output of the captured command",
        }),
        tStep("adb", packageName, "adb shell logcat -d -t 500", {
          expected: "The command marker, error, or runtime output that confirms or refutes the finding.",
          consumes: "the command run in step 1",
          produces: "runtime evidence for the captured proof of concept",
        }),
      ],
      successCriteria: "The replayed command produces the expected runtime output or a clear rejection.",
      why: `Finding ${finding.id || "(unnamed)"} has a single captured Android command that can be replayed and observed.`,
    }));
  }
  return paths;
}

function shellWords(line) {
  const words = [];
  let current = "";
  let quote = null;
  let escaped = false;
  for (const character of String(line || "")) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (character === quote) quote = null;
      else current += character;
      continue;
    }
    if (character === "'" || character === "\"") {
      quote = character;
      continue;
    }
    if (/\s/.test(character)) {
      if (current) {
        words.push(current);
        current = "";
      }
      continue;
    }
    current += character;
  }
  if (current) words.push(current);
  return words;
}

function curlRequests(code) {
  const logical = [];
  let buffer = "";
  for (const rawLine of String(code || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const continued = line.endsWith("\\");
    buffer += `${buffer ? " " : ""}${continued ? line.slice(0, -1).trimEnd() : line}`;
    if (!continued) {
      if (buffer) logical.push(buffer);
      buffer = "";
    }
  }
  if (buffer) logical.push(buffer);
  const requests = [];
  for (const line of logical) {
    if (!/^curl\b/i.test(line)) continue;
    const words = shellWords(line).slice(1);
    let url = "";
    let method = "";
    let body = null;
    const headers = {};
    for (let index = 0; index < words.length; index += 1) {
      const word = words[index];
      const next = () => words[++index] || "";
      if (word === "-X" || word === "--request") {
        method = next().toUpperCase();
      } else if (word === "-H" || word === "--header") {
        const raw = next();
        const separator = raw.indexOf(":");
        if (separator > 0) headers[raw.slice(0, separator).trim()] = raw.slice(separator + 1).trim();
      } else if (/^--(?:data|data-binary|data-raw|data-urlencode|data-ascii)$/.test(word) || word === "-d") {
        if (body == null) body = next();
      } else if (/^--data(?:-binary|-raw|-urlencode)?=/.test(word) && body == null) {
        body = word.slice(word.indexOf("=") + 1);
      } else if (word === "--url") {
        url = next();
      } else if (!url && /^https?:\/\//i.test(word)) {
        url = word;
      }
    }
    if (!url) continue;
    if (!method) method = body != null ? "POST" : "GET";
    requests.push({ url, method, headers, body });
  }
  return requests;
}

function evidenceMarker(finding) {
  for (const item of Array.isArray(finding?.evidence) ? finding.evidence : []) {
    const excerpt = String(item?.excerpt || "");
    const title = excerpt.match(/<title[^>]*>([^<]{2,120})<\/title>/i);
    if (title) return title[1].trim();
    const jsonKey = excerpt.match(/\{\s*"([^"]{2,60})"\s*:/);
    if (jsonKey) return `"${jsonKey[1]}"`;
    const marker = excerpt.split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line
        && !/^HTTP\b/i.test(line)
        && !/^(?:GET|POST|PUT|PATCH|DELETE)\s/i.test(line)
        && /(?:internal response|root:x:0:0|uid=|token=|api[_-]?key|BEGIN [A-Z ]+PRIVATE KEY)/i.test(line));
    if (marker) return marker.slice(0, 80);
    const csvHeader = excerpt.split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => /^[A-Za-z][A-Za-z0-9_ -]*(?:,[A-Za-z][A-Za-z0-9_ -]*){2,}$/.test(line));
    if (csvHeader) return csvHeader.slice(0, 120);
  }
  return "";
}

function evidenceExactBody(finding) {
  for (const item of Array.isArray(finding?.evidence) ? finding.evidence : []) {
    const match = String(item?.excerpt || "").match(/^\s*Internal response:\s*(.+)$/mi);
    if (match) return match[1].trim();
  }
  return "";
}

function acceptableStatuses(finding) {
  const explicit = new Set();
  const expected = String(finding?.proof_of_concept?.expected_vulnerable || "");
  for (const match of expected.matchAll(/\b([23]\d\d)\b/g)) explicit.add(Number(match[1]));
  for (const item of Array.isArray(finding?.evidence) ? finding.evidence : []) {
    for (const match of String(item?.excerpt || "").matchAll(/\bHTTP\s+([23]\d\d)\b/gi)) explicit.add(Number(match[1]));
  }
  if (explicit.size) return [...explicit];
  return [200, 201, 202, 204, 301, 302, 303, 307, 308];
}

function evidenceLocation(finding) {
  for (const item of Array.isArray(finding?.evidence) ? finding.evidence : []) {
    const match = String(item?.excerpt || "").match(/\bLocation:\s*(\S+)/i);
    if (match) return match[1];
  }
  return "";
}

function baselineRequest(exploit, requests) {
  const earlier = requests
    .slice(0, -1)
    .reverse()
    .find((request) => request.method === "GET" && request.body == null);
  if (earlier && earlier.url !== exploit.url) return earlier;
  if (exploit.method === "GET") {
    try {
      const parsed = new URL(exploit.url);
      const stripped = new URL(exploit.url);
      stripped.search = "";
      stripped.hash = "";
      if (stripped.href !== parsed.href) {
        return { url: stripped.href, method: "GET", headers: {}, body: null };
      }
      if (parsed.pathname !== "/") {
        return { url: `${parsed.origin}/`, method: "GET", headers: {}, body: null };
      }
    } catch {
      return null;
    }
  }
  return { url: exploit.url, method: "GET", headers: {}, body: null };
}

function loginBodyVariants(exploit) {
  if (exploit.method !== "POST" || !exploit.body) return null;
  let params;
  try {
    params = new URLSearchParams(exploit.body);
  } catch {
    return null;
  }
  if (!params.has("password")) return null;
  const userKey = [...params.keys()].find((key) => /user|email|login|account/i.test(key));
  if (!userKey) return null;
  const passKey = [...params.keys()].find((key) => /pass/i.test(key)) || "password";
  const make = (user, pass) => {
    const next = new URLSearchParams(params);
    next.set(userKey, user);
    next.set(passKey, pass);
    return next.toString();
  };
  return {
    control: make("helio-scan-invalid", "invalid"),
    falseCondition: make("' OR 1=2--", "x"),
    trueCondition: make("' OR 1=1--", "x"),
  };
}

function webFindingTemplates({ packageName, document }) {
  if (!document) return [];
  const findings = (Array.isArray(document.findings) ? document.findings : [])
    .filter((finding) => !finding?.false_positive)
    .slice(0, 40);
  const paths = [];
  for (const finding of findings) {
    if (paths.length >= 10) break;
    const requests = curlRequests(finding?.proof_of_concept?.code);
    let exploit = requests.length ? requests[requests.length - 1] : null;
    const evidence = (Array.isArray(finding?.evidence) ? finding.evidence : [])
      .find((item) => /^https?:\/\//i.test(String(item?.path || "")));
    const evidenceExcerpt = String(evidence?.excerpt || "");
    const evidenceRequestLine = evidenceExcerpt.split(/\r?\n/).map((line) => line.trim()).find(Boolean) || "";
    const evidenceReplayable = Boolean(evidence)
      && /^(?:GET|HEAD)\s/i.test(evidenceRequestLine)
      && !/alg=|cookie|authorization|bearer|jwt/i.test(evidenceRequestLine);
    if (evidenceReplayable && (!exploit || String(finding?.proof_of_concept?.type || "").toLowerCase() !== "http")) {
      // A manual proof of concept often contains a paraphrased curl command.
      // The runtime evidence path is the exact request the scan executed, so
      // prefer it over the paraphrase.
      exploit = { url: evidence.path, method: "GET", headers: {}, body: null };
    }
    if (!exploit) {
      // Evidence-only replay is for web reviews and for pages the scan already
      // proved reachable anonymously. Android evidence-only GETs are covered
      // by the transport and component templates instead.
      if (packageName) continue;
      if (!evidenceReplayable) continue;
      exploit = { url: evidence.path, method: "GET", headers: {}, body: null };
    }
    if (exploit.body && /sql injection|sqli/i.test(`${finding?.title || ""} ${finding?.impact || ""}`)) {
      // Shell quoting in a captured curl command can eat the leading quote of
      // a SQL payload (`username=' OR 1=1--` becomes `username= OR 1=1--`).
      // The quote is what makes the payload work, so restore it before replay.
      exploit.body = exploit.body
        .replace(/([?&]?(?:username|user|email)=)(?=%20OR\b)/i, "$1%27")
        .replace(/([?&]?(?:username|user|email)=)(?= OR\b)/i, "$1'");
    }
    if (PLACEHOLDER_URL.test(exploit.url)) continue;
    const credentialReplay = /<CAPTURED_[A-Z0-9_]+>/i.test(String(finding?.proof_of_concept?.code || ""))
      || /captured session credential|credential replay/i.test(`${finding?.title || ""} ${finding?.impact || ""}`);
    const login = loginBodyVariants(exploit);
    const baseline = login ? null : baselineRequest(exploit, requests);
    if (!login && !baseline && !credentialReplay) continue;
    if (!login && !credentialReplay && baseline.url === exploit.url && baseline.method === exploit.method) continue;
    const marker = evidenceMarker(finding);
    const exactBody = evidenceExactBody(finding);
    const expectedLocation = evidenceLocation(finding);
    const expected = String(finding?.proof_of_concept?.expected_vulnerable || finding?.impact || "The replayed request produces the reported result.").slice(0, 300);
    const impact = String(finding?.impact || "").trim().slice(0, 900);
    const sqliFinding = /sql injection|sqli/i.test(`${finding?.title || ""} ${finding?.impact || ""}`);
    const steps = [];
    if (login) {
      steps.push({
        ...tStep("http", exploit.url, "Send an ordinary invalid login to confirm that a wrong password is rejected before testing the captured payload.", {
          expected: "The invalid login is rejected without an authenticated redirect.",
          consumes: "the login form",
          produces: "a failed-login control response",
          method: "POST",
          headers: exploit.headers,
          body: login.control,
          safety: "state_changing",
          accept_statuses: [200, 401, 403],
          expect_no_location: true,
        }),
        depends_on: [],
      });
      if (sqliFinding) {
        steps.push({
          ...tStep("http", exploit.url, "Send the false SQL condition `' OR 1=2--` with the same fields and confirm it is rejected.", {
            expected: "The false SQL condition is rejected without an authenticated redirect.",
            consumes: "the failed-login control from step 1",
            produces: "evidence that the true condition is not a generic authentication bypass",
            method: "POST",
            headers: exploit.headers,
            body: login.falseCondition,
            safety: "state_changing",
            accept_statuses: [200, 401, 403],
            expect_no_location: true,
          }),
          depends_on: [steps.length - 1],
        });
      }
    } else if (credentialReplay) {
      steps.push({
        ...tStep("http", exploit.url, `Request ${exploit.method} ${exploit.url} without the captured credential.`, {
          expected: "The endpoint rejects the request when the captured credential is absent.",
          consumes: `the endpoint behind ${finding.id || "the finding"}`,
          produces: "an unauthenticated rejection",
          method: exploit.method,
          headers: {},
          accept_statuses: [401, 403],
          omit_credential: true,
        }),
        depends_on: [],
      });
    } else {
      steps.push({
        ...tStep("http", baseline.url, `Record the baseline ${baseline.method} response for the same endpoint without the captured payload.`, {
          expected: "The baseline status, headers, and body before the payload is applied.",
          consumes: `the endpoint behind ${finding.id || "the finding"}`,
          produces: "a baseline response for comparison",
          method: baseline.method,
          headers: baseline.headers,
          body: baseline.body,
          accept_any_status: true,
        }),
        depends_on: [],
      });
    }
    const exploitBody = sqliFinding && login ? login.trueCondition : exploit.body;
    const exploitAction = sqliFinding && login
      ? "Send the true SQL condition `' OR 1=1--` and confirm the response authenticates while the control conditions were rejected."
      : `Replay the captured ${exploit.method} request and compare the response with the baseline and the reported condition.`;
    steps.push({
      ...tStep("http", exploit.url, exploitAction, {
        safety: !["GET", "HEAD", "OPTIONS"].includes(exploit.method)
          ? "state_changing"
          : finding?.proof_of_concept?.safety === "state_changing" ? "state_changing" : "read_only",
        expected,
        consumes: `the control response from step ${steps.length} and the captured request`,
        produces: "the response that confirms or refutes the finding",
        method: exploit.method,
        headers: exploit.headers,
        body: exploitBody,
        accept_statuses: credentialReplay ? [200, 201, 202, 204] : acceptableStatuses(finding),
        expect_body: credentialReplay ? undefined : (!exactBody && marker ? marker : undefined),
        expect_body_exact: exactBody || undefined,
        expect_location: expectedLocation || undefined,
      }),
      depends_on: [steps.length - 1],
    });
    paths.push({
      id: `AP-W${String(paths.length + 1).padStart(2, "0")}`,
      title: `Baseline and replay ${finding.id || "finding"}: ${String(finding.title || "HTTP finding").slice(0, 180)}`,
      goal: login
        ? "Reject an invalid login and the false condition, then show that the captured true condition authenticates."
        : `Record a baseline response, then replay the captured ${exploit.method} request and compare the result with the finding.`,
      impact: impact || "This path confirms or refutes the finding with the exact captured request. It does not claim impact beyond what the response contains.",
      confidence: ["low", "medium", "high"].includes(finding?.confidence) ? finding.confidence : "medium",
      severity_if_successful: ["critical", "high", "medium", "low"].includes(finding?.severity) ? finding.severity : "medium",
      preconditions: ["The target is reachable from the authorized test environment."],
      required_facts: [finding.id ? `finding:${finding.id}` : null].filter(Boolean),
      steps,
      success_criteria: sqliFinding && login
        ? `The invalid-login control and the false condition are rejected, and the true SQL condition authenticates${expectedLocation ? ` with a redirect to ${expectedLocation}` : ""}.`
        : login
          ? `The invalid credential pair is rejected and the captured credential pair authenticates${expectedLocation ? ` with a redirect to ${expectedLocation}` : ""}.`
          : credentialReplay
            ? "The endpoint rejects the request without the captured credential and accepts the same request with it."
            : `The replay response differs from the baseline and contains the reported condition${marker ? ` (expected marker: ${marker})` : ""}.`,
      why_this_path: login
        ? `Finding ${finding.id || "(unnamed)"} targets the login form, so the path proves the credential or SQL condition against rejected controls instead of trusting a single redirect.`
        : `Finding ${finding.id || "(unnamed)"} has a captured ${exploit.method} request or an anonymous evidence response that can be replayed directly.`,
      origin: "deterministic",
      status: "proposed",
      linear: true,
    });
  }
  return paths;
}

export function templatePaths({ graph, review, context, document = null } = {}) {
  const packageName = packageNameOf(graph, review, context);
  return [
    ...webFindingTemplates({ packageName, document }),
    ...cleartextTemplates({ graph, packageName, document, review }),
    ...deepLinkTemplates({ graph, packageName }),
    ...exportedActivityTemplates({ graph, packageName }),
    ...findingReplayTemplates({ graph, packageName, document, review }),
  ];
}
