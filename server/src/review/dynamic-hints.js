const COMMON_PARAMS = ["q", "query", "search", "id", "name", "url", "next", "redirect", "path", "file", "cmd", "host", "data", "template", "export"];

function uniqueBy(items, keyFn) {
  const seen = new Set();
  return items.filter((item) => {
    const key = keyFn(item);
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function routeClasses(route) {
  const path = String(route.path || "");
  const classes = new Set();
  if (route.sensitive?.database) {
    classes.add("sqli");
    classes.add("nosql");
  }
  if (route.sensitive?.file) {
    classes.add("traversal");
    classes.add("lfi");
  }
  if (/redirect|return|continue|\bnext\b|\burl\b/i.test(path)) {
    classes.add("redirect");
    classes.add("ssrf");
  }
  if (/upload|import|xml|soap/i.test(path)) {
    classes.add("xxe");
    classes.add("deserialization");
  }
  if (/export|download|csv|report|spreadsheet/i.test(path)) classes.add("csv");
  if (/graphql/i.test(path)) classes.add("graphql");
  if (/render|template|pdf|invoice/i.test(path)) {
    classes.add("ssti");
    classes.add("latex");
  }
  if (/login|auth|user|account|search|query/i.test(path)) classes.add("sqli");
  if (/ping|exec|command|host|dns/i.test(path)) classes.add("command");
  return [...classes];
}

export function webStaticHints({ context = null, document = null } = {}) {
  const routes = Array.isArray(context?.route_controls?.routes) ? context.route_controls.routes : [];
  const hints = [];
  for (const route of routes.slice(0, 180)) {
    const path = String(route.path || "");
    if (!path.startsWith("/")) continue;
    const params = [];
    for (const match of path.matchAll(/:([A-Za-z0-9_]+)/g)) params.push(match[1]);
    const classes = routeClasses(route);
    const relevant = classes.length > 0 || /login|search|user|item|note|file|report|api/i.test(path);
    if (!relevant) continue;
    hints.push({
      method: String(route.method || "GET").toUpperCase(),
      path,
      params: [...new Set([...params, ...COMMON_PARAMS])].slice(0, 8),
      classes,
      priority: route.sensitive?.database || route.sensitive?.file ? 3 : classes.length ? 2 : 1,
      source: route.file || null,
    });
  }
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  for (const finding of findings.slice(0, 80)) {
    for (const evidence of Array.isArray(finding.evidence) ? finding.evidence : []) {
      const path = String(evidence.path || "");
      if (!path.startsWith("/")) continue;
      hints.push({
        method: "GET",
        path: path.split("?")[0],
        params: [...new Set([...COMMON_PARAMS.slice(0, 6)])],
        classes: /sql|inject/i.test(finding.title || "") ? ["sqli", "nosql"] : [],
        priority: 2,
        source: `finding:${finding.id || ""}`,
      });
    }
  }
  return uniqueBy(hints, (hint) => `${hint.method} ${hint.path}`)
    .sort((a, b) => b.priority - a.priority)
    .slice(0, 60);
}

export function iosStaticHints({ context = null, document = null } = {}) {
  const ios = context?.ios || {};
  const urls = Array.isArray(ios.urls) ? ios.urls : [];
  const hints = [];
  for (const entry of urls.slice(0, 120)) {
    const scheme = String(entry.scheme || "").toLowerCase();
    if (!["http", "https"].includes(scheme)) continue;
    const host = String(entry.host || "");
    if (!host) continue;
    const pathPart = String(entry.path || "/");
    hints.push({
      method: "GET",
      path: pathPart.startsWith("/") ? pathPart : `/${pathPart}`,
      absolute_url: `${scheme}://${host}${pathPart.startsWith("/") ? pathPart : `/${pathPart}`}`,
      params: COMMON_PARAMS.slice(0, 8),
      classes: ["sqli", "xss", "redirect", "traversal"],
      priority: scheme === "http" ? 3 : 2,
      source: "ios.binary",
    });
  }
  const findings = Array.isArray(document?.findings) ? document.findings : [];
  for (const finding of findings.slice(0, 60)) {
    for (const evidence of Array.isArray(finding.evidence) ? finding.evidence : []) {
      const path = String(evidence.path || "");
      if (!/^https?:\/\//i.test(path)) continue;
      try {
        const url = new URL(path);
        hints.push({
          method: "GET",
          path: url.pathname || "/",
          absolute_url: `${url.protocol}//${url.host}${url.pathname || "/"}`,
          params: COMMON_PARAMS.slice(0, 6),
          classes: /sql|inject/i.test(finding.title || "") ? ["sqli", "nosql"] : [],
          priority: 2,
          source: `finding:${finding.id || ""}`,
        });
      } catch { /* ignore malformed URLs */ }
    }
  }
  const schemes = Array.isArray(ios.app?.url_schemes) ? ios.app.url_schemes : [];
  return {
    web: uniqueBy(hints, (hint) => `${hint.absolute_url}`).sort((a, b) => b.priority - a.priority).slice(0, 60),
    deep_links: schemes.slice(0, 20).map((scheme) => ({
      scheme: String(scheme),
      probe: `${String(scheme).replace(/:\/\/$/, "")}://open?url=https://example.com/helio-scan-ios`,
      manual_command: `xcrun simctl openurl booted '${String(scheme).replace(/:\/\/$/, "")}://open?url=https://example.com/helio-scan-ios'`,
    })),
  };
}

export function iosWebTarget(context = null) {
  const hints = iosStaticHints({ context });
  const first = hints.web.find((hint) => hint.absolute_url);
  if (!first) return null;
  try {
    const url = new URL(first.absolute_url);
    return `${url.protocol}//${url.host}`;
  } catch {
    return null;
  }
}
