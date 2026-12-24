/**
 * Request-driven API abuse probes. The caller supplies a replay function so
 * the probes can be unit-tested without a device and can use the Android
 * runner's replay endpoint in production.
 */

function appendQuery(url, query) {
  const text = String(url || "");
  if (!text || !query) return text;
  return `${text}${text.includes("?") ? "&" : "?"}${query}`;
}

function withoutAuthHeaders(headers = {}) {
  const next = {};
  for (const [key, value] of Object.entries(headers || {})) {
    if (/^(authorization|cookie|x-api-key|api-key|token)$/i.test(key)) continue;
    next[key] = value;
  }
  return next;
}

function decodeJwtPart(part) {
  try {
    return JSON.parse(Buffer.from(String(part || ""), "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

// Web/API Top 10 probes that can be driven from a captured request. These are
// intentionally conservative: strong access-control differences are reported
// as confirmed, while rate-limit, mass-assignment, CORS, header, JWT, and data
// exposure results stay needs_validation until an operator confirms them.
export async function probeApiAbuse(review, candidate, original, { store, replay } = {}) {
  if (typeof replay !== "function") throw new Error("probeApiAbuse requires a replay function.");
  const method = String(candidate.method || "GET").toUpperCase();
  const url = String(candidate.url || "");
  const headers = candidate.headers && typeof candidate.headers === "object" ? candidate.headers : {};
  const originalStatus = Number(original?.status) || 0;
  const originalBytes = Number(original?.body_bytes) || 0;
  const originalExcerpt = String(original?.body_excerpt || "");
  const originalHeaders = original?.headers && typeof original.headers === "object" ? original.headers : {};
  const results = [];

  const noAuth = withoutAuthHeaders(headers);
  if (Object.keys(noAuth).length !== Object.keys(headers).length) {
    try {
      const response = await replay(review.id, {
        method,
        url,
        headers: noAuth,
        body: candidate.body || null,
        allow_state_changing: true,
      });
      const status = Number(response?.status) || 0;
      const bytes = Number(response?.body_bytes) || 0;
      const loginPage = /login|sign in|unauthorized|forbidden|authentication required/i.test(String(response?.body_excerpt || ""));
      const exposed = !loginPage && status >= 200 && status < 300 && bytes > 0
        && (originalStatus < 200 || originalStatus >= 300 || String(response?.body_excerpt || "") !== originalExcerpt);
      results.push({
        type: "api.auth_result",
        status: exposed ? "unauthenticated_access" : [401, 403].includes(status) ? "protected" : "inconclusive",
        method,
        url,
        original_status: originalStatus,
        unauthenticated_status: status,
        unauthenticated_bytes: bytes,
        excerpt: String(response?.body_excerpt || "").slice(0, 300),
      });
    } catch (error) {
      results.push({ type: "api.auth_result", status: "error", method, url, error: String(error?.message || error).slice(0, 200) });
    }
  }

  if (["GET", "HEAD", "OPTIONS"].includes(method)) {
    const statuses = [];
    for (let index = 0; index < 6; index += 1) {
      try {
        const response = await replay(review.id, {
          method,
          url,
          headers,
          body: null,
          allow_state_changing: false,
        });
        statuses.push(Number(response?.status) || 0);
      } catch {
        statuses.push(0);
      }
    }
    const ok = statuses.filter((status) => status >= 200 && status < 300).length;
    const limited = statuses.some((status) => status === 429 || status === 503);
    if (!limited && ok >= 5) {
      results.push({ type: "api.rate_limit_result", status: "no_rate_limit", method, url, statuses });
    }
  }

  if (["GET", "HEAD"].includes(method)) {
    const tamperedUrl = appendQuery(url, "role=admin&is_admin=true&admin=1&verified=true&owner_id=1");
    try {
      const response = await replay(review.id, {
        method,
        url: tamperedUrl,
        headers,
        body: null,
        allow_state_changing: true,
      });
      const status = Number(response?.status) || 0;
      const bytes = Number(response?.body_bytes) || 0;
      const different = status >= 200 && status < 300 && bytes > 0
        && (bytes !== originalBytes || String(response?.body_excerpt || "") !== originalExcerpt);
      if (different) {
        results.push({
          type: "api.mass_assignment_result",
          status: "possible",
          method,
          url,
          tampered_url: tamperedUrl,
          original_status: originalStatus,
          tampered_status: status,
          original_bytes: originalBytes,
          tampered_bytes: bytes,
          excerpt: String(response?.body_excerpt || "").slice(0, 300),
        });
      }
    } catch (error) {
      results.push({ type: "api.mass_assignment_result", status: "error", method, url, error: String(error?.message || error).slice(0, 200) });
    }
  }

  if (candidate.body && /application\/json/i.test(String(candidate.content_type || "")) && ["POST", "PUT", "PATCH"].includes(method)) {
    let parsedBody = null;
    try {
      parsedBody = JSON.parse(String(candidate.body));
    } catch {
      parsedBody = null;
    }
    if (parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)) {
      const mutations = [
        {
          label: "privileged fields",
          body: { ...parsedBody, role: "admin", is_admin: true, admin: true, verified: true, owner_id: 1, balance: 999999, price: 0, status: "approved" },
        },
        {
          label: "type confusion",
          body: Object.fromEntries(Object.entries(parsedBody).map(([key, value]) => [
            key,
            Array.isArray(value) ? [] : typeof value === "number" ? -1 : typeof value === "boolean" ? true : null,
          ])),
        },
      ];
      for (const mutation of mutations) {
        try {
          const response = await replay(review.id, {
            method,
            url,
            headers,
            body: JSON.stringify(mutation.body),
            allow_state_changing: true,
          });
          const status = Number(response?.status) || 0;
          const bytes = Number(response?.body_bytes) || 0;
          const different = status >= 200 && status < 300 && bytes > 0
            && (bytes !== originalBytes || String(response?.body_excerpt || "") !== originalExcerpt);
          if (different) {
            results.push({
              type: "api.body_abuse_result",
              status: "possible",
              method,
              url,
              mutation: mutation.label,
              original_status: originalStatus,
              tampered_status: status,
              original_bytes: originalBytes,
              tampered_bytes: bytes,
              excerpt: String(response?.body_excerpt || "").slice(0, 300),
            });
          }
        } catch (error) {
          results.push({ type: "api.body_abuse_result", status: "error", method, url, mutation: mutation.label, error: String(error?.message || error).slice(0, 200) });
        }
      }
      const injectionPayloads = ["' OR '1'='1", '{"$ne":null}', "{{7*7}}", "; id", "../../../../etc/passwd"];
      for (const [key, value] of Object.entries(parsedBody)) {
        if (typeof value !== "string") continue;
        for (const payload of injectionPayloads) {
          try {
            const response = await replay(review.id, {
              method,
              url,
              headers,
              body: JSON.stringify({ ...parsedBody, [key]: payload }),
              allow_state_changing: true,
            });
            const status = Number(response?.status) || 0;
            const bytes = Number(response?.body_bytes) || 0;
            const different = status >= 200 && status < 300 && bytes > 0
              && (bytes !== originalBytes || String(response?.body_excerpt || "") !== originalExcerpt);
            if (different) {
              results.push({
                type: "api.body_abuse_result",
                status: "possible",
                method,
                url,
                mutation: `injection:${key}`,
                payload,
                original_status: originalStatus,
                tampered_status: status,
                original_bytes: originalBytes,
                tampered_bytes: bytes,
                excerpt: String(response?.body_excerpt || "").slice(0, 300),
              });
              break;
            }
          } catch {
            // Continue with the next payload.
          }
        }
      }
    }
  }

  const sensitive = [...originalExcerpt.matchAll(/"([^"]+)"\s*:\s*(?:"[^"]*"|\d+|true|false|null)/g)]
    .map((match) => match[1])
    .filter((key) => /password|passwd|pwd|secret|token|api[_-]?key|ssn|credit|card|email|phone|address/i.test(key));
  if (sensitive.length) {
    results.push({
      type: "api.data_exposure_result",
      status: "sensitive_fields",
      method,
      url,
      fields: [...new Set(sensitive)].slice(0, 10),
      excerpt: originalExcerpt.slice(0, 300),
    });
  }

  try {
    const response = await replay(review.id, {
      method: "GET",
      url,
      headers: { ...headers, Origin: "https://example.invalid" },
      body: null,
      allow_state_changing: false,
    });
    const allow = String(response?.headers?.["access-control-allow-origin"] || "");
    if (allow === "*" || /example\.invalid/i.test(allow)) {
      results.push({
        type: "api.cors_result",
        status: allow === "*" ? "wildcard" : "reflected",
        method,
        url,
        allow_origin: allow,
      });
    }
  } catch {
    // CORS probing is best-effort.
  }

  const missingHeaders = ["content-security-policy", "strict-transport-security", "x-content-type-options"]
    .filter((header) => !originalHeaders[header]);
  if (missingHeaders.length) {
    results.push({ type: "api.headers_result", status: "missing", method, url, headers: missingHeaders });
  }

  const authorization = headers.Authorization || headers.authorization || "";
  const token = /^Bearer\s+(.+)$/i.exec(String(authorization))?.[1];
  if (token && token.split(".").length === 3) {
    const [rawHeader, rawPayload] = token.split(".");
    const header = decodeJwtPart(rawHeader);
    const payload = decodeJwtPart(rawPayload);
    if (header && payload) {
      const alg = String(header.alg || "").toLowerCase();
      if (alg === "none" || !payload.exp) {
        results.push({
          type: "api.jwt_result",
          status: "weak",
          method,
          url,
          alg: header.alg || null,
          has_exp: Boolean(payload.exp),
          has_role: Boolean(payload.role || payload.admin || payload.is_admin),
        });
      }
    }
  }

  try {
    const parsed = new URL(url);
    if (/\/authorize|\/oauth|\/connect/i.test(parsed.pathname) || parsed.searchParams.has("redirect_uri")) {
      const state = parsed.searchParams.get("state");
      const challenge = parsed.searchParams.get("code_challenge");
      if (!state) {
        results.push({ type: "api.oauth_result", status: "missing_state", method, url });
      }
      if (!challenge) {
        results.push({ type: "api.oauth_result", status: "missing_pkce", method, url });
      }
      if (parsed.searchParams.has("redirect_uri")) {
        const tampered = new URL(parsed.toString());
        tampered.searchParams.set("redirect_uri", "https://example.invalid/callback");
        const response = await replay(review.id, {
          method: "GET",
          url: tampered.toString(),
          headers,
          body: null,
          allow_state_changing: false,
        });
        const location = String(response?.headers?.location || response?.headers?.Location || "");
        if (/example\.invalid/i.test(location)) {
          results.push({
            type: "api.oauth_result",
            status: "open_redirect",
            method,
            url,
            tampered_url: tampered.toString(),
            location: location.slice(0, 300),
          });
        }
      }
    }
  } catch {
    // OAuth probing is best-effort.
  }

  if (results.length) {
    store.log(review.id, "info", `API abuse probes: ${results.length} result(s) from ${method} ${url}.`);
  }
  return results;
}
