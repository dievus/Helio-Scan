function compactText(value, max = 1600) {
  const text = String(value ?? "").replace(/\r\n/g, "\n").trim();
  if (!text) return "";
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

function prettyBody(value, max = 2200) {
  const text = compactText(value, max);
  if (!text) return "";
  try {
    const parsed = JSON.parse(text.endsWith("…") ? text.slice(0, -1) : text);
    if (parsed && typeof parsed === "object") return JSON.stringify(parsed, null, 2);
  } catch { /* keep the raw text */ }
  return text;
}

function headerSummary(headers, skipPattern) {
  if (!headers || typeof headers !== "object") return "";
  const entries = Object.entries(headers)
    .filter(([name]) => !skipPattern.test(name))
    .slice(0, 20)
    .map(([name, value]) => `${name}: ${String(value ?? "").slice(0, 300)}`);
  return entries.join("; ");
}

export function formatNetworkExchanges(exchanges = []) {
  const list = Array.isArray(exchanges) ? exchanges : [];
  if (!list.length) return "";
  const lines = [`--- Captured traffic (${list.length} request${list.length === 1 ? "" : "s"}) ---`];
  list.forEach((exchange, index) => {
    const method = String(exchange?.method || "GET").toUpperCase();
    const url = String(exchange?.url || "");
    const status = exchange?.error ? `ERROR ${exchange.error}` : `HTTP ${exchange?.status ?? "—"}`;
    const flags = [];
    if (/^http:\/\//i.test(url)) flags.push("cleartext HTTP");
    const requestHeaders = exchange?.request_headers && typeof exchange.request_headers === "object"
      ? exchange.request_headers
      : {};
    const authHeaders = Object.keys(requestHeaders).filter((name) => /^(authorization|cookie|x-api-key)$/i.test(name));
    if (authHeaders.length) flags.push(`${authHeaders.join("/")} header captured`);
    const responseBytes = Number(exchange?.response_bytes) || 0;
    if (responseBytes) flags.push(`${responseBytes} B response`);
    lines.push(`${index + 1}. ${method} ${url} -> ${status}${flags.length ? ` · ${flags.join(" · ")}` : ""}`);
    const reqHeaders = headerSummary(requestHeaders, /^(host|connection|accept-encoding|user-agent|keep-alive|content-length)$/i);
    if (reqHeaders) lines.push(`   Request headers: ${reqHeaders}`);
    const reqBody = prettyBody(exchange?.request_body, 1200);
    if (reqBody) lines.push(`   Request body:\n${reqBody.split("\n").map((line) => `     ${line}`).join("\n")}`);
    const resHeaders = headerSummary(
      exchange?.response_headers,
      /^(date|connection|keep-alive|transfer-encoding|content-length)$/i,
    );
    if (resHeaders) lines.push(`   Response headers: ${resHeaders}`);
    const resBody = prettyBody(exchange?.response_body, 2200);
    if (resBody) lines.push(`   Response body:\n${resBody.split("\n").map((line) => `     ${line}`).join("\n")}`);
  });
  return lines.join("\n");
}
