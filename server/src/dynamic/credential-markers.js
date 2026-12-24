// In-memory credential substitution for generated probes. The map is attached
// to execution variables under a symbol so it is never JSON-serialized or
// persisted, while object spreads keep it for internal plan objects.
export const CREDENTIAL_VALUES = Symbol.for("helioscan.credentialValues");

const CREDENTIAL_MARKER_RE = /\[(?:VAULT|REDACTED):[A-Z0-9-]+\]|\bcredential:[A-Za-z0-9_-]+\b/gi;

export function credentialMarkerMap(entries = []) {
  const map = {};
  for (const item of Array.isArray(entries) ? entries : []) {
    if (!item || item.value == null) continue;
    const tokens = [
      item.placeholder || "",
      `credential:${item.id}`,
      item.id ? `credential:${item.id}` : "",
    ];
    if (item.id) tokens.push(item.id);
    for (const token of tokens) {
      const clean = String(token || "").trim();
      if (!clean) continue;
      map[clean.toLowerCase()] = String(item.value);
      map[clean.replace(/^\[|\]$/g, "").toLowerCase()] = String(item.value);
    }
  }
  return map;
}

export function replaceCredentialMarkers(value, map) {
  if (!map || typeof map !== "object") return String(value ?? "");
  return String(value ?? "").replace(CREDENTIAL_MARKER_RE, (match) => {
    const key = String(match).toLowerCase();
    if (Object.prototype.hasOwnProperty.call(map, key)) return map[key];
    const bare = key.replace(/^\[|\]$/g, "");
    if (Object.prototype.hasOwnProperty.call(map, bare)) return map[bare];
    return match;
  });
}

export function resolveCredentialMarkersDeep(value, variables) {
  const map = variables && typeof variables === "object" ? variables[CREDENTIAL_VALUES] : null;
  if (!map || typeof map !== "object") return value;
  const visit = (input) => {
    if (typeof input === "string") return replaceCredentialMarkers(input, map);
    if (Array.isArray(input)) return input.map(visit);
    if (input && typeof input === "object") {
      const output = {};
      for (const [key, item] of Object.entries(input)) output[key] = visit(item);
      return output;
    }
    return input;
  };
  return visit(value);
}

export function redactCredentialValues(value, variables) {
  const map = variables && typeof variables === "object" ? variables[CREDENTIAL_VALUES] : null;
  if (!map || typeof map !== "object") return String(value ?? "");
  let text = String(value ?? "");
  const values = [...new Set(Object.values(map).map(String).filter((item) => item.length >= 4))]
    .sort((left, right) => right.length - left.length);
  for (const secret of values) text = text.split(secret).join("[credential]");
  return text;
}

export function redactCredentialValuesDeep(value, variables) {
  const map = variables && typeof variables === "object" ? variables[CREDENTIAL_VALUES] : null;
  if (!map || typeof map !== "object") return value;
  const visit = (input) => {
    if (typeof input === "string") return redactCredentialValues(input, variables);
    if (Array.isArray(input)) return input.map(visit);
    if (input && typeof input === "object") {
      const output = {};
      for (const [key, item] of Object.entries(input)) output[key] = visit(item);
      return output;
    }
    return input;
  };
  return visit(value);
}
