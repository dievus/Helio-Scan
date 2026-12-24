const JWT_RE = /^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

function decodePart(part) {
  try {
    const padded = String(part || "").replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

function firstText(...values) {
  for (const value of values) {
    if (value == null) continue;
    if (Array.isArray(value)) {
      const items = value.map((item) => String(item)).filter(Boolean);
      if (items.length) return items.join(", ");
      continue;
    }
    const text = String(value).trim();
    if (text) return text;
  }
  return null;
}

function timestamp(value) {
  const seconds = Number(value);
  return Number.isFinite(seconds) && seconds > 0
    ? new Date(seconds * 1000).toISOString()
    : null;
}

/**
 * Decode a JWT without verifying its signature.
 *
 * The Vault uses this to attach the account, role, issuer, and expiry that
 * make a captured token actionable. Signature verification belongs to the
 * target application, not to evidence collection.
 */
export function parseTokenContext(value) {
  const token = String(value || "").trim().replace(/^Bearer\s+/i, "").trim();
  if (!JWT_RE.test(token)) return null;
  const parts = token.split(".");
  const header = decodePart(parts[0]);
  const payload = decodePart(parts[1]);
  if (!header || !payload) return null;
  const expiresAt = timestamp(payload.exp);
  return {
    type: "jwt",
    header,
    algorithm: header.alg || null,
    typ: header.typ || null,
    account: firstText(
      payload.username,
      payload.preferred_username,
      payload.email,
      payload.sub,
      payload.name,
      payload.user,
      payload.uid,
    ),
    role: firstText(
      payload.role,
      payload.roles,
      payload.scope,
      payload.scopes,
      payload.permissions,
    ),
    subject: firstText(payload.sub),
    issuer: firstText(payload.iss),
    audience: firstText(payload.aud),
    issued_at: timestamp(payload.iat),
    expires_at: expiresAt,
    expired: expiresAt ? Date.now() >= Date.parse(expiresAt) : null,
    claims: payload,
  };
}

/**
 * Find a JWT inside a raw value, a Bearer header, or a Cookie header.
 */
export function parseCredentialToken(value) {
  const direct = parseTokenContext(value);
  if (direct) return direct;
  const text = String(value || "");
  if (!text) return null;
  for (const part of text.split(/[;,]\s*/)) {
    const candidate = part.includes("=") ? part.slice(part.indexOf("=") + 1) : part;
    const token = parseTokenContext(candidate);
    if (token) return token;
  }
  return null;
}

export function tokenMetadata(value) {
  const token = parseCredentialToken(value);
  if (!token) return null;
  return {
    token,
    account: token.account,
    role: token.role,
    expires_at: token.expires_at,
  };
}
