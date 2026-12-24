// Read-only CMS/content-delivery APIs are queried with client delivery tokens.
// A captured token is a content/config read credential, not a user session or
// application authentication credential. Keep this classification in one
// place so Android runtime findings and static APK findings agree.

const CMS_DELIVERY_HOSTS = new Map([
  ["graphql.contentful.com", {
    provider: "Contentful",
    service: "GraphQL Content API",
    preview: false,
  }],
  ["cdn.contentful.com", {
    provider: "Contentful",
    service: "Content Delivery API",
    preview: false,
  }],
  ["preview.contentful.com", {
    provider: "Contentful",
    service: "Preview API",
    preview: true,
  }],
  ["graphql.datocms.com", {
    provider: "DatoCMS",
    service: "GraphQL Content Delivery API",
    preview: false,
  }],
]);

function normalizeHost(value) {
  const text = String(value || "").trim().toLowerCase();
  if (!text) return "";
  try {
    const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`;
    return new URL(candidate).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return "";
  }
}

function hostFromInput(input) {
  if (input && typeof input === "object") {
    const explicit = normalizeHost(input.host || input.metadata?.host || "");
    if (explicit) return explicit;
    const text = String(input.url || input.label || "");
    const url = text.match(/https?:\/\/[^\s"'<>]+/i);
    if (url) return normalizeHost(url[0]);
    return normalizeHost(text);
  }
  const text = String(input || "");
  const url = text.match(/https?:\/\/[^\s"'<>]+/i);
  return normalizeHost(url ? url[0] : text);
}

export function cmsDeliveryCredentialContext(input) {
  const host = hostFromInput(input);
  if (!host) return null;
  const entry = CMS_DELIVERY_HOSTS.get(host);
  if (!entry) return null;
  return {
    provider: entry.provider,
    service: entry.service,
    host,
    read_only: true,
    read_only_delivery: true,
    preview: entry.preview,
    scope: entry.preview
      ? "preview (including unpublished) CMS content and configuration"
      : "published CMS content and configuration",
    token_kind: entry.preview ? "preview-token" : "delivery-token",
  };
}

export function cmsDeliveryCredentialContextForEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  const location = String(entry.metadata?.location || "").toLowerCase();
  // Response bodies can contain ordinary fields named "key" (for example an
  // app icon key). Only request credentials are CMS credentials.
  if (/response body|response header/i.test(location)) return null;
  const kind = String(entry.kind || "").toLowerCase();
  const path = String(entry.metadata?.path || "").toLowerCase();
  const looksLikeCredential = /authorization|access[-_]?token|token|api[-_]?key|secret|cookie|bearer/.test(`${kind} ${path}`)
    || /url parameter|request header|cookie/.test(location);
  if (!looksLikeCredential) return null;
  return cmsDeliveryCredentialContext(entry);
}
