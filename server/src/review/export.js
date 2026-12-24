import path from "node:path";

const ARTIFACT_RE = /[^A-Za-z0-9._-]+/g;

function slug(value, max = 40) {
  return String(value || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, max)
    .replace(/-+$/g, "");
}

function projectName(review) {
  const raw = String(review?.app_name || review?.project || review?.filename || "review").trim();
  const withoutExtension = raw.replace(/\.(?:apk|aab|xapk|apks|zip|tar|gz|tgz|7z)$/i, "");
  return slug(withoutExtension) || "review";
}

function reviewDate(review) {
  const value = review?.completed_at || review?.created_at || review?.updated_at || new Date().toISOString();
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return new Date().toISOString().slice(0, 10);
  return date.toISOString().slice(0, 10);
}

function shortId(review) {
  return String(review?.id || "review").replace(/[^A-Za-z0-9]/g, "").slice(0, 8) || "review";
}

export function exportFilename(review, artifact, extension) {
  const name = slug(artifact, 32).replace(ARTIFACT_RE, "-") || "export";
  const ext = String(extension || "").replace(/^\.+/, "");
  return `helioscan_${projectName(review)}_${reviewDate(review)}_${name}_${shortId(review)}${ext ? `.${ext}` : ""}`;
}

export function exportDisposition(review, artifact, extension, { inline = false } = {}) {
  return `${inline ? "inline" : "attachment"}; filename="${exportFilename(review, artifact, extension)}"`;
}
