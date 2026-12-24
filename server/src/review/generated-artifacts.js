// Scanner-generated evidence files are analysis artifacts, not shipped
// application code. Findings about the pseudo-mapping, unmangled report,
// generated fact JSON files, or their size/truncation are review noise.
const GENERATED_ARTIFACT_PATH = /^(?:apk-facts\/(?:pseudo-mapping\.json|unmangled-report\.md|manifest\.json|binary\.json|resources\.json|assets\.json)|_decompiled\/unmangled\/|\.review-evidence\/)/i;
const GENERATED_ARTIFACT_TITLE = /\b(?:pseudo[- ]?mapp(?:ed|ing)|unmangled[- ]?(?:report|class)|large (?:static analysis|apk) (?:artifact|manifest file|resources file|binary file|assets file|pseudo-mapping file)|static analysis artifact|scanner[- ](?:generated|artifact))\b/i;

export function isGeneratedArtifactPath(value) {
  const normalized = String(value || "").replace(/\\/g, "/");
  return GENERATED_ARTIFACT_PATH.test(normalized);
}

export function isGeneratedArtifactFinding(finding) {
  if (!finding || typeof finding !== "object") return false;
  const paths = (Array.isArray(finding.evidence) ? finding.evidence : [])
    .map((item) => String(item?.path || "").replace(/\\/g, "/"))
    .filter(Boolean);
  if (paths.length && paths.every((item) => isGeneratedArtifactPath(item))) return true;
  const text = `${finding.title || ""} ${finding.impact || ""}`;
  if (GENERATED_ARTIFACT_TITLE.test(text) && paths.some((item) => isGeneratedArtifactPath(item) || /^apk-facts\//i.test(item))) return true;
  // Hallucinated or nonexistent apk-facts JSON metadata should never become
  // application findings even when the title does not mention a scanner file.
  if (paths.length && paths.every((item) => /^apk-facts\/(?:manifest|binary|resources|assets)\.json$/i.test(item))) return true;
  return false;
}
