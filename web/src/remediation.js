// A remediation is only a code change when the server produced an applied,
// validated patch. A config/manual remediation with a verification command is
// guidance, not a diff.
export function hasCodePatch(remediation) {
  return Boolean(remediation && remediation.kind === "patch" && remediation.diff);
}

export function remediationHeading(remediation) {
  if (hasCodePatch(remediation)) return "Suggested code change";
  if (remediation?.kind === "config") return "Suggested configuration change";
  return "Suggested remediation";
}

export function remediationCommandsHeading(remediation) {
  return hasCodePatch(remediation) ? "Verification commands" : "Commands to verify";
}

export function showsNoPatchNote(remediation) {
  return Boolean(remediation?.summary) && !hasCodePatch(remediation);
}
