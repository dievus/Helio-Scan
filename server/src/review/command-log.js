// How a finished external command is shown in the review log.
// Exit 0 is a success even when the tool reports "completed" rather than
// "passed" (osv-scanner does this when a tree has no package sources).
// Audit tools use exit 1 to mean "vulnerabilities were found", which is also
// a successful scan.
export function commandFinishPresentation(event) {
  const exitCode = Number(event.exit_code);
  const auditWithFindings = event.kind === "audit" && exitCode === 1;
  const cleanExit = exitCode === 0 && event.status !== "timeout" && event.status !== "failed";
  const ok = event.status === "passed" || auditWithFindings || cleanExit;
  const mark = ok ? (event.status === "passed" ? "✓" : "↳") : "✗";
  const outcome = event.status === "passed"
    ? "passed"
    : (auditWithFindings || event.status === "completed" ? "completed" : event.status);
  return { level: ok ? "command" : "error", mark, outcome };
}
