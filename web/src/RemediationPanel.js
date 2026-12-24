import React from "react";
import { hasCodePatch, remediationCommandsHeading, remediationHeading, showsNoPatchNote } from "./remediation.js";

// Rendered separately so the label rules can be tested without booting the
// full review page. A verification command is never presented as a code patch.
export default function RemediationPanel({ remediation, Badge = null }) {
  if (!remediation || !remediation.summary) return null;
  const patch = hasCodePatch(remediation);
  const badge = Badge
    ? React.createElement(Badge, {
        tone: remediation.status === "validated" ? "success" : remediation.status === "needs_validation" ? "warn" : "neutral",
      }, String(remediation.status || "needs_validation").replace(/_/g, " "))
    : React.createElement("span", { className: "badge" }, String(remediation.status || "needs_validation").replace(/_/g, " "));
  const children = [
    React.createElement("div", { className: "extra-head", key: "head" },
      React.createElement("h4", null, remediationHeading(remediation)),
      badge,
    ),
    React.createElement("p", { key: "summary" }, remediation.summary),
  ];
  if (showsNoPatchNote(remediation)) {
    children.push(React.createElement("p", { className: "note", key: "no-patch" },
      "No code diff was generated. This is remediation guidance and verification, not a code patch."));
  }
  if (patch) {
    children.push(React.createElement("h4", { key: "patch-head" }, "Patch"));
    children.push(React.createElement("pre", { className: "triage-excerpt", key: "patch" }, remediation.diff));
  }
  if (Array.isArray(remediation.commands) && remediation.commands.length > 0) {
    children.push(React.createElement("h4", { key: "cmd-head" }, remediationCommandsHeading(remediation)));
    children.push(React.createElement("pre", { className: "triage-excerpt", key: "cmd" }, remediation.commands.join("\n")));
  }
  if (Array.isArray(remediation.tests) && remediation.tests.length > 0) {
    children.push(React.createElement("h4", { key: "tests-head" }, "Tests to add"));
    children.push(React.createElement("ul", { className: "remediation-tests", key: "tests" },
      remediation.tests.map((test, index) => React.createElement("li", { key: index }, test))));
  }
  if (remediation.validation) {
    children.push(React.createElement("p", { className: "note", key: "validation" }, remediation.validation));
  }
  if (patch) {
    children.push(React.createElement("p", { className: "note", key: "patch-note" },
      "Patches are applied to a copy of the reviewed source and syntax-checked. They are not built, executed, or behaviorally tested."));
  }
  return React.createElement("div", { className: "remediation-extra" }, children);
}
