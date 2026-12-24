// Turn a failed/inconclusive dynamic result into the same diagnosis a human
// would make from the probe output, and give the agent a concrete remediation
// to try on the next turn.

const RULES = [
  {
    stage: "environment",
    marker: "system-server-down",
    test: /Can't find service: activity|service activity.*not found|Failure calling service activity|Broken pipe \(32\)/i,
    remediation: "The Android system server is dead. Reboot the guest (the runner now checks this before leasing) and retry the run instead of concluding the finding.",
  },
  {
    stage: "launch",
    marker: "app-not-running",
    test: /HELIOSCAN_APP_NOT_RUNNING|unable to find process with name|Activity not started, unable to resolve Intent|am start.*timed out/i,
    remediation: "The app process never came up. Confirm the APK is installed, install with runtime permissions granted (adb install -g), allow REQUEST_INSTALL_PACKAGES, launch an explicit MainActivity component, wait for pidof, then retry in attach mode.",
  },
  {
    stage: "trigger",
    marker: "plugin-not-initialized",
    test: /HELIOSCAN_OTA_NO_INSTANCE/i,
    remediation: "The OTA plugin was not live when the probe fired. Wait for an instance (Java.choose polling) or drive the app to the update screen before triggering, then retry.",
  },
  {
    stage: "probe",
    marker: "handler-not-found",
    test: /HELIOSCAN_OTA_CLASS_MISSING|HELIOSCAN_OTA_METHOD_MISSING/i,
    remediation: "The decoded handler class or method does not match the built APK. Re-derive the OTA handler from the current source tree, then retry.",
  },
  {
    stage: "install",
    marker: "verifier-timeout",
    test: /INSTALL_FAILED_VERIFICATION_FAILURE|Integrity verification timed out/i,
    remediation: "The package verifier was not ready. Disable verification, grant runtime permissions, and retry the install.",
  },
  {
    stage: "attach",
    marker: "spawn-timeout",
    test: /Failed to spawn|unexpectedly timed out trying to sync up with agent|timed out while waiting for app to launch/i,
    remediation: "Frida could not spawn the app. Launch the app explicitly first, wait for the process, then attach instead of spawning.",
  },
  {
    stage: "trigger",
    marker: "no-trigger",
    test: /OTA plugin was not reachable|no-instance|trigger failed|HELIOSCAN_OTA_TRIGGER_FAILED/i,
    remediation: "The probe did not reach the vulnerable method. Check the handler instance and the screen/navigation state, then trigger again.",
  },
];

export function diagnoseDynamicFailure(result) {
  const text = [
    result?.reason,
    result?.stdout,
    result?.stderr,
    ...(Array.isArray(result?.commands) ? result.commands.flatMap((command) => [command?.stdout, command?.stderr]) : []),
  ].filter(Boolean).join(" ").slice(0, 40000);
  const rule = RULES.find((item) => item.test.test(text));
  if (rule) return { stage: rule.stage, marker: rule.marker, remediation: rule.remediation, retryable: true };
  return {
    stage: "unknown",
    marker: "unclassified",
    remediation: "Read the probe output and identify the failing stage before concluding; inspect the finding and source, then retry a concrete alternative.",
    retryable: true,
  };
}
