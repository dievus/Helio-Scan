const PLAY_INTEGRITY_ERROR_RE = /(?:PLAY_STORE_VERSION_OUTDATED|PLAY_STORE_NOT_FOUND|PLAY_SERVICES_NOT_FOUND|APP_NOT_INSTALLED|APP_UID_MISMATCH|CANNOT_BIND_TO_SERVICE|CLOUD_PROJECT_NUMBER_IS_INVALID|REQUEST_HASH_MISMATCH|integrity token is invalid|integrity(?:Token|Manager| API)[^\n]{0,100}(?:invalid|failed|error|unavailable)|App ?Check (?:token|verdict)[^\n]{0,60}(?:invalid|failed|error|rejected)|APP_CHECK_TOKEN_INVALID|FirebaseAppCheckException|AppCheckException)/i;

export function playIntegrityGateFromText(text) {
  const match = String(text || "").match(PLAY_INTEGRITY_ERROR_RE);
  if (!match) return null;
  const code = match[0].replace(/\s+/g, " ").trim().slice(0, 220);
  return {
    type: "play_integrity",
    code,
    detail: `Google Play Integrity or Firebase App Check rejected the harness build (${code}).`,
    reason: `Google Play Integrity or Firebase App Check rejected the harness build (${code}). This is a server-enforced gate, not invalid credentials. Use a genuine Play build on a Play-enabled device or a test build with the app's debug provider. Client-side hooks cannot make the server accept the verdict.`,
  };
}
