import assert from "node:assert/strict";
import test from "node:test";
import { playIntegrityGateFromText } from "../../android-runner/lib/integrity-gate.mjs";

test("detects Play Integrity error codes and App Check failures", () => {
  const samples = [
    "Integrity API error: PLAY_STORE_VERSION_OUTDATED",
    "com.google.android.play.core.integrity.IntegrityServiceException: integrity token is invalid",
    "Firebase App Check token is invalid",
    "APP_CHECK_TOKEN_INVALID",
    "FirebaseAppCheckException: token rejected",
    "PLAY_SERVICES_NOT_FOUND",
  ];
  for (const sample of samples) {
    const gate = playIntegrityGateFromText(sample);
    assert.ok(gate, sample);
    assert.equal(gate.type, "play_integrity");
    assert.match(gate.reason, /server-enforced gate, not invalid credentials/i);
  }
});

test("does not classify ordinary login or network errors as an integrity gate", () => {
  assert.equal(playIntegrityGateFromText("Sign-in failed: invalid password"), null);
  assert.equal(playIntegrityGateFromText("Network error: connection refused"), null);
  assert.equal(playIntegrityGateFromText("Google Play Store is up to date"), null);
});
