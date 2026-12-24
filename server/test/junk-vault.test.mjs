import assert from "node:assert/strict";
import test from "node:test";
import { isJunkVaultValue, isLowValueVaultEntry, isVaultWorthyValue, isTelemetryDatabaseName } from "../src/secrets/junk.js";

test("drops Android framework proxy dumps", () => {
  assert.equal(isJunkVaultValue("WCT{android.window.IWindowContainerToken$Stub$Proxy@857b0e6}"), true);
  assert.equal(isJunkVaultValue("RemoteToken{57911bd}"), true);
  assert.equal(isJunkVaultValue("android.window.IWindowContainerToken$Stub$Proxy@aac456a"), true);
});

test("drops punctuation and one-character fragments", () => {
  assert.equal(isJunkVaultValue("\\"), true);
  assert.equal(isJunkVaultValue(":"), true);
  assert.equal(isJunkVaultValue("{"), true);
  assert.equal(isJunkVaultValue(", this.b,"), true);
  assert.equal(isJunkVaultValue("signing:state.signing"), true);
  assert.equal(isJunkVaultValue("state.me=i.fid"), true);
  assert.equal(isJunkVaultValue("0x7f0a00e3"), true);
  assert.equal(isVaultWorthyValue(", this.b,", { source: "source" }), false);
  assert.equal(isVaultWorthyValue("2130903084", {
    path: "_decompiled/sources/com/sample/mobile/C0002R.java",
    kind: "assigned-password",
    source: "context",
  }), false);
  assert.equal(isLowValueVaultEntry("2130903084", {
    path: "_decompiled/sources/com/sample/mobile/C0002R.java",
    kind: "assigned-password",
    source: "context",
  }), true);
  assert.equal(isVaultWorthyValue("MIIF".repeat(16) + "AbCdEf0123456789+/=", {
    path: "SpoonerSystems-Beta-main/runtime/python/Lib/site-packages/grpc/_cython/_credentials/roots.pem",
    kind: "high-entropy",
    source: "file",
  }), false);
});

test("drops version numbers", () => {
  assert.equal(isJunkVaultValue("1.0"), true);
  assert.equal(isJunkVaultValue("1.0.0"), true);
  assert.equal(isJunkVaultValue("7.28.5.2611020000"), true);
  assert.equal(isJunkVaultValue("v2.3.4-beta"), true);
});

test("keeps expired JWTs as evidence instead of dropping them", () => {
  const expired = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: "fixture", iss: "beacon-api", exp: 1556718100 })).toString("base64url")}.${"a".repeat(43)}`;
  assert.equal(isLowValueVaultEntry(expired, { kind: "JWT", source: "apk" }), false);
  assert.equal(isVaultWorthyValue(expired, { kind: "JWT", source: "apk" }), true);
});

test("keeps real credentials and pins", () => {
  assert.equal(isJunkVaultValue("sk-live-9a8b7c6d5e4f"), false);
  assert.equal(isJunkVaultValue("hunter2"), false);
  assert.equal(isJunkVaultValue("1234"), false);
});

test("keeps explicitly entered Android scan credentials", () => {
  // Discovered-secret heuristics intentionally reject plain usernames and
  // dictionary passwords. A human-entered test account must not be dropped.
  assert.equal(isVaultWorthyValue("analyst", { source: "android-scan-credentials" }), false);
  assert.equal(isVaultWorthyValue("Password1!", { source: "android-scan-credentials" }), false);
  assert.equal(isVaultWorthyValue("analyst", { source: "android-scan-credentials", trusted: true }), true);
  assert.equal(isVaultWorthyValue("Password1!", { source: "android-scan-credentials", trusted: true }), true);
  assert.equal(isVaultWorthyValue("admin", { source: "android-scan-credentials", trusted: true }), true);
});

test("keeps trusted Android credentials that look like plain usernames", () => {
  const meta = { kind: "username", label: "Android test account username", source: "android-scan-credentials" };
  assert.equal(isLowValueVaultEntry("analyst", meta), true);
  assert.equal(isLowValueVaultEntry("analyst", { ...meta, trusted: true }), false);
  assert.equal(isLowValueVaultEntry("Password1!", { ...meta, kind: "password", trusted: true }), false);
  assert.equal(isLowValueVaultEntry("", { ...meta, trusted: true }), true);
});

test("does not filter base64 file content", () => {
  assert.equal(isJunkVaultValue("1.0.0", { encoding: "base64" }), false);
  assert.equal(isJunkVaultValue("WCT{android.window.Token@abc}", { encoding: "base64" }), false);
});

test("rejects code references and method chains from the Vault", () => {
  for (const value of [
    "@resource.create_token",
    "@custom_app.client_secret",
    "@channel.smtp_password",
    "@hook.settings",
    "@api_key",
    "@connection.api_token",
    "@shopify_pending_install_token",
    "@token",
    "@access_token",
    "@integration_hook.access_token",
    "@refresh_token.presence",
    "@server_key",
    "call.conversation.assignee&.pubsub_token",
    "resource.create_token",
  ]) {
    assert.equal(isVaultWorthyValue(value, { source: "source" }), false, value);
  }
});

test("rejects seed, example, and documentation values from the Vault", () => {
  assert.equal(isVaultWorthyValue("Password1!", { source: "source" }), false);
  assert.equal(isVaultWorthyValue("Password1!.", { source: "source" }), false);
  assert.equal(isVaultWorthyValue("mYRandomPassword3", { source: "source" }), false);
  assert.equal(isVaultWorthyValue("authentication.", { source: "source" }), false);
  assert.equal(isVaultWorthyValue("[YOUR_RAILS_INBOUND_EMAIL_PASSWORD]", { source: "file" }), false);
  assert.equal(isVaultWorthyValue("mYRandomPassword3", { source: "file", path: ".env.example" }), false);
  assert.equal(isVaultWorthyValue("mYRandomPassword3", { source: "file", path: "swagger/index.yml" }), false);
  assert.equal(isVaultWorthyValue("mYRandomPassword3", { source: "source", path: "db/seeds.rb" }), false);
});

test("keeps real credentials, whole config files, and private keys", () => {
  assert.equal(isVaultWorthyValue("AKIAIOSFODNN7EXAMPLEWXYZ", { source: "source", path: "config/application.rb" }), true);
  assert.equal(isVaultWorthyValue("sk-live-9a8b7c6d5e4f", { source: "runtime" }), true);
  assert.equal(isVaultWorthyValue("hunter2", { source: "source", path: "config/database.yml" }), true);
  assert.equal(isVaultWorthyValue("# production secrets\nAPI_KEY=9a8b7c6d5e4f", { source: "file", kind: "sensitive-file", path: ".env" }), true);
  assert.equal(isVaultWorthyValue("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----", { source: "source", kind: "private-key", path: "test/fixtures/key.pem" }), true);
  assert.equal(isVaultWorthyValue("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----", { source: "file", kind: "sensitive-file", path: "gitea-main/tests/integration/private-testing.key" }), true);
  assert.equal(isVaultWorthyValue("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBG...\n-----END PGP PRIVATE KEY BLOCK-----", { source: "file", kind: "sensitive-file", path: "tests/integration/private-testing.key" }), true);
  assert.equal(isVaultWorthyValue("MIIEowIBAAKCAQEA", { source: "file", kind: "binary-file", path: "data/app.db", encoding: "base64" }), true);
});

test("rejects public certificates but keeps key material", () => {
  const certificate = "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIE\n-----END CERTIFICATE-----";
  assert.equal(isVaultWorthyValue(certificate, { source: "file", kind: "sensitive-file", path: "config/rds-ca-2019-root.pem" }), false);
  assert.equal(isVaultWorthyValue(`${certificate}\n-----BEGIN PRIVATE KEY-----\nMIIEow\n-----END PRIVATE KEY-----`, { source: "file", kind: "sensitive-file", path: "config/server.pem" }), true);
});


test("local-storage method names and environment labels are junk", () => {
  for (const value of ["_setLng", "_getUser", "_setRouter", "_doRefresh", "_getNative", "_setHlinks", "IOS", "WEB", "ANDROID", "TYPE_DELETED", "X_GALAXY_USER_AGENT", "X_GALAXY_NAVBAR_BACKGROUND_COLOR"]) {
    assert.equal(isJunkVaultValue(value), true, value);
  }
});

test("real JWTs and refresh tokens are not junk", () => {
  assert.equal(isJunkVaultValue("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature"), false);
  assert.equal(isJunkVaultValue("3_7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6"), false);
});

test("analytics databases are telemetry, not credential stores", () => {
  assert.equal(isTelemetryDatabaseName("google_app_measurement_local.db"), true);
  assert.equal(isTelemetryDatabaseName("metrica_data.db"), true);
  assert.equal(isTelemetryDatabaseName("accounts.db"), false);
});

test("drops cache, ETag, and uninstall-token metadata from the Vault", () => {
  assert.equal(isLowValueVaultEntry("W/etag-value", { label: "PREFS_OS_ETAG_PREFIX_CACHE_KEY_REMOTE_PARAMS", module: "storage_deep" }), true);
  assert.equal(isLowValueVaultEntry("{\"cache\":true}", { label: "PREFS_OS_HTTP_CACHE_PREFIX_CACHE_KEY_REMOTE_PARAMS", module: "storage_deep" }), true);
  assert.equal(isLowValueVaultEntry("cc1234567890", { label: "afUninstallToken", module: "auth_token" }), true);
  assert.equal(isLowValueVaultEntry("https://example.com/recovery", { label: "recovery_token_function_url", module: "storage_deep" }), true);
});

test("treats the OneSignal database as telemetry, not a credential store", () => {
  assert.equal(isTelemetryDatabaseName("/data/data/com.example/databases/OneSignal.db"), true);
});

test("drops JSON-escaped URL values unless they carry a credential parameter", () => {
  assert.equal(isLowValueVaultEntry("https:\\/\\/example.com\\/v1\\/recovery_tokens", { label: "recovery_token_function_url", module: "storage_deep" }), true);
  assert.equal(isLowValueVaultEntry("https:\\/\\/example.com\\/callback?access_token=secret", { label: "callback", module: "storage_deep" }), false);
});

test("explicit iOS managed-config entries bypass URL/UUID credential heuristics", async () => {
  const { isIosConfigVaultEntry } = await import("../src/vault.js");
  assert.equal(isIosConfigVaultEntry({ source: "ios", metadata: { classification: "config", config: true } }), true);
  assert.equal(isIosConfigVaultEntry({ source: "ios", metadata: { classification: "secret" } }), false);
  assert.equal(isIosConfigVaultEntry({ source: "source", metadata: { classification: "config" } }), false);
});
