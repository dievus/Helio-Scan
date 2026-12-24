import test from "node:test";
import assert from "node:assert/strict";
import { extractAndroidScanSecrets } from "../src/dynamic/android-secrets.js";

const jwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: "test", exp: 4102444800 })).toString("base64url")}.${"a".repeat(220)}`;

function command(id, stdout) {
  return { id, label: id, argv: ["shell", "cat", "/data/data/com.example/files/test.json"], exit_code: 0, stdout, stderr: "" };
}

test("captures camelCase Firebase installation tokens and ignores metadata", () => {
  const module = {
    id: "storage_deep",
    label: "Deep local storage",
    commands: [
      command("storage_deep:files", `--- /data/data/com.example/files/PersistedInstallation.json
{"Fid":"fid-value","Status":3,"AuthToken":"${jwt}","RefreshToken":"refresh-value-123","TokenCreationEpochInSecs":1796148070,"ExpiresInSecs":604800}`),
    ],
  };
  const entries = extractAndroidScanSecrets([module], []);
  const byKind = new Map(entries.map((entry) => [entry.kind, entry.value]));
  const jwtEntry = entries.find((entry) => ["jwt", "authtoken"].includes(entry.kind) && entry.value === jwt);
  assert.ok(jwtEntry);
  assert.equal(jwtEntry.metadata.path, "/data/data/com.example/files/PersistedInstallation.json");
  const refreshEntry = entries.find((entry) => entry.kind === "refreshtoken");
  assert.equal(refreshEntry?.metadata.path, "/data/data/com.example/files/PersistedInstallation.json");
  assert.equal(byKind.get("refreshtoken"), "refresh-value-123");
  assert.equal(byKind.has("fid"), false);
  assert.equal(byKind.has("status"), false);
  assert.equal(byKind.has("tokencreationepochinsecs"), false);
});

test("still scans command output when the module also has structured dumps", () => {
  const module = {
    id: "storage_deep",
    label: "Deep local storage",
    data_dumps: [{ database: "app.db", table: "messages", row_count: 1, rows: [{ message: "hello" }], sensitive_columns: [] }],
    commands: [
      command("storage_deep:files", '{"AuthToken":"' + jwt + '","RefreshToken":"refresh-value-456"}'),
    ],
  };
  const entries = extractAndroidScanSecrets([module], []);
  assert.ok(entries.some((entry) => ["jwt", "authtoken"].includes(entry.kind) && entry.value === jwt));
  assert.equal(entries.find((entry) => entry.kind === "refreshtoken")?.value, "refresh-value-456");
});

test("does not vault boolean UI attributes or empty values", () => {
  const module = {
    id: "storage_deep",
    label: "Deep local storage",
    commands: [
      command("storage_deep:ui", '<node class="android.widget.EditText" password="false" content-desc="" />'),
      command("storage_deep:prefs", '<string name="password">false</string><string name="auth_token"></string>'),
    ],
  };
  const entries = extractAndroidScanSecrets([module], []);
  assert.equal(entries.some((entry) => /password/i.test(entry.kind)), false);
  assert.equal(entries.some((entry) => entry.kind === "auth_token"), false);
});

test("keeps long token values that exceed the old 200-character cap", () => {
  const module = {
    id: "storage_deep",
    label: "Deep local storage",
    commands: [command("storage_deep:files", `{"AccessToken":"${jwt}"}`)],
  };
  const entries = extractAndroidScanSecrets([module], []);
  const entry = entries.find((item) => ["jwt", "accesstoken"].includes(item.kind));
  assert.ok(entry);
  assert.equal(entry.value.length > 200, true);
});

test("does not vault a sensitive key name when the observation has no value", () => {
  const module = {
    id: "storage_deep",
    label: "Deep local storage",
    observations: [
      { type: "java.sharedPreferences", key: "X_GALAXY_AUTH_TOKEN" },
      { type: "java.sharedPreferences", key: "TYPE_DELETED" },
    ],
  };
  const entries = extractAndroidScanSecrets([module], []);
  assert.equal(entries.length, 0);
});

test("keeps the containing file path when several files are printed in one command", () => {
  const module = {
    id: "storage_deep",
    label: "Deep local storage",
    commands: [
      command("storage_deep:files", [
        "--- /data/data/com.example/files/PersistedInstallation.json",
        `{"AuthToken":"${jwt}","RefreshToken":"refresh-value-123"}`,
        "--- /data/data/com.example/files/other.json",
        '{"other":"value"}',
      ].join("\n")),
    ],
  };
  const entries = extractAndroidScanSecrets([module], []);
  for (const kind of ["jwt", "refreshtoken"]) {
    const entry = entries.find((item) => item.kind === kind);
    assert.equal(entry?.metadata.path, "/data/data/com.example/files/PersistedInstallation.json");
  }
});
