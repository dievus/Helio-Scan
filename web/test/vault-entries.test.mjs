import assert from "node:assert/strict";
import test from "node:test";
import { sortVaultEntriesBySec, vaultAccount, vaultSecCode } from "../src/vault-entries.js";

test("sorts Vault entries numerically by SEC number", () => {
  const entries = [
    { id: "c", metadata: { placeholder: "[VAULT:SEC-21]" } },
    { id: "a", metadata: { placeholder: "[VAULT:SEC-2]" } },
    { id: "b", metadata: { placeholder: "[VAULT:SEC-10]" } },
    { id: "d", metadata: { placeholder: "[VAULT:SEC-1]" } },
    { id: "e", metadata: {} },
  ];
  assert.deepEqual(sortVaultEntriesBySec(entries).map((entry) => entry.id), ["d", "a", "b", "c", "e"]);
});

test("extracts the Vault SEC code as its own display value", () => {
  assert.equal(vaultSecCode({ metadata: { placeholder: "[VAULT:SEC-1]" } }), "SEC-01");
  assert.equal(vaultSecCode({ metadata: { placeholder: "[VAULT:SEC-21]" } }), "SEC-21");
  assert.equal(vaultSecCode({ metadata: {} }), "");
});

test("account comes from actual account metadata rather than the label", () => {
  assert.equal(vaultAccount({ label: "Token in request", metadata: { account: "alice@example.test" } }), "alice@example.test");
  assert.equal(vaultAccount({ label: "JWT in response", metadata: { token: { account: "bob" } } }), "bob");
  assert.equal(vaultAccount({ label: "embedded-flag in classes.dex", metadata: {} }), "");
});

test("vault location shows captured file paths without appending source-line text", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const here = path.dirname(fileURLToPath(import.meta.url));
  const app = fs.readFileSync(path.join(here, "../src/App.jsx"), "utf8");
  assert.match(app, /const lineNumber = Number\(meta\.line\);/);
  assert.match(app, /return `\$\{meta\.path\}\$\{Number\.isFinite\(lineNumber\) && lineNumber > 0 \? `:\$\{lineNumber\}` : ""\}`;/);
});
