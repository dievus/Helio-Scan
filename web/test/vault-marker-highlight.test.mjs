import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { splitVaultMarkers, highlightVaultMarkersText } from "../src/vault-marker.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const app = fs.readFileSync(path.join(here, "../src/App.jsx"), "utf8");
const styles = fs.readFileSync(path.join(here, "../src/styles.css"), "utf8");

test("splits Vault markers and highlights them in terminal output", () => {
  const parts = splitVaultMarkers('AuthToken":"[VAULT:SEC-02]" and [VAULT:SEC-03]');
  assert.deepEqual(parts.filter((part) => part.marker).map((part) => part.text), ["[VAULT:SEC-02]", "[VAULT:SEC-03]"]);
  assert.match(highlightVaultMarkersText("x [VAULT:SEC-02]"), /\x1b\[1;30;103m\[VAULT:SEC-02\]\x1b\[0m/);
});

test("finding logs, evidence, and Vault provenance render bright-yellow Vault markers", () => {
  assert.match(app, /function VaultMarked\(/);
  assert.match(app, /<VaultMarked text=\{line\.message\} \/>/);
  assert.match(app, /<code title=\{entry\.metadata\?\.placeholder \|\| vaultSecCode\(entry\)\}>\{vaultSecCode\(entry\)\}<\/code>/);
  assert.doesNotMatch(app, /<code className="vault-marker" title=\{entry\.metadata\?\.placeholder/);
  assert.match(app, /vaultContext\(entry\) && <VaultMarkedPre text=\{vaultContext\(entry\)\} \/>/);
  assert.match(styles, /\.vault-marker\s*\{[^}]*background:\s*#ffe500\s*!important;[^}]*color:\s*#111111\s*!important;/s);
});
