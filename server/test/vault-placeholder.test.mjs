import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-placeholder-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-placeholder-ws-"));
process.env.DATABASE_URL = "";

const { createSecretIndex, mergeSecretEntries, entriesFromIndex } = await import("../src/secrets/firewall.js");

test("new vault entries skip placeholder aliases already allocated to other vault entries", () => {
  const index = createSecretIndex({
    reviewId: "review-placeholder-1",
    entries: [
      {
        vaultId: "vault-1",
        fingerprint: "fp-1",
        kind: "flag",
        value: "FLAG{one}",
        placeholder: "[VAULT:SEC-07]",
      },
      {
        vaultId: "vault-2",
        fingerprint: "fp-2",
        kind: "flag",
        value: "FLAG{two}",
      },
    ],
  });
  const entries = entriesFromIndex(index);
  assert.equal(entries.find((entry) => entry.vaultId === "vault-1").placeholder, "[VAULT:SEC-07]");
  assert.equal(entries.find((entry) => entry.vaultId === "vault-2").placeholder, "[VAULT:SEC-08]");
});

test("vault placeholder stored in metadata is reused as the canonical alias", () => {
  const index = mergeSecretEntries("review-placeholder-2", [{
    vaultId: "vault-3",
    fingerprint: "fp-3",
    kind: "flag",
    value: "FLAG{three}",
    metadata: { placeholder: "[VAULT:SEC-12]", module: "injection" },
  }]);
  const entry = entriesFromIndex(index).find((item) => item.vaultId === "vault-3");
  assert.equal(entry.placeholder, "[VAULT:SEC-12]");
});
