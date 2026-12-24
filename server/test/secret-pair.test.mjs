import test from "node:test";
import assert from "node:assert/strict";

import { detectSecrets } from "../src/secrets/detector.js";

test("captures the password in a credentials: user / password comment", () => {
  const hits = detectSecrets(
    "// Secret page path: /sl.html | credentials: admin / SuperSecret@123",
    { path: "Controllers/HomeController.cs", source: "source" },
  );
  assert.ok(hits.some((hit) => hit.kind === "assigned-password" && hit.value === "SuperSecret@123"));
  assert.ok(hits.some((hit) => hit.kind === "assigned-credentials" && hit.value === "admin"));
});

test("does not treat a placeholder credential pair as a secret", () => {
  const hits = detectSecrets("credentials: admin / <PASSWORD>", { path: "README.md" });
  assert.equal(hits.some((hit) => hit.kind === "assigned-password"), false);
});
