import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { assessAndroidModuleImpact } from "../src/android-impact.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const app = fs.readFileSync(path.join(here, "../src/App.jsx"), "utf8");

test("not reproduced modules show no demonstrated impact even when traffic was observed", () => {
  const impact = assessAndroidModuleImpact({
    id: "network",
    label: "Network and TLS interception",
    status: "not_reproduced",
    cleartext_count: 0,
    url_secret_count: 0,
    auth_https_count: 3,
    observations: [{ type: "proxy.request", url: "https://example.test/api" }],
  });
  assert.equal(impact.level, "none");
  assert.equal(impact.label, "None");
  assert.equal(impact.effect, "None demonstrated");
  assert.match(impact.summary, /did not reproduce the tested behavior/i);
});

test("not reproduced statuses are rendered without underscores", () => {
  assert.match(app, /function statusLabel\(status\) \{\s*return String\(status \|\| ""\)\.replace\(\/_\/g, " "\);/);
  assert.match(app, /Badge tone=\{scanTone\(module\.status\)\}>\{statusLabel\(module\.status\)\}<\/Badge>/);
  assert.match(app, /module\.label \|\| module\.id\}: \{statusLabel\(module\.status\)\}/);
  assert.match(app, /statusLabel\(result\.status\)/);
});
