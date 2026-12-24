import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const routesSource = [
  fs.readFileSync(path.join(here, "../src/routes/reviews.js"), "utf8"),
  fs.readFileSync(path.join(here, "../src/routes/reviews/route-helpers.js"), "utf8"),
  fs.readFileSync(path.join(here, "../src/routes/reviews/android-scan.js"), "utf8"),
].join("\n");

function functionBody(source, name) {
  const start = source.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} must exist`);
  const next = source.indexOf("\n  function ", start + 1);
  const fallback = source.indexOf("\n  router.", start + 1);
  const candidates = [next, fallback].filter((value) => value > start);
  const end = candidates.length ? Math.min(...candidates) : source.length;
  return source.slice(start, end);
}

test("credential audit uses the request actor instead of an undefined req", () => {
  // launchAndroidScan is defined outside the Express handler scope. It used to
  // read req.user when stored credentials existed, which threw ReferenceError
  // and prevented every credentialed Android scan from starting.
  const body = functionBody(routesSource, "launchAndroidScan");
  assert.doesNotMatch(body, /\breq\./, "launchAndroidScan must not reference req");
  assert.match(body, /actor\?\.actorId/, "the credential audit must use the passed actor");
});

test("login availability requires both the username and the password", () => {
  assert.match(
    routesSource,
    /hasCredentials: Boolean\(credentials\.username && credentials\.password\)/,
    "a password without a username must not mark credentialed access available",
  );
});

test("user-entered scan credentials are stored as trusted input", () => {
  assert.match(routesSource, /source: "android-scan-credentials",[\s\S]{0,240}?trusted: true/);
});
