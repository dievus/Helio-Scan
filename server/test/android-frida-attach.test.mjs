import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const runnerSource = fs.readFileSync(path.join(here, "../../android-runner/server.mjs"), "utf8");

test("Frida attach failures are rejected, retried with a fresh PID, and never saved as a sticky session", () => {
  assert.match(runnerSource, /Failed to attach\|unable to access process with pid/);
  assert.match(runnerSource, /function fridaAttachFailed\(result\)[\s\S]*?result\.code !== 0 \|\| FRIDA_ATTACH_FAILURE_PATTERN\.test\(output\)/);
  assert.match(runnerSource, /async function runFridaAttached\([\s\S]*?for \(let attempt = 0; attempt < attempts; attempt \+= 1\)/);
  assert.match(runnerSource, /frida attach failed[\s\S]*?process was stale or inaccessible/);
  assert.match(runnerSource, /state\.fridaSticky = fridaSessionStarted && pidAfter/);
  const sessionStarted = runnerSource.match(/const fridaSessionStarted = [\s\S]*?;/)?.[0] || "";
  assert.ok(sessionStarted && !/spawnTimeout|deviceLost|scriptFailure/.test(sessionStarted), "session check must not read later-declared locals");
  assert.match(runnerSource, /Frida could not attach to the app process/);
});
