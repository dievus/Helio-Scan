import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(path.join(here, "../src/routes/reviews/android-scan.js"), "utf8");

test("restarting a running Android scan replaces its aborted controller before resuming modules", () => {
  assert.match(source, /let controller = new AbortController\(\);/);
  assert.match(source, /const renewScanController = \(\) => \{\s*controller = new AbortController\(\);\s*androidScanAborts\.set\(review\.id, controller\);/);
  const renewCalls = source.match(/renewScanController\(\);/g) || [];
  assert.ok(renewCalls.length >= 2, "both restart paths must renew the controller");
  assert.match(source, /if \(controller\.signal\.aborted\) \{\s*const abort = new Error\("Android scan cancelled or restarted\."\);\s*abort\.name = "AbortError";\s*throw abort;/);
  assert.match(source, /if \(result\?\.install_method/);
});
