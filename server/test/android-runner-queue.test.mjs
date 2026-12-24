import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createOperationQueue } from "../../android-runner/lib/operation-queue.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

test("serializes overlapping device operations in request order", async () => {
  const enqueue = createOperationQueue();
  const events = [];
  const first = enqueue(async () => {
    events.push("first:start");
    await new Promise((resolve) => setTimeout(resolve, 20));
    events.push("first:end");
    return "first";
  });
  const second = enqueue(async () => {
    events.push("second:start");
    events.push("second:end");
    return "second";
  });
  assert.deepEqual(await Promise.all([first, second]), ["first", "second"]);
  assert.deepEqual(events, ["first:start", "first:end", "second:start", "second:end"]);
});

test("keeps the queue usable after a failed operation", async () => {
  const enqueue = createOperationQueue();
  const failed = enqueue(async () => {
    throw new Error("install failed");
  });
  const next = enqueue(async () => "ok");
  await assert.rejects(failed, /install failed/);
  assert.equal(await next, "ok");
});

test("manual device installs share the serialized runner queue", () => {
  const runnerSource = fs.readFileSync(path.join(here, "../../android-runner/server.mjs"), "utf8");
  const installStart = runnerSource.indexOf('if (url.pathname === "/device/install"');
  const uninstallStart = runnerSource.indexOf('if (url.pathname === "/device/uninstall"');
  assert.ok(installStart > 0 && uninstallStart > installStart);
  const installBlock = runnerSource.slice(installStart, uninstallStart);
  assert.match(installBlock, /await enqueueDeviceOperation\(async \(\) => \{/);
  assert.match(runnerSource, /result = await enqueueDeviceOperation\(\(\) => handler\(body\)\);/);
});
