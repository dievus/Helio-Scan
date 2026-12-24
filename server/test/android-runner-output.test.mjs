import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const runnerSource = fs.readFileSync(path.join(here, "../../android-runner/server.mjs"), "utf8");

test("package dump commands keep enough output to evaluate requested permissions", () => {
  assert.match(runnerSource, /const LARGE_COMMAND_OUTPUT = 64 \* 1024;/);
  assert.match(runnerSource, /const largeOutput = \/\^\(\?:shell\\s\+\)\?\(\?:dumpsys\\s\+package\|pm\\s\+dump\)\\b\/i\.test\(argv\.join\(" "\)\);/);
  assert.match(runnerSource, /\.\.\.\(largeOutput \? \{ maxOutput: LARGE_COMMAND_OUTPUT \} : \{\}\),/);
  assert.match(runnerSource, /truncate\(isUiDump \? condenseUiDumpOutput\(result\.stdout\) : result\.stdout, largeOutput \? LARGE_COMMAND_OUTPUT : MAX_OUTPUT\)/);
});
