import test from "node:test";
import assert from "node:assert/strict";

import { parseConsoleArgv, shellWords } from "../../android-runner/console-argv.mjs";

test("unwraps a host-shell quoted adb command copied from the UI", () => {
  const command = String.raw`adb shell 'content query --uri '\''content://com.sample.mobile.provider/notes'\'''`;
  assert.deepEqual(parseConsoleArgv(command), [
    "shell",
    "content query --uri 'content://com.sample.mobile.provider/notes'",
  ]);
});

test("unwraps a double-quoted remote command", () => {
  assert.deepEqual(parseConsoleArgv(`adb shell "content query --uri 'content://example/notes'"`), [
    "shell",
    "content query --uri 'content://example/notes'",
  ]);
});

test("keeps inner quoting when the payload is not wrapped", () => {
  assert.deepEqual(
    parseConsoleArgv(`adb shell content query --uri content://example --projection "name,sql FROM sqlite_master--"`),
    ["shell", `content query --uri content://example --projection "name,sql FROM sqlite_master--"`],
  );
});

test("preserves quoted arguments for non-shell adb commands", () => {
  assert.deepEqual(parseConsoleArgv(`adb pull "/sdcard/My Files/report.txt"`), ["pull", "/sdcard/My Files/report.txt"]);
});

test("shellWords handles escaped quotes and empty arguments", () => {
  assert.deepEqual(shellWords(`one 'two three' "four" ''`), ["one", "two three", "four", ""]);
  assert.deepEqual(shellWords(String.raw`one 'it'\''s'`), ["one", "it's"]);
});
