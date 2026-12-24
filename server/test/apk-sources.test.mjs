import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { materializeApkSources, selectApkSources } from "../src/review/apk-sources.js";

test("app package and defpackage are selected; SDK trees are excluded", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "apk-sources-"));
  const write = (relative) => {
    const file = path.join(dir, relative);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, "class X {}\n");
  };
  write("ru/app/Main.java");
  write("defpackage/a.java");
  write("com/google/Lib.java");
  write("androidx/core/Ui.java");
  write("kotlin/Unit.java");
  const selected = selectApkSources(dir, { packageName: "ru.app" });
  const paths = selected.files.map((file) => file.relative).sort();
  assert.ok(paths.includes("ru/app/Main.java"));
  assert.ok(paths.includes("defpackage/a.java"));
  assert.ok(!paths.some((file) => file.startsWith("com/")));
  assert.ok(!paths.some((file) => file.startsWith("androidx/")));
  assert.ok(!paths.some((file) => file.startsWith("kotlin/")));
  const target = path.join(dir, "app-sources");
  const materialized = materializeApkSources(dir, target, { packageName: "ru.app" });
  assert.equal(materialized.files, 2);
  assert.ok(fs.existsSync(path.join(target, "ru/app/Main.java")));
  fs.rmSync(dir, { recursive: true, force: true });
});
