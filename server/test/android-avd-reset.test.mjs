import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const entrypoint = fs.readFileSync(path.join(here, "../../android-runner/docker-entrypoint.sh"), "utf8");

test("runner container restarts reset fallback AVDs from the image seed", () => {
  assert.match(entrypoint, /name" != "\$ANDROID_AVD_NAME" \]; then[\s\S]*?rm -rf "\/root\/\.android\/avd\/\$name\.avd" "\/root\/\.android\/avd\/\$name\.ini"/);
  assert.match(entrypoint, /cp -a "\$ini" "\/root\/\.android\/avd\/\$name\.ini"[\s\S]*?cp -a "\/opt\/android-avd-seed\/\$name\.avd" "\/root\/\.android\/avd\/\$name\.avd"/);
});
