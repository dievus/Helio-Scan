import test from "node:test";
import assert from "node:assert/strict";
import {
  clampFloatingGeometry,
  cycleThemePreference,
  floatingDeviceDefaultPosition,
  floatingDeviceDefaultSize,
  readFloatingGeometry,
} from "../src/floating-geometry.js";

const viewport = { innerWidth: 1600, innerHeight: 900 };

test("default size stays inside the viewport", () => {
  const size = floatingDeviceDefaultSize(viewport);
  assert.ok(size.width <= viewport.innerWidth - 120);
  assert.ok(size.height <= viewport.innerHeight - 120);
  assert.ok(size.width >= 360);
  assert.ok(size.height >= 320);
});

test("clampFloatingGeometry restores stored geometry and clamps to the viewport", () => {
  const clamped = clampFloatingGeometry(
    { x: -40, y: 5000, width: 800, height: 600, minimized: true, maximized: false, userMoved: true },
    0,
    viewport,
  );
  assert.equal(clamped.x, 0);
  assert.ok(clamped.y <= viewport.innerHeight - 48);
  assert.equal(clamped.width, 800);
  assert.equal(clamped.height, 600);
  assert.equal(clamped.minimized, true);
  assert.equal(clamped.userMoved, true);
});

test("readFloatingGeometry falls back to defaults for missing storage", () => {
  const storage = { getItem: () => null };
  const geometry = readFloatingGeometry("helioscan.floating.v3:test", 1, storage, viewport);
  const expected = floatingDeviceDefaultPosition(1, { minimized: false }, viewport);
  assert.equal(geometry.x, expected.x);
  assert.equal(geometry.y, expected.y);
  assert.equal(geometry.minimized, false);
});

test("cycleThemePreference toggles light and dark", () => {
  assert.equal(cycleThemePreference("light"), "dark");
  assert.equal(cycleThemePreference("dark"), "light");
  assert.equal(cycleThemePreference("system"), "light");
});
