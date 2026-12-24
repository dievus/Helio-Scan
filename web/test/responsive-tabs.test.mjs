import test from "node:test";
import assert from "node:assert/strict";
import { tabsNeedCollapse } from "../src/responsive-tabs.js";

test("project tabs stay visible while their row fits", () => {
  assert.equal(tabsNeedCollapse({ contentWidth: 900, containerWidth: 1200, horizontalPadding: 10 }), false);
  assert.equal(tabsNeedCollapse({ contentWidth: 1189, containerWidth: 1200, horizontalPadding: 10 }), false);
});

test("project tabs collapse to the section picker when the row overflows", () => {
  assert.equal(tabsNeedCollapse({ contentWidth: 1192, containerWidth: 1200, horizontalPadding: 10 }), true);
  assert.equal(tabsNeedCollapse({ contentWidth: 400, containerWidth: 360, horizontalPadding: 10 }), true);
  assert.equal(tabsNeedCollapse({ contentWidth: 0, containerWidth: 360 }), false);
});
