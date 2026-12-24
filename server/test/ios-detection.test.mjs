import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { isIosSourceTree } from "../src/review/collect.js";

function fixture(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ios-detect-"));
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(root, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
  }
  return root;
}

test("a mixed repository with a nested iOS demo is not an iOS source tree", () => {
  const root = fixture({
    "server/index.js": "console.log('server');",
    "web/src/App.jsx": "export default function App() { return null; }",
    "demo/ios/DemoSource/AppDelegate.swift": "import UIKit",
    "demo/ios/DemoSource/Info.plist": "<plist><dict/></plist>",
  });
  try {
    assert.equal(isIosSourceTree(root), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("a top-level iOS source tree is detected", () => {
  const root = fixture({
    "AppDelegate.swift": "import UIKit",
    "Info.plist": "<plist><dict/></plist>",
  });
  try {
    assert.equal(isIosSourceTree(root), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("an Xcode project at the top level is detected", () => {
  const root = fixture({
    "MyApp.xcodeproj/project.pbxproj": "// project",
    "MyApp/AppDelegate.swift": "import UIKit",
  });
  try {
    assert.equal(isIosSourceTree(root), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("a nested iOS project alone is not enough for a mixed repo", () => {
  const root = fixture({
    "package.json": "{}",
    "src/index.js": "console.log('web');",
    "demo/ios/DemoSource/Package.swift": "// swift-tools-version:5.9",
    "demo/ios/DemoSource/AppDelegate.swift": "import UIKit",
  });
  try {
    assert.equal(isIosSourceTree(root), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
