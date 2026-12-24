import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { apkFindings } from "../src/review/apk.js";

function repo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-apk-hardening-"));
  fs.mkdirSync(path.join(root, ".review-evidence"), { recursive: true });
  return root;
}

function context(overrides = {}) {
  return {
    apk: {
      format: "apk",
      package: "com.sample.mobile",
      app_name: "Sample",
      version_name: "1.0",
      version_code: 1,
      min_sdk: "24",
      target_sdk: "34",
      permissions: [],
      components: {
        activities: [],
        services: [{ name: "com.sample.mobile.SampleKeyService", exported: true }],
        receivers: [],
        providers: [],
      },
      flags: { debuggable: true, allow_backup: true },
      signing: {},
      native_libraries: [],
      file_entries: {
        entries: [
          { path: "assets/private_model.json", size: 120 },
          { path: "assets/pricing_algorithm.txt", size: 80 },
        ],
      },
      dex: {
        files: 1,
        strings: 100,
        secret_hits: [],
        urls: [],
        api_hits: {
          binder_service: true,
          binder_caller_check: false,
          dynamic_code_loading: true,
          license_check: true,
          mixed_content: true,
          keystore_use: true,
          predictable_key_material: true,
          token_in_url: true,
          staging_endpoint: true,
          pii_strings: ["email", "token"],
          logging: true,
          weak_crypto: ["AES/ECB"],
        },
      },
      defenses: {},
      errors: [],
      ...overrides,
    },
  };
}

test("detects the new mobile hardening gaps", () => {
  const findings = apkFindings(context(), repo());
  const titles = findings.map((finding) => finding.title);
  assert.ok(titles.some((title) => /Dynamic code loading without visible integrity/i.test(title)));
  assert.ok(titles.some((title) => /Exported Binder\/AIDL service/i.test(title)));
  assert.ok(titles.some((title) => /Client-side license or premium check/i.test(title)));
  assert.ok(titles.some((title) => /High-value assets are packaged/i.test(title)));
  assert.ok(titles.some((title) => /Logging APIs and PII strings/i.test(title)));
  assert.ok(titles.some((title) => /Sensitive value is placed in a URL query/i.test(title)));
  assert.ok(titles.some((title) => /WebView allows mixed content/i.test(title)));
  assert.ok(titles.some((title) => /Staging or development endpoint/i.test(title)));
  assert.ok(titles.some((title) => /Key material may be derived from public device properties/i.test(title)));
});

test("does not flag the new gaps when the indicators are absent", () => {
  const findings = apkFindings(context({
    components: { activities: [], services: [], receivers: [], providers: [] },
    file_entries: { entries: [] },
    dex: {
      files: 1,
      strings: 100,
      secret_hits: [],
      urls: [],
      api_hits: {},
    },
  }), repo());
  const titles = findings.map((finding) => finding.title);
  assert.ok(!titles.some((title) => /Dynamic code loading without visible integrity/i.test(title)));
  assert.ok(!titles.some((title) => /Exported Binder\/AIDL service/i.test(title)));
  assert.ok(!titles.some((title) => /High-value assets are packaged/i.test(title)));
});

test("reports embedded flag markers from packaged assets", () => {
  const findings = apkFindings(context({
    file_entries: { entries: [{ path: "assets/pricing_algorithm.txt", size: 221 }] },
    dex: {
      files: 2,
      strings: 100,
      secret_hits: [{
        type: "Embedded flag",
        source: "assets/pricing_algorithm.txt",
        path: "assets/pricing_algorithm.txt",
        line: 3,
        redacted: "FLAG…n}",
        asset: true,
      }],
      urls: [],
      api_hits: {},
    },
  }), repo());
  const flagFinding = findings.find((finding) => /Embedded flag or secret marker/i.test(finding.title));
  assert.ok(flagFinding);
  assert.equal(flagFinding.status, "confirmed");
  assert.equal(flagFinding.evidence[0].path, "assets/pricing_algorithm.txt");
  assert.equal(flagFinding.evidence[0].line_start, 3);
  assert.equal(findings.some((finding) => /Potential credentials embedded/i.test(finding.title)), false);
});

test("classifies a read-only CMS delivery token in a URL query without calling it app auth", () => {
  const findings = apkFindings(context({
    dex: {
      files: 1,
      strings: 100,
      secret_hits: [],
      urls: [],
      api_hits: {
        token_in_url: true,
        token_in_url_hosts: ["graphql.contentful.com"],
      },
    },
  }), repo());
  const finding = findings.find((item) => /Contentful CMS delivery token is placed in a URL query/i.test(item.title));
  assert.ok(finding);
  assert.equal(finding.severity, "low");
  assert.match(finding.impact, /read-only Contentful GraphQL Content API token/i);
  assert.match(finding.impact, /not a mobile-app authentication or session token/i);
  assert.match(finding.impact, /not CMS writes or customer-account access/i);
  assert.equal(findings.some((item) => /^Sensitive value is placed in a URL query$/i.test(item.title)), false);
});
