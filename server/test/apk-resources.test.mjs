import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { readDecodedResources } from "../src/review/apk-resources.js";

test("decodes backup rules, file paths, and network security config", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-apk-resources-"));
  const xml = path.join(repo, "_apktool-resources", "res", "xml");
  fs.mkdirSync(xml, { recursive: true });
  fs.writeFileSync(path.join(xml, "backup_rules.xml"), `<?xml version="1.0"?>
<full-backup-content>
  <include domain="sharedpref" path="."/>
  <exclude domain="sharedpref" path="secure.xml"/>
</full-backup-content>`);
  fs.writeFileSync(path.join(xml, "data_extraction_rules.xml"), `<data-extraction-rules><cloud-backup><exclude domain="root" path="."/></cloud-backup></data-extraction-rules>`);
  fs.writeFileSync(path.join(xml, "filepaths.xml"), `<paths><files-path name="files" path="."/><cache-path name="cache" path="cache/"/></paths>`);
  fs.writeFileSync(path.join(xml, "network_security_config.xml"), `<network-security-config><domain-config cleartextTrafficPermitted="true"><domain>api.example.com</domain></domain-config></network-security-config>`);
  const rules = readDecodedResources(repo);
  assert.equal(rules.available, true);
  assert.equal(rules.backup.includes[0].domain, "sharedpref");
  assert.equal(rules.backup.excludes[0].path, "secure.xml");
  assert.equal(rules.data_extraction.excludes[0].domain, "root");
  assert.equal(rules.file_paths["filepaths.xml"][0].kind, "files-path");
  assert.equal(rules.network_security.cleartext_permitted, true);
  assert.ok(rules.network_security.domains.includes("api.example.com"));
});

test("network security parser catches base-config cleartext and user CA trust", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-apk-nsc-"));
  const xml = path.join(repo, "_apktool-resources", "res", "xml");
  fs.mkdirSync(xml, { recursive: true });
  fs.writeFileSync(path.join(xml, "network_security_config.xml"), `<?xml version="1.0"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system"/>
      <certificates src="user"/>
    </trust-anchors>
  </base-config>
</network-security-config>`);
  const rules = readDecodedResources(repo);
  assert.equal(rules.network_security.cleartext_permitted, true);
  assert.equal(rules.network_security.cleartext_base_config, true);
  assert.equal(rules.network_security.trusts_user_cas, true);
});

test("reports unavailable when there is no decoded resource tree", () => {
  const rules = readDecodedResources(fs.mkdtempSync(path.join(os.tmpdir(), "helio-apk-empty-")));
  assert.equal(rules.available, false);
});
