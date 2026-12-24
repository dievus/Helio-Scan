import assert from "node:assert/strict";
import test from "node:test";
import zlib from "node:zlib";
import { backupConfirmationButton, backupPasswordField } from "../../android-runner/lib/backup-confirm.mjs";
import { summarizeBackupBuffer } from "../../android-runner/lib/backup-archive.mjs";

function tarMember(name, content) {
  const data = Buffer.from(content);
  const header = Buffer.alloc(512);
  header.write(name, 0, Math.min(name.length, 100));
  header.write("0000644\0", 100);
  header.write("0000000\0", 108);
  header.write("0000000\0", 116);
  header.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
  header.write("00000000000\0", 136);
  header.write("0", 156);
  header.write("ustar\0", 257);
  header.write("00", 263);
  header.write("        ", 148);
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
  const pad = Buffer.alloc((512 - (data.length % 512)) % 512);
  return Buffer.concat([header, data, pad]);
}

function archive(payload, { compressed = true, encryption = "none" } = {}) {
  const body = compressed ? zlib.deflateSync(payload) : payload;
  return Buffer.concat([
    Buffer.from(`ANDROID BACKUP\n5\n${compressed ? "1" : "0"}\n${encryption}\n`),
    body,
  ]);
}

test("backup confirmation taps the allow button, not the title", () => {
  const xml = `
    <node text="Back up my data" class="android.widget.TextView" bounds="[40,80][600,160]" />
    <node text="Do not back up" resource-id="com.android.backupconfirm:id/button_deny" class="android.widget.Button" clickable="true" bounds="[40,900][360,1000]" />
    <node text="Back up my data" resource-id="com.android.backupconfirm:id/button_allow" class="android.widget.Button" clickable="true" bounds="[400,900][760,1000]" />
  `;
  assert.deepEqual(backupConfirmationButton(xml), { x: 580, y: 950 });
});


test("optional encryption password does not block tapping the backup allow button", () => {
  const xml = `
    <node text="Back up my data" class="android.widget.TextView" bounds="[40,80][600,160]" />
    <node text="Enter a password to encrypt your backup" class="android.widget.TextView" bounds="[40,200][600,280]" />
    <node text="" resource-id="com.android.backupconfirm:id/enc_password" class="android.widget.EditText" password="true" enabled="true" clickable="true" bounds="[40,300][600,400]" />
    <node text="Back up my data" resource-id="com.android.backupconfirm:id/button_allow" class="android.widget.Button" enabled="true" clickable="true" bounds="[400,900][760,1000]" />
  `;
  assert.equal(backupPasswordField(xml), false);
  assert.deepEqual(backupConfirmationButton(xml), { x: 580, y: 950 });
});

test("an existing backup password field still blocks automatic confirmation", () => {
  const xml = `
    <node text="Enter the current backup password" class="android.widget.TextView" bounds="[40,200][600,280]" />
    <node text="" resource-id="com.android.backupconfirm:id/password" class="android.widget.EditText" password="true" enabled="true" bounds="[40,300][600,400]" />
    <node text="Back up my data" resource-id="com.android.backupconfirm:id/button_allow" class="android.widget.Button" enabled="true" clickable="true" bounds="[400,900][760,1000]" />
  `;
  assert.equal(backupPasswordField(xml), true);
});

test("a header-only backup is not application data", () => {
  const summary = summarizeBackupBuffer(Buffer.from("ANDROID BACKUP\n5\n1\nnone\n"));
  assert.equal(summary.ok, false);
  assert.match(summary.reason, /confirmation was not completed/);
});

test("a real backup lists files and keeps credential values", () => {
  const xml = `<map><string name="auth_token">fixture-token-value</string></map>`;
  const payload = Buffer.concat([
    tarMember("apps/com.example.app/sp/auth.xml", xml),
    tarMember("apps/com.example.app/db/notes.db", "sqlite-bytes"),
    Buffer.alloc(1024),
  ]);
  const summary = summarizeBackupBuffer(archive(payload));
  assert.equal(summary.ok, true);
  assert.ok(summary.files.some((file) => file.name.endsWith("auth.xml")));
  assert.ok(summary.files.some((file) => file.name.endsWith("notes.db")));
  assert.match(summary.text, /fixture-token-value/);
  assert.equal(summary.sensitive[0]?.value, "fixture-token-value");
  assert.equal(summary.sensitive[0]?.metadata.file, "apps/com.example.app/sp/auth.xml");
});

test("an encrypted backup is not unpacked", () => {
  const summary = summarizeBackupBuffer(archive(Buffer.alloc(2048), { compressed: false, encryption: "AES-256" }));
  assert.equal(summary.ok, false);
  assert.match(summary.reason, /backup password/);
  assert.equal(summary.sensitive.length, 0);
});
