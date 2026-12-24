import test from "node:test";
import assert from "node:assert/strict";
import { parseAdbDevices, externalDeviceNote } from "../../android-runner/lib/devices.mjs";

test("parses authorized external devices with adb metadata", () => {
  const devices = parseAdbDevices([
    "List of devices attached",
    "R95R7076BFD           device product:a11qtfn model:SM_S115DL device:a11q transport_id:1",
    "",
  ].join("\n"));
  assert.equal(devices.length, 1);
  assert.deepEqual(
    {
      serial: devices[0].serial,
      state: devices[0].state,
      accessible: devices[0].accessible,
      product: devices[0].product,
      model: devices[0].model,
      device: devices[0].device,
      transport_id: devices[0].transport_id,
    },
    {
      serial: "R95R7076BFD",
      state: "device",
      accessible: true,
      product: "a11qtfn",
      model: "SM_S115DL",
      device: "a11q",
      transport_id: "1",
    },
  );
});

test("keeps unauthorized and offline devices visible", () => {
  const devices = parseAdbDevices([
    "List of devices attached",
    "ABC123\tunauthorized",
    "DEF456\toffline",
  ].join("\n"));
  assert.equal(devices.length, 2);
  assert.equal(devices[0].accessible, false);
  assert.equal(devices[0].unauthorized, true);
  assert.match(externalDeviceNote(devices[0]), /Authorize USB debugging/);
  assert.equal(devices[1].offline, true);
  assert.match(externalDeviceNote(devices[1]), /offline/i);
});

test("ignores adb server notices and empty output", () => {
  assert.deepEqual(parseAdbDevices(""), []);
  assert.deepEqual(parseAdbDevices("* daemon not running; starting now at tcp:5037\nList of devices attached"), []);
});
