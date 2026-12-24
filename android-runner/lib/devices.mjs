/**
 * Parse `adb devices -l` output into device records.
 *
 * Example line:
 *   R95R7076BFD   device product:a11qtfn model:SM_S115DL device:a11q transport_id:1
 *
 * The parser is intentionally tolerant: unauthorized/offline devices have no
 * trailing key/value fields, and some adb versions add extra columns.
 */
export function parseAdbDevices(output) {
  const devices = [];
  for (const raw of String(output || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || /^List of devices attached/i.test(line) || line.startsWith("*")) continue;
    const parts = line.split(/\s+/);
    const serial = parts[0];
    const state = parts[1];
    if (!serial || !state) continue;
    const fields = {};
    for (const token of parts.slice(2)) {
      const index = token.indexOf(":");
      if (index > 0) fields[token.slice(0, index)] = token.slice(index + 1);
    }
    devices.push({
      serial,
      state,
      accessible: state === "device",
      unauthorized: state === "unauthorized",
      offline: state === "offline",
      product: fields.product || null,
      model: fields.model || null,
      device: fields.device || null,
      transport_id: fields.transport_id || null,
    });
  }
  return devices;
}

export function externalDeviceNote(device) {
  if (!device) return "Device is not available.";
  if (device.accessible) return "Ready for scans.";
  if (device.unauthorized) return "Authorize USB debugging on the device.";
  if (device.offline) return "Device is offline. Reconnect it or restart wireless debugging.";
  return `Device state is ${device.state}.`;
}
