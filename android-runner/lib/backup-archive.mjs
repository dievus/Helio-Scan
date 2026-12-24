import fs from "node:fs";
import zlib from "node:zlib";

const TEXT_PATH = /\.(xml|json|txt|properties|cfg|conf|csv|html|js|log)$/i;
const SECRET_RE = /(password|passwd|pwd|secret|(?:access|refresh|id)[_-]?token|token|api[_-]?key|session|cookie|authorization)\b["']?\s*[=:>]\s*["']?([^"'\s<,]{6,200})/gi;

export function backupHeader(buffer) {
  const lines = [];
  let offset = 0;
  const bytes = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || "");
  while (offset < bytes.length && lines.length < 9) {
    const nl = bytes.indexOf(0x0a, offset);
    if (nl < 0) break;
    lines.push(bytes.subarray(offset, nl).toString("utf8"));
    offset = nl + 1;
    if (lines.length === 4 && lines[3] === "none") break;
    if (lines.length === 1 && lines[0] !== "ANDROID BACKUP") break;
  }
  return {
    size: bytes.length,
    magic: lines[0] || null,
    version: lines[1] || null,
    compressed: lines[2] === "1",
    encryption: lines[3] || null,
    encrypted: Boolean(lines[3] && lines[3] !== "none"),
    payloadOffset: lines[0] === "ANDROID BACKUP" ? offset : 0,
    payloadBytes: lines[0] === "ANDROID BACKUP" ? Math.max(0, bytes.length - offset) : 0,
  };
}

function readTarMembers(buffer) {
  const members = [];
  let offset = 0;
  let pendingName = "";
  while (offset + 512 <= buffer.length && members.length < 400) {
    const header = buffer.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const name = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const prefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const sizeText = header.subarray(124, 136).toString("utf8").replace(/\0.*$/, "").trim();
    const size = Number.parseInt(sizeText || "0", 8);
    const type = String.fromCharCode(header[156] || 48);
    offset += 512;
    const safeSize = Number.isFinite(size) && size > 0 ? size : 0;
    const dataEnd = Math.min(buffer.length, offset + safeSize);
    const data = buffer.subarray(offset, dataEnd);
    const padded = safeSize + ((512 - (safeSize % 512)) % 512);
    offset += padded;
    const full = pendingName || (prefix ? `${prefix.replace(/\/$/, "")}/${name}` : name);
    pendingName = "";
    if (type === "L" || type === "K") {
      pendingName = data.toString("utf8").replace(/\0.*$/, "");
      continue;
    }
    if ((type === "0" || type === "\0") && full && safeSize >= 0) {
      members.push({ name: full, size: safeSize, data });
    }
  }
  return members;
}

function collectSecrets(body, name, sensitive) {
  SECRET_RE.lastIndex = 0;
  let match;
  while ((match = SECRET_RE.exec(body)) && sensitive.length < 20) {
    const value = match[2];
    if (!value || value.length < 6) continue;
    sensitive.push({
      source: "android-backup",
      kind: "backup-secret",
      label: `${match[1]} in ${name}`.slice(0, 180),
      value,
      metadata: { file: name },
    });
  }
}

export function summarizeBackupBuffer(buffer) {
  const bytes = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || "");
  const header = backupHeader(bytes);
  if (header.magic !== "ANDROID BACKUP") {
    return { ok: false, header, files: [], text: "", sensitive: [], reason: "The file is not an Android backup archive." };
  }
  if (header.encrypted) {
    return {
      ok: false,
      header,
      files: [],
      text: "",
      sensitive: [],
      reason: "The backup archive is encrypted with a device backup password, so its files could not be read.",
    };
  }
  const unfinished = `adb backup produced a ${header.size}-byte archive with only ${header.payloadBytes} bytes of payload; it contains no application data (the on-device confirmation was not completed before adb exited).`;
  if (header.payloadBytes < 64) {
    return { ok: false, header, files: [], text: "", sensitive: [], reason: unfinished };
  }
  let payload = bytes.subarray(header.payloadOffset);
  if (header.compressed) {
    try {
      payload = zlib.inflateSync(payload);
    } catch (error) {
      return {
        ok: false,
        header,
        files: [],
        text: "",
        sensitive: [],
        reason: header.payloadBytes < 4096
          ? unfinished
          : `The backup payload could not be inflated: ${String(error?.message || error)}`,
      };
    }
  }
  const members = readTarMembers(payload);
  if (!members.some((member) => member.size > 0)) {
    return { ok: false, header, files: [], text: "", sensitive: [], reason: unfinished };
  }
  const files = members.filter((item) => item.size > 0).slice(0, 80).map((item) => ({ name: item.name, size: item.size }));
  const excerpts = [];
  const sensitive = [];
  let budget = 8000;
  for (const member of members) {
    if (budget <= 0) break;
    if (!TEXT_PATH.test(member.name) && !/\/sp\//.test(member.name)) continue;
    if (!member.size || member.size > 48000) continue;
    const body = member.data.toString("utf8").replace(/\u0000/g, "");
    if (!body.trim()) continue;
    const clip = body.slice(0, Math.min(1500, budget));
    excerpts.push(`--- ${member.name}\n${clip}`);
    budget -= clip.length;
    collectSecrets(body, member.name, sensitive);
  }
  const listing = files.map((file) => `${file.name} (${file.size} bytes)`).join("\n");
  const text = [
    `backup archive: ${header.size} bytes, ${files.length} file${files.length === 1 ? "" : "s"}`,
    listing,
    excerpts.join("\n"),
  ].filter(Boolean).join("\n").slice(0, 14000);
  return { ok: true, header, files, text, sensitive, reason: null };
}

export function summarizeBackupFile(file) {
  const stat = fs.statSync(file);
  if (stat.size > 80 * 1024 * 1024) {
    return {
      ok: true,
      header: { size: stat.size, payloadBytes: stat.size, encrypted: false },
      files: [],
      text: `backup archive: ${stat.size} bytes (too large to unpack inline)`,
      sensitive: [],
      reason: null,
    };
  }
  return summarizeBackupBuffer(fs.readFileSync(file));
}
