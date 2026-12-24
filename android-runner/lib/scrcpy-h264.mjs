export const SCRCPY_CODEC_H264 = 0x68323634; // "h264"
export const STREAM_MAGIC = Buffer.from("S264", "ascii");
export const STREAM_VERSION = 1;
export const STREAM_HEADER_SIZE = 16;
export const FRAME_HEADER_SIZE = 16;

/**
 * Parse the scrcpy video socket:
 *   12-byte codec metadata (codec id, width, height)
 *   then 12-byte frame headers (flags + 62-bit PTS + u32 size) and payloads.
 *
 * The returned flags map to our browser stream: 1 = codec config, 2 = keyframe.
 */
export class ScrcpyH264Parser {
  constructor({ onMetadata, onFrame, maxBuffer = 16 * 1024 * 1024 } = {}) {
    if (typeof onMetadata !== "function" || typeof onFrame !== "function") {
      throw new TypeError("onMetadata and onFrame are required");
    }
    this.onMetadata = onMetadata;
    this.onFrame = onFrame;
    this.maxBuffer = maxBuffer;
    this.buffer = Buffer.alloc(0);
    this.metadataRead = false;
  }

  push(chunk) {
    if (!chunk || !chunk.length) return;
    this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : Buffer.from(chunk);
    if (this.buffer.length > this.maxBuffer) {
      this.buffer = Buffer.alloc(0);
      throw new Error("The scrcpy stream exceeded the maximum frame buffer.");
    }
    if (!this.metadataRead) {
      if (this.buffer.length < 12) return;
      const codec = this.buffer.readUInt32BE(0);
      const width = this.buffer.readUInt32BE(4);
      const height = this.buffer.readUInt32BE(8);
      this.buffer = this.buffer.subarray(12);
      this.metadataRead = true;
      this.onMetadata({ codec, width, height });
    }
    while (this.buffer.length >= 12) {
      const raw = this.buffer.readBigUInt64BE(0);
      const size = this.buffer.readUInt32BE(8);
      if (size > this.maxBuffer) {
        this.buffer = Buffer.alloc(0);
        throw new Error("The scrcpy stream declared an oversized frame.");
      }
      if (this.buffer.length < 12 + size) return;
      const flags = Number(raw >> 62n) & 0x3;
      const pts = raw & ((1n << 62n) - 1n);
      const data = this.buffer.subarray(12, 12 + size);
      this.buffer = this.buffer.subarray(12 + size);
      this.onFrame({
        config: Boolean(flags & 0x2),
        key: Boolean(flags & 0x1),
        pts,
        data,
      });
    }
  }
}

export function streamHeader(width, height) {
  const header = Buffer.alloc(STREAM_HEADER_SIZE);
  STREAM_MAGIC.copy(header, 0);
  header.writeUInt16BE(STREAM_VERSION, 4);
  header.writeUInt16BE(STREAM_HEADER_SIZE, 6);
  header.writeUInt32BE(width >>> 0, 8);
  header.writeUInt32BE(height >>> 0, 12);
  return header;
}

export function frameHeader({ config = false, key = false, pts = 0n, size = 0 } = {}) {
  const header = Buffer.alloc(FRAME_HEADER_SIZE);
  header.writeUInt8((config ? 0x1 : 0) | (key ? 0x2 : 0), 0);
  header.writeBigUInt64BE(BigInt(pts) & ((1n << 62n) - 1n), 4);
  header.writeUInt32BE(size >>> 0, 12);
  return header;
}
