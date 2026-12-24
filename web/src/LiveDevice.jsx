import { useEffect, useRef } from "react";

const MAGIC = "S264";
const STREAM_HEADER_SIZE = 16;
const FRAME_HEADER_SIZE = 16;

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

class ByteReader {
  constructor() {
    this.buffer = new Uint8Array(0);
  }

  push(chunk) {
    this.buffer = this.buffer.length ? concatBytes(this.buffer, chunk) : chunk;
  }

  get size() {
    return this.buffer.length;
  }

  peek(size) {
    return this.buffer.length >= size ? this.buffer.subarray(0, size) : null;
  }

  take(size) {
    if (this.buffer.length < size) return null;
    const out = this.buffer.slice(0, size);
    this.buffer = this.buffer.subarray(size);
    return out;
  }
}

function codecFromAnnexB(data) {
  for (let index = 0; index + 7 < data.length; index += 1) {
    if (data[index] !== 0 || data[index + 1] !== 0 || data[index + 2] !== 1) continue;
    const nalType = data[index + 3] & 0x1f;
    if (nalType !== 7) continue;
    const profile = data[index + 4].toString(16).padStart(2, "0");
    const compatibility = data[index + 5].toString(16).padStart(2, "0");
    const level = data[index + 6].toString(16).padStart(2, "0");
    return `avc1.${profile}${compatibility}${level}`;
  }
  return "avc1.42E01E";
}

function readU32(bytes, offset) {
  return ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0;
}

function readU64(bytes, offset) {
  let value = 0n;
  for (let index = 0; index < 8; index += 1) {
    value = (value << 8n) | BigInt(bytes[offset + index]);
  }
  return value;
}

export function LiveDeviceCanvas({
  reviewId,
  mode = "emulator",
  canvasRef,
  onReady,
  onError,
  className = "device-screen",
  ...canvasProps
}) {
  const readyRef = useRef(onReady);
  const errorRef = useRef(onError);
  readyRef.current = onReady;
  errorRef.current = onError;

  useEffect(() => {
    if (!reviewId || typeof VideoDecoder === "undefined") {
      errorRef.current?.("This browser does not support H.264 live view. Using snapshots.");
      return undefined;
    }
    const controller = new AbortController();
    let cancelled = false;
    let decoder = null;
    let reader = null;
    let codec = null;
    let configPacket = null;
    let configured = false;
    let gotFrame = false;
    let lastTimestamp = -1;
    let context = null;
    const startupTimer = setTimeout(() => {
      if (!gotFrame) fail("Live view did not start in time. Using snapshots.");
    }, 15000);

    const fail = (message) => {
      if (cancelled) return;
      cancelled = true;
      controller.abort();
      try { reader?.cancel(); } catch { /* ignore */ }
      try { decoder?.close(); } catch { /* ignore */ }
      errorRef.current?.(message || "Live view unavailable. Using snapshots.");
    };

    const renderFrame = (frame) => {
      const canvas = canvasRef?.current;
      if (canvas) {
        if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
          canvas.width = frame.displayWidth;
          canvas.height = frame.displayHeight;
          context = canvas.getContext("2d", { alpha: false, desynchronized: true });
        }
        if (!context) context = canvas.getContext("2d", { alpha: false, desynchronized: true });
        if (context) context.drawImage(frame, 0, 0, canvas.width, canvas.height);
      }
      frame.close();
      if (!gotFrame) {
        gotFrame = true;
        clearTimeout(startupTimer);
        readyRef.current?.();
      }
    };

    const configureDecoder = async (config) => {
      const nextCodec = codecFromAnnexB(config);
      if (configured && nextCodec === codec) return;
      try { decoder?.close(); } catch { /* ignore */ }
      decoder = new VideoDecoder({ output: renderFrame, error: () => fail("The H.264 decoder stopped. Using snapshots.") });
      const options = {
        codec: nextCodec,
        avc: { format: "annexb" },
        optimizeForLatency: true,
      };
      const support = await VideoDecoder.isConfigSupported(options).catch(() => null);
      if (!support?.supported) {
        fail("This browser cannot decode the emulator's H.264 stream. Using snapshots.");
        return;
      }
      decoder.configure(options);
      codec = nextCodec;
      configured = true;
    };

    const processOnce = async () => {
      const response = await fetch(
        `/api/reviews/${encodeURIComponent(reviewId)}/device/live?mode=${encodeURIComponent(mode)}`,
        { credentials: "same-origin", cache: "no-store", signal: controller.signal },
      );
      if (!response.ok) {
        let message = `Live view failed (${response.status}).`;
        try { message = JSON.parse(await response.text()).error || message; } catch { /* ignore */ }
        throw new Error(message);
      }
      if (!response.body) throw new Error("The live view returned no video stream.");
      reader = response.body.getReader();
      const stream = new ByteReader();
      let header = null;
      while (!cancelled) {
        const { value, done } = await reader.read();
        if (done) break;
        stream.push(value);
        if (!header) {
          const bytes = stream.take(STREAM_HEADER_SIZE);
          if (!bytes) continue;
          if (String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]) !== MAGIC) {
            throw new Error("The live view returned an invalid stream header.");
          }
          header = {
            width: readU32(bytes, 8),
            height: readU32(bytes, 12),
          };
          const canvas = canvasRef?.current;
          if (canvas && header.width && header.height) {
            canvas.width = header.width;
            canvas.height = header.height;
            context = canvas.getContext("2d", { alpha: false, desynchronized: true });
          }
        }
        while (!cancelled) {
          const frameHeader = stream.peek(FRAME_HEADER_SIZE);
          if (!frameHeader) break;
          const flags = frameHeader[0];
          const pts = readU64(frameHeader, 4);
          const size = readU32(frameHeader, 12);
          if (stream.size < FRAME_HEADER_SIZE + size) break;
          stream.take(FRAME_HEADER_SIZE);
          const payload = stream.take(size);
          if (flags & 0x1) {
            configPacket = payload;
            if (!configured) await configureDecoder(configPacket);
            continue;
          }
          if (!configured) continue;
          const key = Boolean(flags & 0x2);
          const data = key && configPacket ? concatBytes(configPacket, payload) : payload;
          let timestamp = Number(pts);
          if (!Number.isFinite(timestamp) || timestamp <= lastTimestamp) timestamp = lastTimestamp + 33333;
          lastTimestamp = timestamp;
          decoder.decode(new EncodedVideoChunk({
            type: key ? "key" : "delta",
            timestamp,
            duration: 33333,
            data,
          }));
        }
      }
      if (!cancelled && !gotFrame) throw new Error("The live view ended before the first frame.");
    };

    const runWithRetry = async () => {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        if (cancelled) return;
        try {
          await processOnce();
          return;
        } catch (error) {
          if (cancelled) return;
          if (gotFrame || attempt === 2) {
            fail(error?.message);
            return;
          }
          try { reader?.cancel(); } catch { /* ignore */ }
          try { decoder?.close(); } catch { /* ignore */ }
          reader = null;
          decoder = null;
          configured = false;
          configPacket = null;
          codec = null;
          lastTimestamp = -1;
          await new Promise((resolve) => setTimeout(resolve, 1500));
        }
      }
    };

    runWithRetry();
    return () => {
      cancelled = true;
      clearTimeout(startupTimer);
      controller.abort();
      try { reader?.cancel(); } catch { /* ignore */ }
      try { decoder?.close(); } catch { /* ignore */ }
    };
  }, [reviewId, mode, canvasRef]);

  return <canvas ref={canvasRef} className={className} {...canvasProps} />;
}
