import crypto from "node:crypto";

// Public-key envelope encryption used for trust-boundary transfers of captured
// secrets: the runner/scan container only gets a per-review public key, while
// the API/worker keeps the private key. AES-256-GCM encrypts the payload and
// RSA-OAEP-256 wraps the ephemeral AES key.
export const ENVELOPE_PREFIX = "helioscan-env-v1:";

export function createEnvelopeKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 3072,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKey, privateKey };
}

export function sealEnvelope(publicKeyPem, payload) {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const plain = Buffer.isBuffer(payload)
    ? payload
    : Buffer.from(typeof payload === "string" ? payload : JSON.stringify(payload), "utf8");
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  const wrappedKey = crypto.publicEncrypt(
    {
      key: String(publicKeyPem || ""),
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    key,
  );
  return {
    v: 1,
    alg: "RSA-OAEP-256+A256GCM",
    key: wrappedKey.toString("base64"),
    iv: iv.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    tag: tag.toString("base64"),
  };
}

export function openEnvelope(privateKeyPem, envelope) {
  if (!envelope || typeof envelope !== "object" || Number(envelope.v) !== 1) {
    throw new Error("Unsupported envelope payload.");
  }
  const key = crypto.privateDecrypt(
    {
      key: String(privateKeyPem || ""),
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(String(envelope.key || ""), "base64"),
  );
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(String(envelope.iv || ""), "base64"),
    { authTagLength: 16 },
  );
  decipher.setAuthTag(Buffer.from(String(envelope.tag || ""), "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(String(envelope.ciphertext || ""), "base64")),
    decipher.final(),
  ]);
}

export function sealEnvelopeString(publicKeyPem, value) {
  const payload = typeof value === "string" ? value : JSON.stringify(value);
  return `${ENVELOPE_PREFIX}${Buffer.from(JSON.stringify(sealEnvelope(publicKeyPem, payload)), "utf8").toString("base64url")}`;
}

export function isEnvelopeString(value) {
  return typeof value === "string" && value.startsWith(ENVELOPE_PREFIX);
}

export function openEnvelopeString(privateKeyPem, text) {
  if (!isEnvelopeString(text)) return text;
  const raw = Buffer.from(text.slice(ENVELOPE_PREFIX.length), "base64url").toString("utf8");
  return openEnvelope(privateKeyPem, JSON.parse(raw)).toString("utf8");
}

export function unsealDeep(value, privateKeyPem) {
  if (isEnvelopeString(value)) {
    try {
      return openEnvelopeString(privateKeyPem, value);
    } catch {
      return "[ENCRYPTED:UNAVAILABLE]";
    }
  }
  if (Array.isArray(value)) return value.map((item) => unsealDeep(item, privateKeyPem));
  if (value && typeof value === "object") {
    const output = {};
    for (const [key, item] of Object.entries(value)) output[key] = unsealDeep(item, privateKeyPem);
    return output;
  }
  return value;
}
