import crypto from "node:crypto";

// Sealing half of the API's envelope encryption. The runner receives only a
// per-review public key; captured credentials leave this process encrypted.
const ENVELOPE_PREFIX = "helioscan-env-v1:";

export function sealEnvelopeString(publicKeyPem, value) {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const plain = Buffer.from(typeof value === "string" ? value : JSON.stringify(value), "utf8");
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  const wrappedKey = crypto.publicEncrypt(
    { key: String(publicKeyPem || ""), padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    key,
  );
  const envelope = {
    v: 1,
    alg: "RSA-OAEP-256+A256GCM",
    key: wrappedKey.toString("base64"),
    iv: iv.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    tag: tag.toString("base64"),
  };
  return `${ENVELOPE_PREFIX}${Buffer.from(JSON.stringify(envelope), "utf8").toString("base64url")}`;
}

export function isEnvelopeString(value) {
  return typeof value === "string" && value.startsWith(ENVELOPE_PREFIX);
}
