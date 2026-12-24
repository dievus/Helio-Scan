import dns from "node:dns/promises";
import net from "node:net";
import { isInternalHost, isPrivateIp } from "./private-host.js";

// Ollama is self-hosted and routinely runs on loopback, a Docker host alias,
// or a private LAN address. Allow those addresses for Ollama in every
// environment, but still reject link-local, metadata, multicast, and
// unspecified addresses.
const BLOCKED_OLLAMA_HOSTS = new Set([
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

export function isBlockedOllamaHost(host) {
  return BLOCKED_OLLAMA_HOSTS.has(String(host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, ""));
}

export function isOllamaAddressAllowed(address) {
  const value = String(address || "").replace(/^\[|\]$/g, "").toLowerCase();
  const family = net.isIP(value);
  if (family === 4) {
    if (value === "100.100.100.200") return false;
    const [a, b] = value.split(".").map(Number);
    if (a === 0 || a >= 224 || (a === 169 && b === 254)) return false;
    return true;
  }
  if (family === 6) {
    if (value === "::") return false;
    if (/^fe[89ab][0-9a-f]:/i.test(value)) return false;
    if (/^ff[0-9a-f]{2}:/i.test(value)) return false;
    if (value === "fd00:ec2::254") return false;
    const mapped = value.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mapped) return isOllamaAddressAllowed(mapped[1]);
    return true;
  }
  return false;
}

// Validate an LLM base URL against both the hostname and every resolved
// address. This closes the gap where an allowlisted-looking name resolves to a
// private, loopback, link-local, or cloud-metadata address.
export async function assertSafeLlmBaseUrl(rawUrl, provider = "") {
  let url;
  try {
    url = new URL(String(rawUrl || "").trim());
  } catch {
    throw Object.assign(new Error("LLM base URL is not a valid URL."), { status: 400 });
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw Object.assign(new Error("LLM base URL must start with http:// or https://."), { status: 400 });
  }
  const host = url.hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  // Ollama is self-hosted. It may be loopback, a Docker host alias, or a
  // private LAN address (for example 127.0.0.1, localhost, or
  // host.docker.internal). Resolve the host and reject only link-local,
  // metadata, multicast, or unspecified addresses.
  if (provider === "ollama") {
    if (isBlockedOllamaHost(host)) {
      throw Object.assign(new Error("Ollama base URL cannot point at a cloud metadata or internal metadata host."), { status: 400 });
    }
    let addresses;
    try {
      addresses = await dns.lookup(host, { all: true, verbatim: true });
    } catch {
      throw Object.assign(new Error("Ollama base URL host could not be resolved."), { status: 400 });
    }
    if (!addresses.length || addresses.some((entry) => !isOllamaAddressAllowed(entry.address))) {
      throw Object.assign(new Error("Ollama base URL resolves to a link-local, metadata, or unsupported address."), { status: 400 });
    }
    return;
  }
  if (isInternalHost(host)) {
    throw Object.assign(new Error("LLM base URL cannot point at a private, loopback, link-local, or internal host for this provider."), { status: 400 });
  }
  let addresses;
  try {
    addresses = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw Object.assign(new Error("LLM base URL host could not be resolved."), { status: 400 });
  }
  if (!addresses.length) {
    throw Object.assign(new Error("LLM base URL host did not resolve to an address."), { status: 400 });
  }
  for (const entry of addresses) {
    if (isPrivateIp(entry.address)) {
      throw Object.assign(new Error("LLM base URL resolves to a private, loopback, link-local, or internal address."), { status: 400 });
    }
  }
}
