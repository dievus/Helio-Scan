import net from "node:net";

// Hosts that only exist inside a container/Compose network or the local
// machine. Dynamic verification may target the configured app origin, but not
// arbitrary internal services.
const INTERNAL_HOSTS = new Set([
  "localhost",
  "api",
  "web",
  "worker",
  "postgres",
  "android-runner",
  "browser-runner",
  "host.docker.internal",
  "gateway.docker.internal",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

const INTERNAL_SUFFIXES = [".localhost", ".local", ".internal", ".docker", ".svc", ".cluster.local"];

export function isPrivateIp(host) {
  const value = String(host || "").replace(/^\[|\]$/g, "").toLowerCase();
  const family = net.isIP(value);
  if (family === 4) {
    const [a, b] = value.split(".").map(Number);
    return a === 0
      || a === 10
      || a === 127
      || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168)
      || (a === 100 && b >= 64 && b <= 127);
  }
  if (family === 6) {
    if (value === "::1" || value === "::") return true;
    if (/^f[cd][0-9a-f]{2}:/i.test(value)) return true;
    if (/^fe[89ab][0-9a-f]:/i.test(value)) return true;
    const mapped = value.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mapped) return isPrivateIp(mapped[1]);
    return false;
  }
  return false;
}

export function isInternalHost(host) {
  const value = String(host || "").replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
  if (!value) return true;
  if (isPrivateIp(value)) return true;
  if (INTERNAL_HOSTS.has(value)) return true;
  if (INTERNAL_SUFFIXES.some((suffix) => value.endsWith(suffix))) return true;
  return false;
}
