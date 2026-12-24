import fs from "node:fs";

const LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

function runningInContainer() {
  const override = String(process.env.DYNAMIC_TARGET_REMAP || "").trim().toLowerCase();
  if (override) return override !== "0" && override !== "false" && override !== "off";
  try {
    return fs.existsSync("/.dockerenv");
  } catch {
    return false;
  }
}

// Inside the API/browser containers, loopback points at the container itself,
// not the host. Remap it to the Compose service or host gateway. Outside a
// container (tests, local dev), keep the target exactly as supplied.
export function internalTarget(target) {
  if (!target?.href || !runningInContainer()) return target;
  let url;
  try {
    url = new URL(target.href);
  } catch {
    return target;
  }
  if (!LOCAL_HOSTS.has(url.hostname.toLowerCase())) return target;

  if (url.port === "8080" || url.port === "") {
    url.hostname = "web";
    url.port = "";
  } else if (url.port === "8081") {
    url.hostname = "web";
    url.port = "81";
  } else if (url.port === "3000") {
    url.hostname = "api";
  } else {
    url.hostname = "host.docker.internal";
  }

  return {
    ...target,
    href: url.href.replace(/\/+$/, ""),
    origin: url.origin,
    basePath: url.pathname.replace(/\/+$/, ""),
  };
}
