import fs from "node:fs";
import path from "node:path";

/**
 * Decode the XML resources that determine backup, FileProvider, network
 * security, and USB-filter behavior. The APK facts already contain numeric
 * resource references such as @7F110000; without this decoder those claims
 * cannot be resolved from the UI or the report.
 */

function readXml(file) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

function parseBackup(xml = "") {
  const includes = [];
  const excludes = [];
  for (const match of String(xml).matchAll(/<(include|exclude)\b[^>]*\bdomain="([^"]*)"[^>]*\bpath="([^"]*)"[^>]*\/?>/gi)) {
    const entry = { kind: match[1].toLowerCase(), domain: match[2], path: match[3] };
    if (entry.kind === "include") includes.push(entry);
    else excludes.push(entry);
  }
  return { includes, excludes };
}

function parsePaths(xml = "") {
  const rows = [];
  for (const match of String(xml).matchAll(/<(files-path|external-path|cache-path|external-files-path|external-cache-path|root-path|external-media-path)\b[^>]*\bname="([^"]*)"[^>]*\bpath="([^"]*)"[^>]*\/?>/gi)) {
    rows.push({ kind: match[1], name: match[2], path: match[3] });
  }
  return rows;
}

function parseNetworkSecurity(xml = "") {
  const text = String(xml || "");
  const domains = [];
  for (const match of text.matchAll(/<domain[^>]*>([^<]+)<\/domain>/gi)) domains.push(match[1].trim());
  const cleartext = [];
  // AndroGoat and many apps set cleartext on <base-config>, not only <domain-config>.
  for (const match of text.matchAll(/<(?:base-config|domain-config)\b[^>]*cleartextTrafficPermitted="(true|false)"[^>]*>/gi)) {
    cleartext.push(match[1] === "true");
  }
  const trustUserCas = /<certificates\b[^>]*\bsrc\s*=\s*["']user["']/i.test(text);
  const trustSystemCas = /<certificates\b[^>]*\bsrc\s*=\s*["']system["']/i.test(text);
  return {
    domains,
    cleartext_permitted: cleartext.includes(true),
    cleartext_base_config: /<base-config\b[^>]*cleartextTrafficPermitted\s*=\s*["']true["']/i.test(text),
    trusts_user_cas: trustUserCas,
    trusts_system_cas: trustSystemCas,
    has_pin_set: /<pin-set\b/i.test(text),
    has_trust_anchors: /<trust-anchors\b/i.test(text),
  };
}

function parseDeviceFilter(xml = "") {
  const devices = [];
  for (const match of String(xml).matchAll(/<usb-device\b([^>]*)\/?>/gi)) devices.push(match[1].trim());
  return devices;
}

export function readDecodedResources(repo) {
  const xmlDir = path.join(String(repo || ""), "_apktool-resources", "res", "xml");
  if (!repo || !fs.existsSync(xmlDir)) {
    return { available: false, files: [], backup: null, data_extraction: null, file_paths: {}, network_security: null, device_filter: [] };
  }
  let files = [];
  try {
    files = fs.readdirSync(xmlDir).filter((name) => name.endsWith(".xml"));
  } catch {
    files = [];
  }
  const byName = Object.fromEntries(files.map((name) => [name, readXml(path.join(xmlDir, name))]));
  const backupName = files.find((name) => /backup.*rules/i.test(name));
  const extractionName = files.find((name) => /data.*extraction.*rules/i.test(name));
  const networkName = files.find((name) => /network.*security/i.test(name));
  const filePaths = {};
  for (const name of files) {
    if (!/path|file/i.test(name)) continue;
    const rows = parsePaths(byName[name]);
    if (rows.length) filePaths[name] = rows;
  }
  return {
    available: true,
    files,
    backup: backupName ? { file: backupName, ...parseBackup(byName[backupName]) } : null,
    data_extraction: extractionName ? { file: extractionName, ...parseBackup(byName[extractionName]) } : null,
    file_paths: filePaths,
    network_security: networkName ? { file: networkName, ...parseNetworkSecurity(byName[networkName]) } : null,
    device_filter: files.filter((name) => /device.*filter/i.test(name)).flatMap((name) => parseDeviceFilter(byName[name])),
  };
}

export function applyDecodedResources(context, repo) {
  if (!context?.apk) return null;
  const resources = readDecodedResources(repo);
  context.apk.resource_rules = resources;
  context.resource_rules = resources;
  return resources;
}
