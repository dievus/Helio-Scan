import { isLowValueVaultEntry } from "../secrets/junk.js";
import { tokenMetadata } from "./token-context.js";

const SENSITIVE_KEY = /^(?:username|user|login|email|pin|password|passwd|pwd|passcode|token|secret|api[_-]?key|apikey|credential|session|cookie|auth)$|(?:^|[-_])(?:token|secret|key|password|passwd|pwd|passcode|credential|auth|cookie)(?:[-_]|$)/i;
const CAMEL_SENSITIVE_KEY = /[a-z0-9](?:token|secret|credential|cookie)$|(?:api|secret|private|app|client|auth|jwt|signing|encryption)key$|[a-z0-9]password$/i;

function isSensitiveKey(key) {
  const value = String(key || "");
  return SENSITIVE_KEY.test(value) || CAMEL_SENSITIVE_KEY.test(value);
}

const MAX_VAULT_VALUE_LENGTH = 4096;
const PLACEHOLDER_RE = /\[(?:REDACTED|VAULT)[^\]]*\]|<redacted>/i;
const FLAG_RE = /\b(?:flag|ctf|htb|thm|picoctf)\{[^}\r\n]{1,200}\}/gi;

function cleanValue(value) {
  return String(value || "").replace(/^["']|["']$/g, "").trim();
}

export function extractAndroidScanSecrets(modules = [], logs = []) {
  const entries = [];
  const seen = new Set();
  const add = (entry) => {
    const token = tokenMetadata(entry.value);
    if (token) {
      entry.kind = "jwt";
      entry.metadata = { ...(entry.metadata || {}), ...token };
    } else if (/password|passwd|pwd/i.test(String(entry.kind || ""))) {
      entry.metadata = { ...(entry.metadata || {}), credential_type: "password" };
    }
    const key = `${entry.kind}:${entry.value}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push(entry);
  };
  const addValue = (key, rawValue, line, meta) => {
    const value = cleanValue(rawValue);
    if (!isSensitiveKey(key)) return;
    if (!value || value.length > MAX_VAULT_VALUE_LENGTH) return;
    if (isLowValueVaultEntry(value, {
      kind: key.toLowerCase(),
      label: `${meta.label || "Android scan"} — ${key}`,
      source: meta.source,
      module: meta.module,
      path: meta.path,
    })) return;
    if (/^(null|none|true|false|<redacted>|—|-)$/i.test(value)) return;
    if (PLACEHOLDER_RE.test(value)) return;
    add({
      source: meta.source || "android-scan",
      kind: key.toLowerCase(),
      label: `${meta.label || "Android scan"} — ${key}`,
      value,
      fingerprint: `${key.toLowerCase()}:${value}`,
      metadata: {
        module: meta.module || null,
        command: meta.command || null,
        path: meta.path || null,
        line: String(line || "").trim().slice(0, 300),
      },
    });
  };
  const scan = (text, meta) => {
    const source = String(text || "");
    // The storage modules separate files with `--- /path` headers. Scan each
    // section so every captured token keeps the file path that contained it.
    const sections = [];
    let currentPath = null;
    let buffer = [];
    const flush = () => {
      if (buffer.length || currentPath) sections.push({ path: currentPath, text: buffer.join("\n") });
      buffer = [];
    };
    for (const line of source.split(/\r?\n/)) {
      const header = line.match(/^---\s+(.+?)\s*$/);
      if (header) {
        flush();
        currentPath = header[1];
        continue;
      }
      buffer.push(line);
    }
    flush();
    if (!sections.length) sections.push({ path: null, text: "" });
    for (const section of sections) {
      const sectionMeta = { ...meta, path: section.path || null };
      // Captured challenge flags and similar marker values are credentials for
      // the purposes of the vault: they are proof that the app's data was read.
      for (const line of section.text.split(/\r?\n/)) {
        for (const match of line.matchAll(FLAG_RE)) {
          const value = match[0];
          add({
            source: sectionMeta.source || "android-scan",
            kind: "flag",
            label: `${sectionMeta.label || "Android scan"} — captured flag`,
            value,
            fingerprint: `flag:${value}`,
            metadata: {
              module: sectionMeta.module || null,
              command: sectionMeta.command || null,
              path: sectionMeta.path,
              line: String(line || "").slice(0, 300),
            },
          });
          if (entries.length >= 50) return;
        }
      }
      // XML shared preferences / resource files.
      for (const match of section.text.matchAll(/<string\s+name=["']([^"']+)["'][^>]*>([^<]+)<\/string>/gi)) {
        addValue(match[1], match[2], match[0], sectionMeta);
        if (entries.length >= 50) return;
      }
      // JSON objects and arrays.
      for (const match of section.text.matchAll(/"([A-Za-z_][A-Za-z0-9_-]*)"\s*:\s*"([^"]+)"/g)) {
        addValue(match[1], match[2], match[0], sectionMeta);
        if (entries.length >= 50) return;
      }
      // Plain key=value / key: value lines.
      for (const line of section.text.split(/\r?\n/)) {
        if (!/username|user|login|email|pin|password|passwd|pwd|token|secret|api[_-]?key|credential|session|cookie|auth/i.test(line)) continue;
        for (const match of line.matchAll(/([A-Za-z_][A-Za-z0-9_-]*)\s*[=:]\s*([^\s,;]+)/g)) {
          addValue(match[1], match[2], line, sectionMeta);
          if (entries.length >= 50) return;
        }
      }
    }
  };
  for (const module of Array.isArray(modules) ? modules : []) {
    for (const command of Array.isArray(module?.commands) ? module.commands : []) {
      const data = command?.data;
      if (data && Array.isArray(data.rows) && data.rows.length) {
        for (const [rowIndex, row] of data.rows.entries()) {
          for (const [column, rawValue] of Object.entries(row || {})) {
            const value = cleanValue(rawValue);
            if (!isSensitiveKey(column)) continue;
            if (!value || value.length > MAX_VAULT_VALUE_LENGTH) continue;
            if (isLowValueVaultEntry(value, {
              kind: "database",
              label: `${module.label || module.id} — ${data.database || data.authority || "provider"} ${data.table}.${column}`,
              source: "android-injection",
              module: module.id,
            })) continue;
            if (/^(null|none|true|false|<redacted>|—|-)$/i.test(value)) continue;
            if (PLACEHOLDER_RE.test(value)) continue;
            add({
              source: "android-injection",
              kind: "database",
              label: `${module.label || module.id} — ${data.database || data.authority || "provider"} ${data.table}.${column}`,
              value,
              fingerprint: `database:${data.database || data.authority || "provider"}:${data.table}:${column}:${value}`,
              metadata: {
                module: module.id || null,
                table: data.table || null,
                column,
                authority: data.authority || null,
                database: data.database || null,
                provider_uri: data.provider_uri || null,
                row: rowIndex,
                command: data.command || null,
              },
            });
            if (entries.length >= 100) break;
          }
          if (entries.length >= 100) break;
        }
        continue;
      }
      scan(`${command.stdout || ""}\n${command.stderr || ""}`, {
        source: "android-scan",
        label: module.label || module.id,
        module: module.id,
        command: (command.argv || []).join(" ").slice(0, 300),
      });
    }
    for (const observation of Array.isArray(module?.observations) ? module.observations : []) {
      const observationKey = String(observation?.key || "");
      // Shared-preferences hooks do not set the generic `sensitive` flag, but
      // their key/value pair is a real credential when the key is sensitive.
      const keyedCredential = observation?.type === "java.sharedPreferences" && isSensitiveKey(observationKey);
      if (!observation?.sensitive && !keyedCredential) continue;
      // A log line that merely mentions "session" is not a secret, and the
      // whole message must never become the vault value. Require the hook to
      // provide an actual credential value; a sensitive key name with no value
      // (for example an AsyncStorage key dump) is a key, not a secret.
      const value = cleanValue(observation.value);
      if (!value || value.length > MAX_VAULT_VALUE_LENGTH) continue;
      if (isLowValueVaultEntry(value, {
        kind: observation.key ? String(observation.key).toLowerCase() : "runtime-observation",
        label: `${module.label || module.id} — ${observation.key || "sensitive runtime observation"}`,
        source: "android-scan",
        module: module.id,
      })) continue;
      if (/^(null|none|true|false|<redacted>|—|-)$/i.test(value)) continue;
      if (PLACEHOLDER_RE.test(value)) continue;
      const kind = observation.key ? String(observation.key).toLowerCase() : "runtime-observation";
      add({
        source: "android-scan",
        kind,
        label: `${module.label || module.id} — ${observation.key || "sensitive runtime observation"}`,
        value,
        fingerprint: `${kind}:${value}`,
        metadata: { module: module.id, type: observation.type || null },
      });
    }
  }
  for (const module of Array.isArray(modules) ? modules : []) {
    for (const entry of Array.isArray(module?.sensitive) ? module.sensitive : []) {
      const value = cleanValue(entry?.value);
      if (!value || value.length > MAX_VAULT_VALUE_LENGTH) continue;
      if (isLowValueVaultEntry(value, {
        kind: String(entry.kind || "runtime-secret").toLowerCase(),
        label: entry.label || `${module.label || module.id} — sensitive runtime value`,
        source: entry.source || "android-scan",
        module: module.id,
      })) continue;
      if (PLACEHOLDER_RE.test(value)) continue;
      const kind = String(entry.kind || "runtime-secret").toLowerCase();
      add({
        source: entry.source || "android-scan",
        kind,
        label: entry.label || `${module.label || module.id} — sensitive runtime value`,
        value,
        fingerprint: entry.fingerprint || `${kind}:${value}`,
        metadata: entry.metadata && typeof entry.metadata === "object" ? entry.metadata : { module: module.id },
      });
    }
  }
  // The stored review logs are already scrubbed by the secret firewall, so
  // scanning them only produces placeholder Vault entries.
  return entries;
}
