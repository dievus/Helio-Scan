function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function stepOmitsCredential(step) {
  if (step?.omit_credential === true) return true;
  return /\bwithout\b[^.]{0,160}\b(?:credential|authorization|bearer|token)\b/i.test(`${step?.action || ""} ${step?.expected_evidence || ""}`);
}

function authorizationHeader(value) {
  const text = String(value || "").trim();
  if (!text) return "";
  return /^(?:bearer|basic)\s+/i.test(text) ? text : `Bearer ${text}`;
}

const CREDENTIAL_TEXT = /token|secret|session|auth|bearer|cookie|password|api[_-]?key|credential|\bjwt\b/i;

export function pickVaultCredential(entries, step) {
  const text = `${step?.action || ""} ${step?.consumes || ""} ${step?.target || ""}`.toLowerCase();
  const wantsPassword = /password|pin/.test(text);
  const ranked = [];
  for (const entry of Array.isArray(entries) ? entries : []) {
    const id = String(entry?.id || "").trim();
    if (!id) continue;
    const blob = `${entry.kind || ""} ${entry.label || ""} ${entry.source || ""} ${entry.path || ""} ${entry.metadata?.path || ""} ${entry.metadata?.module || ""} ${entry.metadata?.type || ""}`;
    if (!CREDENTIAL_TEXT.test(blob)) continue;
    if (/password|pin/i.test(blob) && !/token|session|bearer/i.test(blob) && !wantsPassword) continue;
    let score = 1;
    if (/runtime|scan|frida|auth_token/i.test(blob)) score += 5;
    if (/bearer|session|auth.?token|authorization|\bjwt\b/i.test(blob)) score += 4;
    if (/token|credential/i.test(blob)) score += 2;
    ranked.push({ id, score });
  }
  ranked.sort((left, right) => right.score - left.score || left.id.localeCompare(right.id));
  return ranked[0] || null;
}

export async function attackStepCopyText(step, reveal, listVault) {
  const target = String(step?.target || "").trim();
  const action = String(step?.action || "").trim();
  if (/^(?:adb|content|am|dumpsys|pm|run-as|cmd|settings|getprop|logcat|frida|curl)\s+/i.test(action)) return action;
  if (/^(?:adb|content|am|dumpsys|pm|run-as|cmd|settings|getprop|logcat)\s+/i.test(target)) return target;
  const inline = action.match(/`([^`\n]+)`/);
  if (inline && !/^https?:\/\//i.test(target)) return inline[1];
  if (/^https?:\/\//i.test(target) && ["http", "api-replay"].includes(step?.kind)) {
    const method = String(step?.method || "GET").toUpperCase();
    const parts = ["curl", "-sS", "-i"];
    if (method !== "GET") parts.push("-X", method);
    if (!stepOmitsCredential(step)) {
      let id = step?.credential_binding?.id;
      if (!id && typeof listVault === "function") {
        const listed = await listVault();
        const entries = Array.isArray(listed) ? listed : listed?.entries;
        id = pickVaultCredential(entries, step)?.id;
      }
      if (!id) throw new Error("This step has no vault credential to copy.");
      const revealed = typeof reveal === "function" ? await reveal(id) : null;
      const header = authorizationHeader(revealed?.entry?.value || revealed?.value);
      if (!header) throw new Error("The vault credential for this step could not be read.");
      parts.push("-H", shellQuote(`Authorization: ${header}`));
    }
    parts.push(shellQuote(target));
    return parts.join(" ");
  }
  return action || target;
}
