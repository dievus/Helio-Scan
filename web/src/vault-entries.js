// Vault table helpers: the Vault SEC marker is its own identity, sorted
// numerically (SEC-01, SEC-02, … SEC-21) instead of by insertion time.

function secMatch(entry) {
  const sources = [
    entry?.metadata?.placeholder,
    entry?.metadata?.vault_sec,
    entry?.placeholder,
  ];
  for (const source of sources) {
    const match = String(source || "").match(/\bSEC-(\d+)\b/i);
    if (match) return match;
  }
  return null;
}

export function vaultSecNumber(entry) {
  const match = secMatch(entry);
  return match ? Number(match[1]) : Number.POSITIVE_INFINITY;
}

export function vaultSecCode(entry) {
  const match = secMatch(entry);
  if (!match) return "";
  return `SEC-${match[1].padStart(2, "0")}`;
}

export function vaultAccount(entry) {
  const meta = entry?.metadata || {};
  const token = meta.token || {};
  const candidates = [
    meta.account,
    token.account,
    meta.username,
    meta.user,
    meta.email,
    token.email,
    token.username,
  ];
  for (const candidate of candidates) {
    const text = String(candidate ?? "").trim();
    if (text) return text;
  }
  return "";
}

export function sortVaultEntriesBySec(entries = []) {
  return [...(Array.isArray(entries) ? entries : [])].sort((left, right) => {
    const leftNumber = vaultSecNumber(left);
    const rightNumber = vaultSecNumber(right);
    if (leftNumber !== rightNumber) return leftNumber - rightNumber;
    const leftTime = Date.parse(left?.created_at || "") || 0;
    const rightTime = Date.parse(right?.created_at || "") || 0;
    if (leftTime !== rightTime) return rightTime - leftTime;
    return String(left?.id || "").localeCompare(String(right?.id || ""));
  });
}
