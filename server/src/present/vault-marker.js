export const VAULT_MARKER_RE = /\[VAULT:SEC-[A-Za-z0-9-]+\]/g;

// Bright yellow background with bold black text. Presentation only: stored
// logs, evidence JSON, and reports keep the canonical [VAULT:SEC-xx] token.
export function highlightVaultMarkersAnsi(value, { tty = Boolean(process.stdout?.isTTY) } = {}) {
  const text = String(value ?? "");
  if (!tty || !text.includes("[VAULT:")) return text;
  return text.replace(VAULT_MARKER_RE, (marker) => `\u001b[1;30;103m${marker}\u001b[0m`);
}

export function highlightVaultMarkersMarkdown(value) {
  const text = String(value ?? "");
  if (!text.includes("[VAULT:")) return text;
  return text.replace(
    VAULT_MARKER_RE,
    (marker) => `<mark class="vault-marker" style="background:#ffe500;color:#111111;font-weight:900;padding:0 4px;border:1px solid #b58900;border-radius:3px">${marker}</mark>`,
  );
}
