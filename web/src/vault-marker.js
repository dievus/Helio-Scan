const VAULT_MARKER_RE = /\[VAULT:SEC-[A-Za-z0-9-]+\]/g;

export function splitVaultMarkers(value) {
  const text = String(value ?? "");
  if (!text || !text.includes("[VAULT:")) return [{ text, marker: false }];
  const parts = [];
  let last = 0;
  for (const match of text.matchAll(VAULT_MARKER_RE)) {
    const index = match.index ?? 0;
    if (index > last) parts.push({ text: text.slice(last, index), marker: false });
    parts.push({ text: match[0], marker: true });
    last = index + match[0].length;
  }
  if (last < text.length) parts.push({ text: text.slice(last), marker: false });
  return parts;
}

export function highlightVaultMarkersText(value) {
  // Plain-text/terminal export: bright yellow background, black bold foreground.
  return String(value ?? "").replace(VAULT_MARKER_RE, (match) => `\u001b[1;30;103m${match}\u001b[0m`);
}
