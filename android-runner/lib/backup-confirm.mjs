// The backup confirmation screen repeats "Back up my data" on the title.
// Tapping the first match presses the title and leaves the allow button alone.

function nodeBounds(node) {
  const bounds = String(node || "").match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
  if (!bounds) return null;
  const x1 = Number(bounds[1]);
  const y1 = Number(bounds[2]);
  const x2 = Number(bounds[3]);
  const y2 = Number(bounds[4]);
  if (![x1, y1, x2, y2].every((value) => Number.isFinite(value))) return null;
  if (x2 - x1 < 8 || y2 - y1 < 8) return null;
  return {
    x: Math.round((x1 + x2) / 2),
    y: Math.round((y1 + y2) / 2),
  };
}

function nodesOf(xml) {
  return String(xml || "").split("<node ").slice(1).filter((node) => !/enabled="false"/.test(node));
}

export function backupConfirmationButton(xml) {
  const candidates = [];
  for (const node of nodesOf(xml)) {
    const allow = /button_allow/i.test(node)
      || (/back\s*up\s*my\s*data/i.test(node) && /android\.widget\.Button|clickable="true"/i.test(node));
    if (!allow) continue;
    const point = nodeBounds(node);
    if (!point) continue;
    candidates.push({ ...point, score: /button_allow/i.test(node) ? 2 : 1 });
  }
  candidates.sort((left, right) => right.score - left.score || right.y - left.y);
  return candidates[0] ? { x: candidates[0].x, y: candidates[0].y } : null;
}

export function backupCancelButton(xml) {
  for (const node of nodesOf(xml)) {
    const cancel = /button_deny/i.test(node)
      || ((/do\s*not\s*back\s*up/i.test(node) || /text="cancel"/i.test(node)) && /android\.widget\.Button|clickable="true"/i.test(node));
    if (!cancel) continue;
    const point = nodeBounds(node);
    if (point) return point;
  }
  return null;
}

export function backupPasswordField(xml) {
  const text = String(xml || "");
  for (const node of nodesOf(text)) {
    // The backup screen always includes an optional "encrypt this backup"
    // password field (enc_password). It must not block toggling the allow
    // button. Only an existing/current backup password field is required.
    if (/resource-id="[^"]*[:\/]password"/i.test(node)) return true;
    if (/password="true"/i.test(node) && !/enc_password/i.test(node) && /current|existing/i.test(node)) return true;
  }
  return /(?:enter|type) the current (?:backup )?password|current backup password/i.test(text);
}
