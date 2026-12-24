export function shellWords(text) {
  const words = [];
  let current = "";
  let quote = null;
  let started = false;
  const input = String(text || "");
  for (let index = 0; index < input.length; index += 1) {
    const character = input[index];
    if (quote === "'") {
      if (character === "'") quote = null;
      else current += character;
      continue;
    }
    if (quote === '"') {
      if (character === '"') quote = null;
      else if (character === "\\" && /["\\$`]/.test(input[index + 1] || "")) current += input[++index];
      else current += character;
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      started = true;
      continue;
    }
    if (character === "\\" && index + 1 < input.length) {
      current += input[++index];
      started = true;
      continue;
    }
    if (/\s/.test(character)) {
      if (started) {
        words.push(current);
        current = "";
        started = false;
      }
      continue;
    }
    current += character;
    started = true;
  }
  if (started) words.push(current);
  return words;
}

export function parseConsoleArgv(value) {
  const text = String(value || "").trim();
  if (!text) return [];
  const withoutAdb = text.replace(/^adb(?:\s+-s\s+\S+)?\s+/i, "");
  const shell = withoutAdb.match(/^shell(?:\s+([\s\S]+))?$/i);
  if (shell) {
    const payload = shell[1]?.trim();
    if (!payload) return ["shell"];
    // Commands copied from the UI wrap the whole remote command as one
    // host-shell word, for example:
    //   adb shell 'content query --uri '\''content://...'\'''
    // Unwrap that word so the device shell does not try to execute the whole
    // quoted command as a single binary name. Unquoted payloads keep their
    // inner quoting intact for `--projection "name,sql FROM ..."`.
    const words = shellWords(payload);
    if (words.length === 1 && (payload.startsWith("'") || payload.startsWith('"'))) {
      return ["shell", words[0]];
    }
    return ["shell", payload];
  }
  return shellWords(withoutAdb);
}
