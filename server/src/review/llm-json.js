// Shared extraction for model JSON. Local / reasoning models often wrap the
 // payload in <think>…</think> (or similar) or emit prose around the object.
 // Keep this conservative: strip known wrappers, then parse the outermost object.

const THINK_BLOCKS = [
  /<think\b[^>]*>[\s\S]*?<\/think>/gi,
  /<thinking\b[^>]*>[\s\S]*?<\/thinking>/gi,
  /<reason(?:ing)?\b[^>]*>[\s\S]*?<\/reason(?:ing)?>/gi,
  /◁think▷[\s\S]*?◁\/think▷/gi,
];

export function stripLlmWrappers(text) {
  let value = String(text || "");
  for (const pattern of THINK_BLOCKS) value = value.replace(pattern, "\n");
  return value
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();
}

function tryParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function extractBalancedObject(text) {
  const source = String(text || "");
  const start = source.indexOf("{");
  if (start < 0) return null;
  let depth = 0;
  let inString = false;
  let escape = false;
  for (let index = start; index < source.length; index += 1) {
    const character = source[index];
    if (inString) {
      if (escape) escape = false;
      else if (character === "\\") escape = true;
      else if (character === "\"") inString = false;
      continue;
    }
    if (character === "\"") {
      inString = true;
      continue;
    }
    if (character === "{") depth += 1;
    else if (character === "}") {
      depth -= 1;
      if (depth === 0) return source.slice(start, index + 1);
    }
  }
  return null;
}

export function parseLlmJson(content) {
  const cleaned = stripLlmWrappers(content);
  if (!cleaned) return null;
  const direct = tryParse(cleaned);
  if (direct && typeof direct === "object") return direct;

  const balanced = extractBalancedObject(cleaned);
  if (balanced) {
    const parsed = tryParse(balanced);
    if (parsed && typeof parsed === "object") return parsed;
  }

  // Last-resort slice between the first "{" and last "}" for slightly broken
  // streams that still contain a usable object.
  const first = cleaned.indexOf("{");
  const last = cleaned.lastIndexOf("}");
  if (first >= 0 && last > first) {
    const parsed = tryParse(cleaned.slice(first, last + 1));
    if (parsed && typeof parsed === "object") return parsed;
  }
  return null;
}

export function llmJsonPreview(content, max = 240) {
  const text = stripLlmWrappers(content).replace(/\s+/g, " ").trim();
  if (!text) return "(empty)";
  if (text.length <= max) return text;
  return `${text.slice(0, Math.floor(max / 2))} … ${text.slice(-Math.floor(max / 2))}`;
}
