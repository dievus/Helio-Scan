// The full findings schema is ~64 KB with descriptions and examples. That is
// roughly 16k tokens on its own, which leaves no room in a 16k-context local
// model. The prompt only needs the shape: field names, types, required keys,
// enums, and bounds. Validation still uses the full schema.
const PROMPT_SCHEMA_KEYS = new Set([
  "$ref",
  "type",
  "properties",
  "required",
  "items",
  "enum",
  "const",
  "additionalProperties",
  "oneOf",
  "anyOf",
  "allOf",
  "minimum",
  "maximum",
  "minLength",
  "maxLength",
  "minItems",
  "maxItems",
  "uniqueItems",
  "pattern",
  "format",
  "$defs",
  "definitions",
]);

function compactValue(value) {
  if (Array.isArray(value)) return value.map(compactValue);
  if (!value || typeof value !== "object") return value;
  const out = {};
  for (const [key, child] of Object.entries(value)) {
    if (!PROMPT_SCHEMA_KEYS.has(key)) continue;
    if (key === "properties" || key === "$defs" || key === "definitions") {
      out[key] = {};
      for (const [name, schema] of Object.entries(child || {})) {
        out[key][name] = compactValue(schema);
      }
      continue;
    }
    out[key] = compactValue(child);
  }
  return out;
}

export function compactJsonSchema(schema) {
  return compactValue(schema);
}

// Shape-only schema for local / small-context models. The stripped full schema
// is still ~18 KB (~4.6k tokens), which crowds out APK facts and source on a
// 16k context window. Validation still uses the real findings.schema.json.
export const MINIMAL_FINDINGS_PROMPT_SCHEMA = {
  type: "object",
  required: ["findings"],
  properties: {
    findings: {
      type: "array",
      items: {
        type: "object",
        required: ["title", "severity", "impact", "evidence", "recommendation", "owner", "verification"],
        properties: {
          id: { type: "string" },
          title: { type: "string" },
          severity: { type: "string", enum: ["critical", "high", "medium", "low", "informational"] },
          category: { type: "string" },
          impact: { type: "string" },
          recommendation: { type: "string" },
          effort: { type: "string", enum: ["S", "M", "L"] },
          owner: { type: "string" },
          verification: { type: "string" },
          confidence: { type: "string", enum: ["high", "medium", "low"] },
          status: { type: "string", enum: ["confirmed", "needs_validation"] },
          evidence: {
            type: "array",
            items: {
              type: "object",
              required: ["path", "line_start"],
              properties: {
                path: { type: "string" },
                line_start: { type: "integer" },
                line_end: { type: "integer" },
                excerpt: { type: "string" },
              },
            },
          },
        },
      },
    },
    strengths: { type: "array", items: { type: "string" } },
    residual_risks: { type: "array", items: { type: "string" } },
    limitations: { type: "array", items: { type: "string" } },
  },
};

export function promptSchema(schema, compact = false) {
  if (!compact) return schema;
  // Prefer the tiny findings shape for local models. Callers that need the
  // stripped full document can pass compact:"shape".
  if (compact === "shape") return compactJsonSchema(schema);
  return MINIMAL_FINDINGS_PROMPT_SCHEMA;
}
