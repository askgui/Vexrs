const MASK = "[REDACTED]";
const MAX_DEPTH = 8;

/**
 * Cópia profunda de `value` com os campos sensíveis mascarados (spec §9.2, `redactingLogger`).
 * Comparação de nomes sem diferenciar maiúsculas. Limita a profundidade para evitar ciclos.
 */
export function redact(value: unknown, fields: readonly string[], depth = 0): unknown {
  if (depth > MAX_DEPTH) return "[MAX_DEPTH]";
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => redact(v, fields, depth + 1));

  const sensitive = new Set(fields.map((f) => f.toLowerCase()));
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    out[key] = sensitive.has(key.toLowerCase()) ? MASK : redact(v, fields, depth + 1);
  }
  return out;
}
