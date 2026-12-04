/** Helpers TypeScript correspondentes a `vexrs.common.v1` (spec §10.2). */

export interface ProtoDecimal {
  value: string;
}

export interface CivilDateValue {
  year: number;
  month: number;
  day: number;
}

const DECIMAL_RE = /^[+-]?\d+(\.\d+)?$/;

export function parseDecimalText(raw: string): string {
  const trimmed = raw.trim();
  if (!DECIMAL_RE.test(trimmed)) {
    throw new Error(`Decimal inválido: ${raw}`);
  }
  return trimmed;
}

export function formatCivilDate(d: CivilDateValue): string {
  const y = String(d.year).padStart(4, "0");
  const m = String(d.month).padStart(2, "0");
  const day = String(d.day).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

export function isValidCivilDate(d: CivilDateValue): boolean {
  if (!Number.isInteger(d.year) || d.year < 1 || d.year > 9999) return false;
  if (!Number.isInteger(d.month) || d.month < 1 || d.month > 12) return false;
  if (!Number.isInteger(d.day) || d.day < 1) return false;
  const maxDay = new Date(Date.UTC(d.year, d.month, 0)).getUTCDate();
  return d.day <= maxDay;
}
