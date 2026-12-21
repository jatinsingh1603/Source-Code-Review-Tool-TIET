/**
 * The dashboard's message catalogue (British English) and its helpers.
 *
 * `t(key, params)` returns the catalogue's sentence with `{name}` placeholders filled; a missing
 * key returns the key itself, so a gap shows on screen and the catalogue test fails on it. Whole
 * sentences live in the catalogue: never build a sentence by joining translated pieces.
 * `plural(key, count)` picks `key.one` or `key.other` with `Intl.PluralRules`; `formatDate` uses
 * `Intl.DateTimeFormat`.
 */
import catalogue from "./en-GB.json";

export const LOCALE = "en-GB";
const MESSAGES: Record<string, string> = catalogue;
const rules = new Intl.PluralRules(LOCALE);

export function t(key: string, params: Record<string, string | number> = {}): string {
  const text = MESSAGES[key];
  if (text === undefined) return key;
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in params ? String(params[name]) : whole));
}

export function plural(key: string, count: number, params: Record<string, string | number> = {}): string {
  const form = rules.select(count);
  const chosen = `${key}.${form}` in MESSAGES ? `${key}.${form}` : `${key}.other`;
  return t(chosen, { count: new Intl.NumberFormat(LOCALE).format(count), ...params });
}

export function formatDate(value: string | Date | null | undefined): string {
  if (!value) return "—";
  const date = typeof value === "string" ? new Date(value) : value;
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", year: "numeric" }).format(date);
}

/** Every key in the catalogue (for the completeness test). */
export const catalogueKeys = (): string[] => Object.keys(MESSAGES);
