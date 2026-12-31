import { locale } from "@/i18n";

/** Concise bilingual helper for VynIP 2.0 modules without bloating upstream message tables. */
export function tr(zh: string, en: string): string {
  return locale === "en" ? en : zh;
}
