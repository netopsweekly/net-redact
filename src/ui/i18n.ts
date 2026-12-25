import en from '../i18n/en.json';
import zhTW from '../i18n/zh-TW.json';

export type Lang = 'en' | 'zh-TW';

const DICTS: Record<Lang, Record<string, string>> = { en, 'zh-TW': zhTW };

let current: Lang = 'en';

export function getLang(): Lang {
  return current;
}

export function setLang(lang: Lang): void {
  current = lang;
  document.documentElement.lang = lang;
}

/** 取得翻譯；{name} 佔位符以 params 取代。語言偏好不持久化（預設英文）。 */
export function t(key: string, params: Record<string, string | number> = {}): string {
  const raw = DICTS[current][key] ?? DICTS.en[key] ?? key;
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? `{${k}}`));
}

/** 套用靜態 DOM 上的 data-i18n / data-i18n-ph。 */
export function applyStatic(root: ParentNode = document): void {
  root.querySelectorAll<HTMLElement>('[data-i18n]').forEach((el) => {
    el.textContent = t(el.dataset.i18n ?? '');
  });
  root.querySelectorAll<HTMLElement>('[data-i18n-ph]').forEach((el) => {
    (el as HTMLInputElement | HTMLTextAreaElement).placeholder = t(el.dataset.i18nPh ?? '');
  });
}
