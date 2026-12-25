import type { Category, Options, RawSpan } from '../types';

export type RuleFn = (text: string, opts: Options) => RawSpan[];

/**
 * 以 regex 的第 group 個捕獲群組當作要遮蔽的值。regex 必須含 'd' 與 'g' 旗標。
 * unquote：值若被雙引號包住，只遮引號內的內容。
 */
export function groupSpans(
  text: string,
  re: RegExp,
  group: number,
  category: Category,
  unquote = true,
): RawSpan[] {
  const out: RawSpan[] = [];
  for (const m of text.matchAll(re)) {
    const idx = (m as RegExpMatchArray & { indices?: Array<[number, number] | undefined> }).indices?.[group];
    if (!idx) continue;
    let [start, end] = idx;
    if (unquote && end - start >= 2 && text[start] === '"' && text[end - 1] === '"') {
      start += 1;
      end -= 1;
    }
    if (end > start) out.push({ start, end, category });
  }
  return out;
}

export function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
