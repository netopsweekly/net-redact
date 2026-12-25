import type { MapEntry } from './types';

export interface RestoreResult {
  output: string;
  /** 已還原處數 */
  count: number;
}

// 候選片段：可能構成代號的連續字元（含 Markdown 轉義用的反斜線）。
const RUN = /[A-Za-z0-9_.:\\-]+/g;

const isAlnum = (c: string | undefined) => c !== undefined && /[A-Za-z0-9]/.test(c);
const isDigit = (c: string | undefined) => c !== undefined && c >= '0' && c <= '9';

/**
 * 單次掃描 longest-match 還原：
 * 1. 一次 replace() 掃過全文，取出所有「可能是代號」的候選片段；
 * 2. 片段內每個可起算的位置，依代號長度「由長到短」比對（LAN_A_H10 先於 LAN_A_H1），
 *    並檢查邊界：代號前後不可接英數，IP 類代號前不可是「數字.」、後不可是「.數字」（句尾句點允許）；
 * 3. 還原後的文字不會被再次掃描（不鏈式覆寫），嚴禁逐條 replaceAll。
 * 容忍大小寫變動與 Markdown 轉義底線（LAN\_A\_H1）；只還原對照表內的映射，其餘一律不動。
 * 不使用「把所有代號組成單一巨大交替式 regex」的做法，因為數萬筆代號時 regex 編譯與比對都會失控。
 */
export function restore(text: string, entries: MapEntry[]): RestoreResult {
  const lookup = new Map<string, string>();
  for (const e of entries) {
    const k = e.token.toUpperCase();
    if (!lookup.has(k)) lookup.set(k, e.original);
  }
  if (lookup.size === 0) return { output: text, count: 0 };

  const lengths = [...new Set([...lookup.keys()].map((k) => k.length))].sort((a, b) => b - a);
  const starts = new Set([...lookup.keys()].map((k) => k.slice(0, 2)));
  let count = 0;

  const output = text.replace(RUN, (run) => {
    // 正規化：只移除「\_」中的反斜線，並記錄每個字元在原片段中的位置。
    let norm = '';
    const pos: number[] = [];
    for (let k = 0; k < run.length; k++) {
      if (run[k] === '\\' && run[k + 1] === '_') continue;
      norm += run[k];
      pos.push(k);
    }
    pos.push(run.length);
    const upper = norm.toUpperCase();
    const n = norm.length;

    let out = '';
    let i = 0;
    while (i < n) {
      const leftBase = i === 0 || !isAlnum(norm[i - 1]);
      const afterDigitDot = i >= 2 && norm[i - 1] === '.' && isDigit(norm[i - 2]);
      let matched = false;
      if (leftBase && starts.has(upper.slice(i, i + 2))) {
        for (const L of lengths) {
          if (i + L > n) continue;
          const original = lookup.get(upper.slice(i, i + L));
          if (original === undefined) continue;
          const j = i + L;
          // IP 類（數字開頭／結尾）代號：前不可是「數字.」、後不可是「.數字」；句尾句點允許
          if (isDigit(norm[i]) && afterDigitDot) continue;
          // 右邊界：後方不可接英數或底線（HOST_01_x 不可被當成 HOST_01 + _x）
          if (j < n && (isAlnum(norm[j]) || norm[j] === '_')) continue;
          if (isDigit(norm[j - 1]) && norm[j] === '.' && isDigit(norm[j + 1])) continue;
          out += original;
          count += 1;
          i = j;
          matched = true;
          break;
        }
      }
      if (!matched) {
        out += run.slice(pos[i], pos[i + 1]);
        i += 1;
      }
    }
    return out;
  });
  return { output, count };
}
