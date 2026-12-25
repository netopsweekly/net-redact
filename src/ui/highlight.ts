import type { MapEntry, OutSpan } from '../engine/types';

/** 高亮上限：超過時退回純文字，避免巨量 DOM 節點拖慢頁面。 */
export const MAX_HIGHLIGHT_SPANS = 20000;

/**
 * 將脫敏結果渲染為「代號高亮」。全程使用 textContent／createTextNode，不使用 innerHTML。
 * 滑鼠停留於代號時以 title 顯示原文（僅本機顯示）。
 */
export function renderHighlighted(
  container: HTMLElement,
  output: string,
  outSpans: OutSpan[],
  entries: MapEntry[],
): void {
  container.textContent = '';
  if (outSpans.length > MAX_HIGHLIGHT_SPANS) {
    container.textContent = output;
    return;
  }
  const originals = new Map(entries.map((e) => [e.token, e.original]));
  const frag = document.createDocumentFragment();
  let cursor = 0;
  for (const s of outSpans) {
    if (s.start > cursor) frag.append(document.createTextNode(output.slice(cursor, s.start)));
    const el = document.createElement('span');
    el.className = `tok cat-${s.category}`;
    el.dataset.token = s.token;
    el.title = originals.get(s.token) ?? '';
    el.textContent = output.slice(s.start, s.end);
    frag.append(el);
    cursor = s.end;
  }
  if (cursor < output.length) frag.append(document.createTextNode(output.slice(cursor)));
  container.append(frag);
}
