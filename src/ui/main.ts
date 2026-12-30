import './style.css';
import {
  MappingError,
  PoolExhaustedError,
  checkInputSize,
  checkSelection,
  exportMapping,
  importMapping,
  restore,
  sanitize,
  scanLeaks,
  type LeakFinding,
  type MapEntry,
  type Options,
  type SanitizeResult,
  type Vendor,
} from '../engine';
import ciscoSample from '../samples/cisco.txt?raw';
import fortigateSample from '../samples/fortigate.txt?raw';
import paloaltoSample from '../samples/paloalto.txt?raw';
import iisSample from '../samples/iis.txt?raw';
import syslogSample from '../samples/syslog.txt?raw';
import { renderHighlighted } from './highlight';
import { applyStatic, getLang, setLang, t, type Lang } from './i18n';

const PRISTINE_HTML = '<!doctype html>\n' + document.documentElement.outerHTML;

const SAMPLES: Record<string, { text: string; vendor: Vendor }> = {
  cisco: { text: ciscoSample, vendor: 'cisco' },
  fortigate: { text: fortigateSample, vendor: 'fortigate' },
  paloalto: { text: paloaltoSample, vendor: 'paloalto' },
  iis: { text: iisSample, vendor: 'iis' },
  syslog: { text: syslogSample, vendor: 'syslog' },
};

const ALLOWED_EXT = ['.conf', '.cfg', '.log', '.txt', '.xml', '.config'];
const MAX_MAP_ROWS = 500;

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing #${id}`);
  return el as T;
};

const inputEl = $<HTMLTextAreaElement>('input');
const outputEl = $<HTMLElement>('output');
const dictEl = $<HTMLTextAreaElement>('opt-dict');
const vendorEl = $<HTMLSelectElement>('opt-vendor');
const dnsEl = $<HTMLInputElement>('opt-dns');
const ouiEl = $<HTMLInputElement>('opt-oui');
const descEl = $<HTMLInputElement>('opt-desc');
const statusSan = $<HTMLElement>('status-sanitize');
const statusRes = $<HTMLElement>('status-restore');
const statsEl = $<HTMLElement>('stats');
const detectedEl = $<HTMLElement>('detected');
const leaksEl = $<HTMLElement>('leaks');
const mapBody = $<HTMLElement>('map-body');
const mapMore = $<HTMLElement>('map-more');
const mapSearch = $<HTMLInputElement>('map-search');
const aiInput = $<HTMLTextAreaElement>('ai-input');
const restoredEl = $<HTMLElement>('restored');
const sourceEl = $<HTMLElement>('restore-source');

interface Imported {
  entries: MapEntry[];
  ipMode: 'readable' | 'fake';
}

// 對照表預設僅存記憶體；不寫入任何瀏覽器儲存、不持久化語言偏好。
let result: SanitizeResult | null = null;
let leaks: LeakFinding[] = [];
let imported: Imported | null = null;
let lastInputUsed = '';

function setStatus(el: HTMLElement, key: string | null, params: Record<string, string | number> = {}, err = false) {
  el.textContent = key ? t(key, params) : '';
  el.classList.toggle('err', err);
}

function currentOptions(): Options {
  const ipMode = (document.querySelector('input[name="ipmode"]:checked') as HTMLInputElement | null)?.value;
  return {
    ipMode: ipMode === 'fake' ? 'fake' : 'readable',
    vendor: vendorEl.value as Vendor,
    keepPublicDns: dnsEl.checked,
    macKeepOui: ouiEl.checked,
    maskDescription: descEl.checked,
    dictionary: dictEl.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
  };
}

// ---------- Sanitize ----------

function runSanitize(): void {
  const text = inputEl.value;
  const size = checkInputSize(text);
  if (size !== 'ok') {
    setStatus(statusSan, size === 'too-large' ? 'status.tooLarge' : 'status.tooManyLines', {}, true);
    return;
  }
  const opts = currentOptions();
  const t0 = performance.now();
  try {
    result = sanitize(text, opts);
  } catch (e) {
    result = null;
    if (e instanceof PoolExhaustedError) setStatus(statusSan, 'status.poolExhausted', {}, true);
    else throw e;
    renderResult();
    return;
  }
  lastInputUsed = text;
  leaks = scanLeaks(result.output, result.outSpans, { keepPublicDns: opts.keepPublicDns });
  setStatus(statusSan, 'status.sanitized', { ms: Math.round(performance.now() - t0) });
  renderResult();
  renderSource();
}

function renderResult(): void {
  if (!result) {
    outputEl.textContent = '';
    statsEl.textContent = '';
    detectedEl.textContent = '';
    leaksEl.textContent = '';
    mapBody.textContent = '';
    mapMore.textContent = '';
    return;
  }
  renderHighlighted(outputEl, result.output, result.outSpans, result.entries);

  detectedEl.textContent = t('stats.detected', {
    vendor: result.detectedVendor === 'unknown' ? t('vendor.unknown') : t(`vendor.${result.detectedVendor}`),
  });
  statsEl.textContent = '';
  if (result.stats.length === 0) {
    const li = document.createElement('li');
    li.textContent = t('stats.empty');
    statsEl.append(li);
  }
  for (const s of result.stats) {
    const li = document.createElement('li');
    li.textContent = t('stats.item', {
      category: t(`cat.${s.category}`),
      unique: s.unique,
      occurrences: s.occurrences,
    });
    statsEl.append(li);
  }

  leaksEl.textContent = '';
  if (leaks.length === 0) {
    const li = document.createElement('li');
    li.className = 'ok';
    li.textContent = t('leaks.none');
    leaksEl.append(li);
  }
  for (const f of leaks) {
    const li = document.createElement('li');
    const kind = document.createElement('span');
    kind.textContent = `${t(`leak.${f.kind}`)} (${t('leaks.line', { line: f.line })}): `;
    const code = document.createElement('code');
    code.textContent = f.text;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = t('btn.maskThis');
    btn.addEventListener('click', () => maskTerm(f.text));
    li.append(kind, code, btn);
    leaksEl.append(li);
  }
  renderMap();
}

function renderMap(): void {
  mapBody.textContent = '';
  mapMore.textContent = '';
  if (!result) return;
  const q = mapSearch.value.trim().toLowerCase();
  const rows = q
    ? result.entries.filter((e) => e.token.toLowerCase().includes(q) || e.original.toLowerCase().includes(q))
    : result.entries;
  for (const e of rows.slice(0, MAX_MAP_ROWS)) {
    const tr = document.createElement('tr');
    for (const v of [e.token, e.original, t(`cat.${e.category}`)]) {
      const td = document.createElement('td');
      td.textContent = v;
      tr.append(td);
    }
    mapBody.append(tr);
  }
  if (rows.length > MAX_MAP_ROWS) mapMore.textContent = t('map.more', { n: MAX_MAP_ROWS });
}

/** 補遮：將字串加入字典，並「從原始輸入」重跑完整脫敏（不對已脫敏結果再脫敏）。 */
function maskTerm(selected: string): void {
  if (!result) return;
  const check = checkSelection(selected, lastInputUsed, result.entries);
  if (!check.ok) {
    const key = {
      empty: 'status.selEmpty',
      multiline: 'status.selMultiline',
      'overlaps-token': 'status.selOverlap',
      'not-in-input': 'status.selNotFound',
    }[check.reason];
    setStatus(statusSan, key, {}, true);
    return;
  }
  const lines = dictEl.value.split(/\r?\n/).map((s) => s.trim().toLowerCase());
  if (!lines.includes(check.term.toLowerCase())) {
    dictEl.value = dictEl.value && !dictEl.value.endsWith('\n') ? `${dictEl.value}\n${check.term}` : dictEl.value + check.term;
  }
  runSanitize();
  setStatus(statusSan, 'status.selAdded', { term: check.term });
}

function maskSelection(): void {
  const sel = window.getSelection();
  if (!sel || sel.rangeCount === 0 || sel.isCollapsed) {
    setStatus(statusSan, 'status.selEmpty', {}, true);
    return;
  }
  if (!outputEl.contains(sel.anchorNode) || !outputEl.contains(sel.focusNode)) {
    setStatus(statusSan, 'status.selOutside', {}, true);
    return;
  }
  maskTerm(sel.toString());
}

// ---------- 檔案、複製、下載 ----------

async function loadFile(file: File): Promise<void> {
  const name = file.name.toLowerCase();
  if (!ALLOWED_EXT.some((ext) => name.endsWith(ext))) {
    setStatus(statusSan, 'status.badExt', {}, true);
    return;
  }
  if (file.size > 5 * 1024 * 1024) {
    setStatus(statusSan, 'status.tooLarge', {}, true);
    return;
  }
  inputEl.value = await file.text();
  setStatus(statusSan, null);
}

async function copyText(text: string, el: HTMLElement): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    setStatus(el, 'status.copied');
  } catch {
    setStatus(el, 'status.copyFailed', {}, true);
  }
}

function download(name: string, text: string, mime: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------- Restore ----------

function activeMapping(): Imported | null {
  if (imported) return imported;
  if (result) return { entries: result.entries, ipMode: result.ipMode };
  return null;
}

function renderSource(): void {
  if (imported) {
    sourceEl.textContent = t('restore.source.imported', { n: imported.entries.length, mode: imported.ipMode });
  } else if (result) {
    sourceEl.textContent = t('restore.source.session', { n: result.entries.length });
  } else {
    sourceEl.textContent = t('restore.source.none');
  }
}

function runRestore(): void {
  const m = activeMapping();
  if (!m) {
    setStatus(statusRes, 'status.noMapping', {}, true);
    return;
  }
  // 只認對照表內的映射，不受當前介面開關影響。
  const r = restore(aiInput.value, m.entries);
  restoredEl.textContent = r.output;
  setStatus(statusRes, 'status.restored', { n: r.count });
}

async function importMappingFile(file: File): Promise<void> {
  try {
    const m = importMapping(await file.text());
    imported = { entries: m.entries, ipMode: m.ipMode };
    renderSource();
    setStatus(statusRes, 'status.importDone', { n: m.entries.length, mode: m.ipMode });
  } catch (e) {
    const key = e instanceof MappingError
      ? { 'invalid-json': 'status.importInvalidJson', 'schema-version': 'status.importSchema', 'ip-mode': 'status.importIpMode', entries: 'status.importEntries' }[e.code]
      : 'status.importInvalidJson';
    setStatus(statusRes, key, {}, true);
  }
}

// ---------- 事件繫結 ----------

function showTab(name: 'sanitize' | 'restore'): void {
  for (const n of ['sanitize', 'restore'] as const) {
    $(`ws-${n}`).hidden = n !== name;
    $(`tab-${n}`).setAttribute('aria-selected', String(n === name));
  }
  if (name === 'restore') renderSource();
}

/** 訂閱導流依介面語言切換：繁中 → 方格子中文沙龍；英文 → Substack。 */
function updateSubscribeCta(lang: Lang): void {
  const isZh = lang === 'zh-TW';
  $('cta-subscribe').hidden = isZh;
  $('cta-subscribe-zh').hidden = !isZh;
}

function switchLang(lang: Lang): void {
  setLang(lang);
  applyStatic();
  $('lang-en').setAttribute('aria-pressed', String(lang === 'en'));
  $('lang-zh').setAttribute('aria-pressed', String(lang === 'zh-TW'));
  updateSubscribeCta(lang);
  setStatus(statusSan, null);
  setStatus(statusRes, null);
  renderResult();
  renderSource();
}

$('lang-en').addEventListener('click', () => switchLang('en'));
$('lang-zh').addEventListener('click', () => switchLang('zh-TW'));
$('tab-sanitize').addEventListener('click', () => showTab('sanitize'));
$('tab-restore').addEventListener('click', () => showTab('restore'));

$('btn-sanitize').addEventListener('click', runSanitize);
$('btn-load-sample').addEventListener('click', () => {
  const s = SAMPLES[$<HTMLSelectElement>('sample-select').value];
  if (!s) return;
  inputEl.value = s.text;
  vendorEl.value = s.vendor;
  runSanitize();
});
$('btn-open-file').addEventListener('click', () => $<HTMLInputElement>('file-input').click());
$<HTMLInputElement>('file-input').addEventListener('change', (ev) => {
  const f = (ev.target as HTMLInputElement).files?.[0];
  if (f) void loadFile(f);
  (ev.target as HTMLInputElement).value = '';
});

// 拖放（僅本機讀取）
inputEl.addEventListener('dragover', (ev) => {
  ev.preventDefault();
  inputEl.classList.add('drag');
});
inputEl.addEventListener('dragleave', () => inputEl.classList.remove('drag'));
inputEl.addEventListener('drop', (ev) => {
  ev.preventDefault();
  inputEl.classList.remove('drag');
  const f = ev.dataTransfer?.files?.[0];
  if (f) void loadFile(f);
});

// 選項變更：已有結果時自動重跑（一律從原始輸入）
for (const el of [vendorEl, dnsEl, ouiEl, descEl, ...Array.from(document.querySelectorAll('input[name="ipmode"]'))]) {
  el.addEventListener('change', () => {
    if (result) runSanitize();
  });
}
mapSearch.addEventListener('input', renderMap);
outputEl.addEventListener('click', (ev) => {
  const tok = (ev.target as HTMLElement).dataset?.token;
  if (tok) {
    mapSearch.value = tok;
    renderMap();
  }
});

$('btn-download-offline').addEventListener('click', () => {
  download('net-redact-offline.html', PRISTINE_HTML, 'text/html;charset=utf-8');
  setStatus(statusSan, 'status.offlineDownloaded');
});
$('btn-copy').addEventListener('click', () => result && void copyText(result.output, statusSan));
$('btn-download').addEventListener('click', () => result && download('sanitized.txt', result.output, 'text/plain'));
$('btn-mask-selection').addEventListener('click', maskSelection);
$('btn-export').addEventListener('click', () => {
  if (!result) {
    setStatus(statusSan, 'status.noMapping', {}, true);
    return;
  }
  if (!window.confirm(t('export.warning'))) return;
  download('net-redact-mapping.json', exportMapping(result.entries, result.ipMode), 'application/json');
  setStatus(statusSan, 'status.exportDone');
});

$('btn-restore').addEventListener('click', runRestore);
$('btn-import').addEventListener('click', () => $<HTMLInputElement>('mapping-input').click());
$<HTMLInputElement>('mapping-input').addEventListener('change', (ev) => {
  const f = (ev.target as HTMLInputElement).files?.[0];
  if (f) void importMappingFile(f);
  (ev.target as HTMLInputElement).value = '';
});
$('btn-clear-import').addEventListener('click', () => {
  imported = null;
  renderSource();
});
$('btn-copy-restored').addEventListener('click', () => void copyText(restoredEl.textContent ?? '', statusRes));

switchLang(getLang());
showTab('sanitize');
