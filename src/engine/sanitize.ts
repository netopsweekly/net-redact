import { IpAllocator, PUBLIC_DNS, classifyIp, findIpv4, prefix24 } from './ipMapper';
import { ciscoDescriptionRules, ciscoRules } from './rules/cisco';
import { fortigateDescriptionRules, fortigateRules } from './rules/fortigate';
import { emailSpans, fqdnSpans, genericSecretRules, ipv6Spans, macSpans } from './rules/generic';
import { iisRules } from './rules/iis';
import { paloaltoRules } from './rules/paloalto';
import { escapeRegExp, type RuleFn } from './rules/util';
import {
  CATEGORIES,
  DEFAULT_OPTIONS,
  type Category,
  type MapEntry,
  type Options,
  type OutSpan,
  type RawSpan,
  type SanitizeResult,
} from './types';

export const MAX_INPUT_BYTES = 5 * 1024 * 1024;
export const MAX_INPUT_LINES = 100_000;

// ---------- 區間接受器（先到先贏；階段順序 → 長度 → 位置） ----------

class SpanAcceptor {
  private readonly taken: Uint8Array;
  readonly accepted: RawSpan[] = [];
  constructor(length: number) {
    this.taken = new Uint8Array(length);
  }
  add(candidates: RawSpan[]): RawSpan[] {
    const sorted = candidates
      .filter((s) => s.end > s.start)
      .sort((a, b) => b.end - b.start - (a.end - a.start) || a.start - b.start);
    const added: RawSpan[] = [];
    for (const s of sorted) {
      if (this.taken.subarray(s.start, s.end).includes(1)) continue;
      this.taken.fill(1, s.start, s.end);
      this.accepted.push(s);
      added.push(s);
    }
    return added;
  }
}

function vendorRules(opts: Options): RuleFn[] {
  const cisco = [...ciscoRules, ...(opts.maskDescription ? ciscoDescriptionRules : [])];
  const forti = [...fortigateRules, ...(opts.maskDescription ? fortigateDescriptionRules : [])];
  switch (opts.vendor) {
    case 'cisco':
      return cisco;
    case 'fortigate':
      return forti;
    case 'paloalto':
      return paloaltoRules;
    case 'iis':
      return iisRules;
    case 'syslog':
      return [];
    default:
      return [...cisco, ...forti, ...paloaltoRules, ...iisRules];
  }
}

export function detectVendor(text: string): SanitizeResult['detectedVendor'] {
  if (/<machineKey\b|<connectionStrings\b|<system\.webServer\b|^#Software:\s*Microsoft Internet Information Services|^#Fields:.*\b(?:c-ip|s-ip|cs-username)\b/im.test(text))
    return 'iis';
  if (/<config\s+version=|^\s*set\s+deviceconfig\b|-AQ==|<entry\s+name=/m.test(text)) return 'paloalto';
  if (/^\s*config\s+(?:system|firewall|vpn|router)\s+\w+/m.test(text) && /^\s*(?:edit|next|end)\b/m.test(text))
    return 'fortigate';
  if (/^\s*(?:hostname|interface\s+\S+|ip\s+route|router\s+(?:ospf|bgp|eigrp)|access-list|enable\s+secret)\b/m.test(text))
    return 'cisco';
  if (/^<\d{1,3}>|^[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d/m.test(text)) return 'syslog';
  return 'unknown';
}

function literalSpans(text: string, terms: string[], flags: string, category: Category): RawSpan[] {
  if (terms.length === 0) return [];
  const alt = [...terms].sort((a, b) => b.length - a.length).map(escapeRegExp).join('|');
  const re = new RegExp(`(?<![A-Za-z0-9])(?:${alt})(?![A-Za-z0-9])`, flags);
  const out: RawSpan[] = [];
  for (const m of text.matchAll(re)) {
    const start = m.index ?? 0;
    out.push({ start, end: start + m[0].length, category });
  }
  return out;
}

const PREFIX: Record<Category, string> = {
  IP: 'IP',
  IPV6: 'IPV6',
  MAC: 'MAC',
  HOST: 'HOST',
  DOMAIN: 'DOMAIN',
  FQDN: 'FQDN',
  EMAIL: 'EMAIL',
  USER: 'USER',
  SECRET: 'SECRET',
  PEM: 'PEM_KEY',
  KEY: 'KEY',
  DICT: 'DICT',
  DESC: 'DESC',
};

const pad = (n: number) => String(n).padStart(2, '0');

const normMac = (s: string) => s.replace(/[:.-]/g, '').toLowerCase();

/** 保留 OUI 的 MAC 假值：前 3 byte 原樣，後 3 byte 為遞增計數。 */
function ouiMacToken(original: string, n: number): string {
  const hex = (n & 0xffffff).toString(16).padStart(6, '0');
  if (original.includes('.')) {
    return `${original.slice(0, 4)}.${original.slice(5, 7)}${hex.slice(0, 2)}.${hex.slice(2)}`;
  }
  const sep = original[2];
  const oui = original.slice(0, 8);
  return `${oui}${sep}${hex.slice(0, 2)}${sep}${hex.slice(2, 4)}${sep}${hex.slice(4, 6)}`;
}

export function sanitize(text: string, partial: Partial<Options> = {}): SanitizeResult {
  const opts: Options = { ...DEFAULT_OPTIONS, ...partial };
  const acc = new SpanAcceptor(text.length);

  // 階段 1：多行私鑰與廠牌密文
  const stage1: RawSpan[] = [];
  for (const rule of [...genericSecretRules, ...vendorRules(opts)]) stage1.push(...rule(text, opts));
  const s1 = acc.add(stage1);

  // 階段 1b：已識別的主機名稱，在全文其他位置（whole-word、區分大小寫）也一併遮蔽
  const hostNames = new Set<string>();
  for (const s of s1) {
    if (s.category !== 'HOST') continue;
    const v = text.slice(s.start, s.end);
    if (/\s/.test(v)) continue;
    if (v.length >= 3) hostNames.add(v);
    const label = v.split('.')[0];
    if (label.length >= 3 && label !== v && !/^\d+$/.test(label)) hostNames.add(label);
  }
  acc.add(literalSpans(text, [...hostNames], 'g', 'HOST'));

  // 階段 2：使用者自訂字典
  const dict = [
    ...new Map(
      opts.dictionary
        .map((d) => d.trim())
        .filter((d) => d.length >= 2 && !/[\r\n]/.test(d))
        .map((d) => [d.toLowerCase(), d] as const),
    ).values(),
  ];
  acc.add(literalSpans(text, dict, 'gi', 'DICT'));

  // 階段 3：通用規則
  const stage3: RawSpan[] = [];
  const allIpHits = findIpv4(text);
  for (const h of allIpHits) {
    if (h.versionContext) continue;
    if (classifyIp(h.ip) === 'skip') continue;
    if (opts.keepPublicDns && PUBLIC_DNS.has(h.ip)) continue;
    stage3.push({ start: h.start, end: h.end, category: 'IP' });
  }
  stage3.push(...ipv6Spans(text), ...macSpans(text), ...emailSpans(text), ...fqdnSpans(text));
  acc.add(stage3);

  // 先收集 → 依文中位置排序 → 一次性分配代號 → 單趟組裝輸出
  const spans = acc.accepted.sort((a, b) => a.start - b.start);

  const usedPrefixes = new Set(allIpHits.map((h) => prefix24(h.ip)));
  const alloc = new IpAllocator(opts.ipMode, usedPrefixes);
  const macOriginals = new Set(
    spans.filter((s) => s.category === 'MAC').map((s) => normMac(text.slice(s.start, s.end))),
  );
  const usedMacTokens = new Set<string>();

  const counters = new Map<Category, number>();
  const tokenByKey = new Map<string, string>();
  const entries: MapEntry[] = [];
  const outSpans: OutSpan[] = [];
  const occ = new Map<Category, number>();
  let macSeq = 0;
  let out = '';
  let cursor = 0;

  for (const s of spans) {
    const original = text.slice(s.start, s.end);
    const norm = s.category === 'DICT' ? original.toLowerCase() : original;
    const key = `${s.category}|${norm}`;
    let token = tokenByKey.get(key);
    if (token === undefined) {
      if (s.category === 'IP') {
        token = alloc.tokenFor(original, classifyIp(original) === 'lan' ? 'lan' : 'pub');
      } else if (s.category === 'MAC' && opts.macKeepOui) {
        for (;;) {
          macSeq += 1;
          const cand = ouiMacToken(original, macSeq);
          const nm = normMac(cand);
          if (!macOriginals.has(nm) && !usedMacTokens.has(nm)) {
            usedMacTokens.add(nm);
            token = cand;
            break;
          }
        }
      } else {
        const n = (counters.get(s.category) ?? 0) + 1;
        counters.set(s.category, n);
        token = `${PREFIX[s.category]}_${pad(n)}`;
      }
      tokenByKey.set(key, token);
      entries.push({ token, original, category: s.category });
    }
    out += text.slice(cursor, s.start);
    outSpans.push({ start: out.length, end: out.length + token.length, token, category: s.category });
    out += token;
    cursor = s.end;
    occ.set(s.category, (occ.get(s.category) ?? 0) + 1);
  }
  out += text.slice(cursor);

  const stats = CATEGORIES.map((category) => ({
    category,
    unique: entries.filter((e) => e.category === category).length,
    occurrences: occ.get(category) ?? 0,
  })).filter((st) => st.occurrences > 0);

  return { output: out, entries, outSpans, stats, ipMode: opts.ipMode, detectedVendor: detectVendor(text) };
}

// ---------- 反白一鍵補遮 ----------

export type SelectionCheck =
  | { ok: true; term: string }
  | { ok: false; reason: 'empty' | 'multiline' | 'overlaps-token' | 'not-in-input' };

/** 檢查使用者於脫敏結果中反白的字串能否補遮：單行、不涵蓋既有代號、確實存在於原始輸入。 */
export function checkSelection(selected: string, input: string, entries: MapEntry[]): SelectionCheck {
  const term = selected.trim();
  if (term.length < 2) return { ok: false, reason: 'empty' };
  if (/[\r\n]/.test(term)) return { ok: false, reason: 'multiline' };
  const lower = term.toLowerCase();
  if (entries.some((e) => lower.includes(e.token.toLowerCase()))) return { ok: false, reason: 'overlaps-token' };
  if (!input.toLowerCase().includes(lower)) return { ok: false, reason: 'not-in-input' };
  return { ok: true, term };
}

export function addDictionaryTerm(opts: Options, term: string): Options {
  const exists = opts.dictionary.some((d) => d.trim().toLowerCase() === term.toLowerCase());
  return exists ? opts : { ...opts, dictionary: [...opts.dictionary, term] };
}

/** 補遮：將字串加入字典，並「從原始輸入」重跑完整脫敏（絕不對已脫敏結果再脫敏）。 */
export function sanitizeWithExtraTerm(input: string, opts: Options, term: string): SanitizeResult {
  return sanitize(input, addDictionaryTerm(opts, term));
}

export function checkInputSize(text: string): 'ok' | 'too-large' | 'too-many-lines' {
  if (text.length > MAX_INPUT_BYTES) return 'too-large';
  let lines = 1;
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) {
    lines += 1;
    if (lines > MAX_INPUT_LINES) return 'too-many-lines';
  }
  return 'ok';
}
