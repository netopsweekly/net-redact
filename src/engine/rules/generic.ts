import type { RawSpan } from '../types';
import type { RuleFn } from './util';
import { groupSpans } from './util';

/** 階段 1：與廠牌無關的密文（PEM、key=value、Bearer／API Key）。 */
export const genericSecretRules: RuleFn[] = [
  // 多行 PEM 私鑰區塊
  (t) => {
    const out: RawSpan[] = [];
    const re = /-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g;
    for (const m of t.matchAll(re)) {
      const start = m.index ?? 0;
      out.push({ start, end: start + m[0].length, category: 'PEM' });
    }
    return out;
  },
  // key=value / key: value
  (t) =>
    groupSpans(
      t,
      /(?<![A-Za-z0-9_])(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|passphrase|psk|pre[_-]?shared[_-]?key|community|key)[ \t]*[=:][ \t]*("[^"\n]*"|'[^'\n]*'|[^\s,;&"']+)/gid,
      1,
      'SECRET',
    ).map((s) => unquoteSingle(t, s)),
  // Bearer token
  (t) => groupSpans(t, /\bBearer[ \t]+([A-Za-z0-9._~+/=-]{8,})/gd, 1, 'KEY'),
  // 常見 API key 樣式
  (t) => {
    const out: RawSpan[] = [];
    const re = /(?<![A-Za-z0-9_-])(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])/g;
    for (const m of t.matchAll(re)) {
      const start = m.index ?? 0;
      out.push({ start, end: start + m[0].length, category: 'KEY' });
    }
    return out;
  },
];

function unquoteSingle(text: string, s: RawSpan): RawSpan {
  if (s.end - s.start >= 2 && text[s.start] === "'" && text[s.end - 1] === "'") {
    return { ...s, start: s.start + 1, end: s.end - 1 };
  }
  return s;
}

// ---------- 階段 3：通用規則 ----------

function ipv6Valid(s: string): boolean {
  if (s === '::' || s === '::1') return false; // 不遮
  const dbl = s.indexOf('::');
  if (dbl !== s.lastIndexOf('::')) return false;
  if (/:::/.test(s)) return false;
  const groups = s.split(':');
  if (dbl === -1) {
    return groups.length === 8 && groups.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g));
  }
  const nonEmpty = groups.filter((g) => g !== '');
  return nonEmpty.length <= 7 && nonEmpty.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g));
}

export function ipv6Spans(text: string): RawSpan[] {
  const out: RawSpan[] = [];
  const re = /(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:]|\.\d)/g;
  for (const m of text.matchAll(re)) {
    if (!ipv6Valid(m[0])) continue;
    const start = m.index ?? 0;
    out.push({ start, end: start + m[0].length, category: 'IPV6' });
  }
  return out;
}

const MAC_RE =
  /(?<![0-9A-Fa-f:.-])(?:[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![0-9A-Fa-f]|[:.-][0-9A-Fa-f])/g;

export function macSpans(text: string): RawSpan[] {
  const out: RawSpan[] = [];
  for (const m of text.matchAll(MAC_RE)) {
    const start = m.index ?? 0;
    out.push({ start, end: start + m[0].length, category: 'MAC' });
  }
  return out;
}

export function emailSpans(text: string): RawSpan[] {
  const out: RawSpan[] = [];
  const re = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9-])/g;
  for (const m of text.matchAll(re)) {
    const start = m.index ?? 0;
    out.push({ start, end: start + m[0].length, category: 'EMAIL' });
  }
  return out;
}

export const TLD_WHITELIST = [
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'io', 'co',
  'tw', 'jp', 'cn', 'hk', 'sg', 'kr', 'uk', 'us', 'de', 'fr', 'au', 'ca',
  'local', 'lan', 'corp', 'internal', 'intranet', 'home', 'localdomain', 'example', 'test',
];

/** 設定檔副檔名：即使碰巧是 TLD 也不當 FQDN。 */
export const FILE_EXT_BLACKLIST = new Set([
  'bin', 'cfg', 'conf', 'xml', 'log', 'txt', 'dat', 'img', 'pkg', 'tar', 'gz', 'tgz', 'zip',
  'csv', 'json', 'pem', 'crt', 'cer', 'key', 'bak', 'tmp', 'ini', 'yml', 'yaml', 'sh', 'py', 'pl',
]);

export function fqdnSpans(text: string): RawSpan[] {
  const out: RawSpan[] = [];
  const re = new RegExp(
    `(?<![A-Za-z0-9_.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+(${TLD_WHITELIST.join('|')})(?![A-Za-z0-9_-]|\\.[A-Za-z0-9_-])`,
    'gi',
  );
  for (const m of text.matchAll(re)) {
    const tld = m[1].toLowerCase();
    if (FILE_EXT_BLACKLIST.has(tld)) continue;
    const start = m.index ?? 0;
    out.push({ start, end: start + m[0].length, category: 'FQDN' });
  }
  return out;
}
