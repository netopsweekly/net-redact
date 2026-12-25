import { PUBLIC_DNS, classifyIp } from '../ipMapper';
import type { Options, RawSpan } from '../types';
import type { RuleFn } from './util';

const OCT = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const EXACT_IPV4_RE = new RegExp('^' + OCT + '(?:\\.' + OCT + '){3}$');

function isValidIpv6Token(s: string): boolean {
  if (s === '::' || s === '::1') return false;
  if (!s.includes(':')) return false;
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

/**
 * 規則 1：ASP.NET <machineKey validationKey="..." decryptionKey="..." />
 * 支援單行／多行、單／雙引號、大小寫不拘；跳過 AutoGenerate / AutoGenerate,IsolateApps。
 */
function machineKeySpans(text: string): RawSpan[] {
  const out: RawSpan[] = [];
  const tagRe = /<machineKey\b[^>]*>/gi;
  const attrRe = /\b(?:validationKey|decryptionKey)\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)')/gid;
  for (const tm of text.matchAll(tagRe)) {
    const tagStart = tm.index ?? 0;
    const tagText = tm[0];
    for (const am of tagText.matchAll(attrRe)) {
      const indices = (am as RegExpMatchArray & { indices?: Array<[number, number] | undefined> }).indices;
      const idx = indices?.[1] ?? indices?.[2];
      const val = am[1] ?? am[2] ?? '';
      if (!idx || !val.trim()) continue;
      if (/^AutoGenerate(?:\s*,\s*IsolateApps)?$/i.test(val.trim())) continue;
      out.push({ start: tagStart + idx[0], end: tagStart + idx[1], category: 'KEY' });
    }
  }
  return out;
}

/**
 * 規則 2：web.config / 連線字串密碼（Password=、Pwd=）
 * 只遮密碼值本身，不破壞 XML 結構、引號、分號與其他非敏感欄位（Database、Encrypt 等）。
 */
function connectionStringPasswordSpans(text: string): RawSpan[] {
  const out: RawSpan[] = [];

  // (a) XML connectionString="..." 或 connectionString='...'
  const attrRe = /\bconnectionString\s*=\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)')/gid;
  const pwdInAttrRe = /(?<![A-Za-z0-9_])(?:Password|Pwd)\s*=\s*(?:'([^']*)'|\{([^}]*)\}|((?:&(?:#\d+|#x[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]+);|[^;])+))/gid;
  for (const am of text.matchAll(attrRe)) {
    const indices = (am as RegExpMatchArray & { indices?: Array<[number, number] | undefined> }).indices;
    const attrIdx = indices?.[1] ?? indices?.[2];
    const attrVal = am[1] ?? am[2] ?? '';
    if (!attrIdx) continue;
    const base = attrIdx[0];
    for (const pm of attrVal.matchAll(pwdInAttrRe)) {
      const pIdx = (pm as RegExpMatchArray & { indices?: Array<[number, number] | undefined> }).indices;
      const valIdx = pIdx?.[1] ?? pIdx?.[2] ?? pIdx?.[3];
      if (!valIdx) continue;
      let [s, e] = valIdx;
      while (e > s && (attrVal[e - 1] === ' ' || attrVal[e - 1] === '\t')) e -= 1;
      if (e > s) out.push({ start: base + s, end: base + e, category: 'SECRET' });
    }
  }

  // (b) 非 XML 獨立連線字串行（例如 Server=...;Database=...;Password=...;）
  const lineRe = /^[^\r\n]*\b(?:Server|Data Source)\s*=[^\r\n]*;[^\r\n]*$/gim;
  const pwdInLineRe = /(?<![A-Za-z0-9_])(?:Password|Pwd)\s*=\s*(?:'([^'\r\n]*)'|"([^"\r\n]*)"|\{([^}\r\n]*)\}|([^;"'\r\n]+))/gid;
  for (const lm of text.matchAll(lineRe)) {
    const lineStart = lm.index ?? 0;
    const lineText = lm[0];
    if (/\bconnectionString\s*=/i.test(lineText)) continue;
    for (const pm of lineText.matchAll(pwdInLineRe)) {
      const pIdx = (pm as RegExpMatchArray & { indices?: Array<[number, number] | undefined> }).indices;
      const valIdx = pIdx?.[1] ?? pIdx?.[2] ?? pIdx?.[3] ?? pIdx?.[4];
      if (!valIdx) continue;
      let [s, e] = valIdx;
      while (e > s && (lineText[e - 1] === ' ' || lineText[e - 1] === '\t')) e -= 1;
      if (e > s) out.push({ start: lineStart + s, end: lineStart + e, category: 'SECRET' });
    }
  }

  return out;
}

/**
 * 規則 3：IIS W3C Extended Log（依 #Fields: 標頭辨識 c-ip、s-ip、cs-username）
 * 不破壞子網路遮罩、0.0.0.0、127.0.0.1、版本號、檔名與匿名佔位符 "-"。
 */
function iisW3cLogSpans(text: string, opts: Options): RawSpan[] {
  const out: RawSpan[] = [];
  let fields: string[] | null = null;
  let pos = 0;

  while (pos <= text.length) {
    const nl = text.indexOf('\n', pos);
    const lineEnd = nl === -1 ? text.length : nl;
    const rawLine = text.slice(pos, lineEnd);
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;

    const fm = /^#Fields:\s*(.+)$/i.exec(line);
    if (fm) {
      fields = fm[1].trim().split(/\s+/).map((f) => f.toLowerCase());
    } else if (fields && line.trim().length > 0 && !line.startsWith('#')) {
      const tokens: Array<{ start: number; end: number; value: string }> = [];
      for (const m of line.matchAll(/\S+/g)) {
        const s = pos + (m.index ?? 0);
        tokens.push({ start: s, end: s + m[0].length, value: m[0] });
      }
      const limit = Math.min(tokens.length, fields.length);
      for (let i = 0; i < limit; i += 1) {
        const col = fields[i];
        const tok = tokens[i];
        if (!tok.value || tok.value === '-') continue;

        if (col === 'cs-username') {
          out.push({ start: tok.start, end: tok.end, category: 'USER' });
        } else if (col === 'c-ip' || col === 's-ip') {
          if (EXACT_IPV4_RE.test(tok.value)) {
            if (classifyIp(tok.value) === 'skip') continue;
            if (opts.keepPublicDns && PUBLIC_DNS.has(tok.value)) continue;
            out.push({ start: tok.start, end: tok.end, category: 'IP' });
          } else if (isValidIpv6Token(tok.value)) {
            out.push({ start: tok.start, end: tok.end, category: 'IPV6' });
          }
        }
      }
    }

    if (nl === -1) break;
    pos = nl + 1;
  }

  return out;
}

/** Windows & IIS 階段 1 規則。 */
export const iisRules: RuleFn[] = [
  (t) => machineKeySpans(t),
  (t) => connectionStringPasswordSpans(t),
  (t, opts) => iisW3cLogSpans(t, opts),
];
