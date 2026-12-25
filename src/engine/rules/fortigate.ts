import type { RuleFn } from './util';
import { groupSpans } from './util';
import type { RawSpan } from '../types';

const QUOTED = '"(?:[^"\\\\]|\\\\[\\s\\S])*"';
const VALUE = `(${QUOTED}|\\S+)`;
const NOT_ENC_VALUE = `(?!ENC\\b)(${QUOTED}|\\S+)`;

// ENC 密文可能跨多行（被終端機／郵件折行）：一路延伸到下一個 set/unset/next/end/config/edit 行之前。
const ENC_MULTILINE = new RegExp(
  '\\bset[ \\t]+\\S+[ \\t]+(ENC\\s+\\S[\\s\\S]*?)' +
    '(?=[ \\t]*\\r?\\n[ \\t]*(?:(?:set|unset|append|select|edit|config)[ \\t]+\\S|(?:next|end)[ \\t]*\\r?(?:\\n|(?![\\s\\S])))' +
    '|[ \\t]*\\r?\\n?[ \\t]*(?![\\s\\S]))',
  'gd',
);

const SECRET_KEYS =
  'password|passwd|psksecret|secret|auth-pwd|priv-pwd|passphrase|md5-key|auth-password|ppk-secret|server-key';

/** FortiGate 階段 1 規則。 */
export const fortigateRules: RuleFn[] = [
  (t) => groupSpans(t, new RegExp(`\\bset[ \\t]+hostname[ \\t]+${VALUE}`, 'gd'), 1, 'HOST'),
  (t) => groupSpans(t, new RegExp(`\\bset[ \\t]+(?:peerid|localid|peer)[ \\t]+${VALUE}`, 'gd'), 1, 'HOST'),
  // ENC 密文：連同 "ENC " 前綴整段替換（含跨多行）
  (t) => groupSpans(t, ENC_MULTILINE, 1, 'SECRET', false),
  // 被引號包住的 "ENC ..."
  (t) => groupSpans(t, /\bset[ \t]+\S+[ \t]+("ENC\s[^"]*")/gd, 1, 'SECRET'),
  // 明文密碼欄位（非 ENC）
  (t) => groupSpans(t, new RegExp(`\\bset[ \\t]+(?:${SECRET_KEYS})[ \\t]+${NOT_ENC_VALUE}`, 'gd'), 1, 'SECRET'),
  (t) => groupSpans(t, new RegExp(`\\bset[ \\t]+community(?:-name)?[ \\t]+${VALUE}`, 'gd'), 1, 'SECRET'),
  (t) => groupSpans(t, new RegExp(`\\bset[ \\t]+private-key[ \\t]+(${QUOTED})`, 'gd'), 1, 'PEM'),
  // 未加引號的 private-key（排除 ENC 密文，已由上方規則處理）
  (t) => groupSpans(t, /\bset[ \t]+private-key[ \t]+(?!ENC\b)(\S+)/gd, 1, 'PEM'),
  // config system snmp community 區塊內的 set name
  (t) => snmpCommunityNames(t),
];

function snmpCommunityNames(text: string): RawSpan[] {
  const out: RawSpan[] = [];
  const block = /config[ \t]+system[ \t]+snmp[ \t]+community[\s\S]*?^[ \t]*end[ \t]*\r?$/gim;
  for (const b of text.matchAll(block)) {
    const base = b.index ?? 0;
    const inner = new RegExp(`\\bset[ \\t]+name[ \\t]+${VALUE}`, 'gd');
    for (const s of groupSpans(b[0], inner, 1, 'SECRET')) {
      out.push({ start: s.start + base, end: s.end + base, category: s.category });
    }
  }
  return out;
}

export const fortigateDescriptionRules: RuleFn[] = [
  (t) => groupSpans(t, new RegExp(`\\bset[ \\t]+(?:alias|description)[ \\t]+${VALUE}`, 'gd'), 1, 'DESC'),
];
