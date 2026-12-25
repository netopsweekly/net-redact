import type { RuleFn } from './util';
import { groupSpans } from './util';

const XML_SECRET_TAGS =
  'phash|key|secret|bind-password|authpwd|privpwd|password|pre-shared-key|shared-secret|snmp-community-string|private-key|passphrase';
// pre-shared-key / shared-secret 後可能帶 "key" 關鍵字（set ... pre-shared-key key <值>），需連同跳過。
const SET_SECRET_KEYS =
  '(?:pre-shared-key|shared-secret)[ \\t]+(?:key[ \\t]+(?=\\S))?' +
  '|(?:phash|password|authpwd|privpwd|bind-password|snmp-community-string|community|secret|passphrase)[ \\t]+';

/** Palo Alto（set 與 XML）階段 1 規則。 */
export const paloaltoRules: RuleFn[] = [
  // 所有 -AQ== 加密值（任何位置）
  (t) => groupSpans(t, /(?<![A-Za-z0-9+/=])(-AQ==[A-Za-z0-9+/=_-]*)/gd, 1, 'SECRET', false),
  // XML 密文標籤
  (t) =>
    groupSpans(
      t,
      new RegExp(`<(${XML_SECRET_TAGS})>(\\s*[^<\\s][^<]*)</\\1>`, 'gd'),
      2,
      'SECRET',
      false,
    ),
  (t) => groupSpans(t, /<hostname>(\s*[^<\s][^<]*)<\/hostname>/gd, 1, 'HOST', false),
  // set 指令
  (t) =>
    groupSpans(
      t,
      new RegExp(`^[ \\t]*set[ \\t]+[^\\n]*?\\b(?:${SET_SECRET_KEYS})("[^"]*"|\\S+)`, 'gimd'),
      1,
      'SECRET',
    ),
  (t) => groupSpans(t, /^[ \t]*set[ \t]+[^\n]*?\bhostname[ \t]+("[^"]*"|\S+)/gimd, 1, 'HOST'),
];
