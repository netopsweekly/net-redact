import type { RuleFn } from './util';
import { groupSpans } from './util';

// 可選的「加密類型」數字（0/5/7/8/9…），其後必須還有值。
const TYPE = '(?:[0-9][ \\t]+(?=\\S))?';

// SNMPv3 加密類型：其後的下一個 token 不可是 priv/access 等語法關鍵字（避免單一數字密碼吃掉後續語法）。
const SNMP_TYPE = '(?:[0-9][ \\t]+(?=\\S)(?!(?:priv|access|v6)\\b))?';

/** Cisco IOS / ASA 階段 1 規則：廠牌密文與識別資訊。 */
export const ciscoRules: RuleFn[] = [
  (t) => groupSpans(t, /^[ \t]*hostname[ \t]+(\S+)/gimd, 1, 'HOST'),
  (t) => groupSpans(t, /^[ \t]*ip[ \t]+host[ \t]+(\S+)/gimd, 1, 'HOST'),
  (t) => groupSpans(t, /^[ \t]*(?:ip[ \t]+)?domain[ \t-]name[ \t]+(?:vrf[ \t]+\S+[ \t]+)?(\S+)/gimd, 1, 'DOMAIN'),
  (t) =>
    groupSpans(
      t,
      new RegExp(`^[ \\t]*enable[ \\t]+(?:secret|password)(?:[ \\t]+level[ \\t]+\\d+)?[ \\t]+${TYPE}(\\S+)`, 'gimd'),
      1,
      'SECRET',
    ),
  (t) =>
    groupSpans(
      t,
      new RegExp(`^[ \\t]*username[ \\t]+\\S+[^\\n]*?[ \\t](?:secret|password)[ \\t]+${TYPE}(\\S+)`, 'gimd'),
      1,
      'SECRET',
    ),
  // line vty / console 與 ASA 的 password、passwd
  (t) => groupSpans(t, new RegExp(`^[ \\t]*(?:password|passwd)[ \\t]+${TYPE}(\\S+)`, 'gimd'), 1, 'SECRET'),
  (t) => groupSpans(t, /^[ \t]*snmp-server[ \t]+community[ \t]+(\S+)/gimd, 1, 'SECRET'),
  (t) => groupSpans(t, /^[ \t]*snmp-server[ \t]+host[ \t]+\S+[^\n]*?\bversion[ \t]+(?:1|2c)[ \t]+(\S+)/gimd, 1, 'SECRET'),
  // 舊寫法：snmp-server host <IP> [vrf X] [traps|informs] <COMM>（未寫 version）
  (t) =>
    groupSpans(
      t,
      /^[ \t]*snmp-server[ \t]+host[ \t]+\S+[ \t]+(?:vrf[ \t]+\S+[ \t]+)?(?:(?:traps|informs)[ \t]+)?(?!(?:version|vrf|traps|informs|udp-port)\b)(\S+)/gimd,
      1,
      'SECRET',
    ),
  // SNMPv3 auth / priv 密碼（演算法後可帶加密類型，如 7）
  (t) =>
    groupSpans(
      t,
      new RegExp(
        `^[ \\t]*snmp-server[ \\t]+user[ \\t]+[^\\n]*?\\bauth[ \\t]+(?:md5|sha(?:-?\\d+)?)[ \\t]+${SNMP_TYPE}(\\S+)`,
        'gimd',
      ),
      1,
      'SECRET',
    ),
  (t) =>
    groupSpans(
      t,
      new RegExp(
        `^[ \\t]*snmp-server[ \\t]+user[ \\t]+[^\\n]*?\\bpriv[ \\t]+(?:(?:des|3des|aes)(?:[ \\t]+\\d+)?)[ \\t]+${SNMP_TYPE}(\\S+)`,
        'gimd',
      ),
      1,
      'SECRET',
    ),
  // BGP
  (t) =>
    groupSpans(
      t,
      new RegExp(`^[ \\t]*neighbor[ \\t]+\\S+[ \\t]+password[ \\t]+${TYPE}(\\S+)`, 'gimd'),
      1,
      'SECRET',
    ),
  // OSPF / EIGRP / HSRP / VRRP
  (t) =>
    groupSpans(
      t,
      new RegExp(`\\bmessage-digest-key[ \\t]+\\d+[ \\t]+md5[ \\t]+${TYPE}(\\S+)`, 'gimd'),
      1,
      'SECRET',
    ),
  (t) => groupSpans(t, new RegExp(`\\bauthentication-key[ \\t]+${TYPE}(\\S+)`, 'gimd'), 1, 'SECRET'),
  (t) => groupSpans(t, new RegExp(`\\bkey-string[ \\t]+${TYPE}(\\S+)`, 'gimd'), 1, 'SECRET'),
  (t) => groupSpans(t, /\bauthentication[ \t]+text[ \t]+(\S+)/gimd, 1, 'SECRET'),
  // TACACS / RADIUS：單行與區塊兩種寫法（含 ASA aaa-server）
  (t) =>
    groupSpans(
      t,
      new RegExp(`^[ \\t]*(?:tacacs-server|radius-server)\\b[^\\n]*?\\bkey[ \\t]+${TYPE}(\\S+)`, 'gimd'),
      1,
      'SECRET',
    ),
  (t) =>
    groupSpans(
      t,
      new RegExp(
        `^[ \\t]*(?:tacacs|radius)[ \\t]+server[ \\t]+\\S+[^\\n]*\\n(?:[ \\t]+[^\\n]*\\n)*?[ \\t]+key[ \\t]+${TYPE}(\\S+)`,
        'gimd',
      ),
      1,
      'SECRET',
    ),
  (t) =>
    groupSpans(
      t,
      /^[ \t]*aaa-server[ \t]+[^\n]*\n(?:[ \t]+[^\n]*\n)*?[ \t]+key[ \t]+(\S+)/gimd,
      1,
      'SECRET',
    ),
  // IKEv2 keyring / IKEv1 / ASA tunnel-group
  (t) =>
    groupSpans(
      t,
      new RegExp(`\\bpre-shared-key[ \\t]+(?:(?:local|remote)[ \\t]+)?${TYPE}(\\S+)`, 'gimd'),
      1,
      'SECRET',
    ),
  (t) => groupSpans(t, new RegExp(`\\bcrypto[ \\t]+isakmp[ \\t]+key[ \\t]+${TYPE}(\\S+)`, 'gimd'), 1, 'SECRET'),
];

/** interface description（可選開關）。 */
export const ciscoDescriptionRules: RuleFn[] = [
  (t) => groupSpans(t, /^[ \t]*description[ \t]+(\S.*?)[ \t]*\r?$/gimd, 1, 'DESC', false),
];
