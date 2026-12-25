import { PUBLIC_DNS, classifyIp, findIpv4 } from './ipMapper';
import type { LeakFinding, OutSpan } from './types';

/** 已知代號區段在掃描用副本中以此字元填滿（非空白、非英數），確保代號本身不被誤報。 */
const FILLER = '\u0001';

export const ENTROPY_MIN_LENGTH = 20;
export const ENTROPY_THRESHOLD = 3.8;

// password/secret 後接這些字眼時是設定語法，不是明文密碼。
const KEYWORD_IGNORE = new Set([
  'encryption', 'policy', 'prompt', 'required', 'enable', 'disable', 'enabled', 'disabled',
  'strength', 'expiry', 'expire', 'level', 'type', 'length', 'min-length', 'history', 'aging',
  'lifetime', 'none', 'any', 'only', 'recovery', 'authentication', 'file',
]);

export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}

function lineOf(starts: number[], pos: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= pos) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

/**
 * 掃描「脫敏結果」是否仍有疑似漏遮：殘留公網 IP、password/secret/key/token 旁明文、高熵字串。
 * 已知代號區段會先以空白遮掉再掃描，因此代號本身不會被誤報。
 */
export function scanLeaks(output: string, outSpans: OutSpan[], opts: { keepPublicDns: boolean }): LeakFinding[] {
  let masked = '';
  let cursor = 0;
  for (const s of outSpans) {
    masked += output.slice(cursor, s.start) + FILLER.repeat(s.end - s.start);
    cursor = s.end;
  }
  masked += output.slice(cursor);

  const starts = lineStarts(output);
  const findings: LeakFinding[] = [];
  const push = (kind: LeakFinding['kind'], start: number, end: number) =>
    findings.push({ kind, line: lineOf(starts, start), start, end, text: output.slice(start, end) });

  // 1. 殘留公網 IP
  for (const h of findIpv4(masked)) {
    if (h.versionContext) continue;
    if (classifyIp(h.ip) !== 'pub') continue;
    if (opts.keepPublicDns && PUBLIC_DNS.has(h.ip)) continue;
    push('public-ip', h.start, h.end);
  }

  // 2. 關鍵字旁明文
  const kv =
    /(?<![A-Za-z0-9_])(?:password|passwd|secret|token|key)[ \t]*[=:][ \t]*("[^"\n]*"|'[^'\n]*'|[^\s,;&"']+)/gid;
  const ws = /(?<![A-Za-z0-9_-])(?:password|passwd|secret)[ \t]+("[^"\n]*"|'[^'\n]*'|[^\s,;&"']+)/gid;
  const seen = new Set<number>();
  for (const [re, isWs] of [[kv, false], [ws, true]] as const) {
    for (const m of masked.matchAll(re)) {
      const idx = (m as RegExpMatchArray & { indices?: Array<[number, number]> }).indices?.[1];
      if (!idx) continue;
      let [start, end] = idx;
      if (output[start] === '"' || output[start] === "'") {
        start += 1;
        end -= 1;
      }
      const value = output.slice(start, end);
      if (value.length === 0 || seen.has(start)) continue;
      if (masked.slice(start, end).includes(FILLER)) continue; // 值本身已是代號
      if (isWs && (/^[0-9]$/.test(value) || KEYWORD_IGNORE.has(value.toLowerCase()))) continue;
      seen.add(start);
      push('plaintext-secret', start, end);
    }
  }

  // 2b. 廠牌語法特例（值前面帶有 "key" 關鍵字或加密類型，容易被規則誤判而只遮到關鍵字／類型）
  const vendorPatterns = [
    // Palo Alto：pre-shared-key key <值> / shared-secret key <值>（"key" 已被遮、或整個值仍是明文）
    /(?<![A-Za-z0-9_])(?:pre-shared-key|shared-secret)[ \t]+(?:key|\u0001+)[ \t]+([^\s\u0001]\S*)/gid,
    // Cisco SNMPv3：auth/priv 演算法後的加密類型（如 7）被遮，真正的 hash 仍外露
    /(?<![A-Za-z0-9_])snmp-server[ \t]+user\b[^\n]*?\b(?:auth[ \t]+(?:md5|sha(?:-?\d+)?)|priv[ \t]+(?:des|3des|aes)(?:[ \t]+\d+)?)[ \t]+\u0001+[ \t]+([^\s\u0001]\S*)/gid,
  ];
  for (const re of vendorPatterns) {
    for (const m of masked.matchAll(re)) {
      const idx = (m as RegExpMatchArray & { indices?: Array<[number, number]> }).indices?.[1];
      if (!idx) continue;
      const [start, end] = idx;
      // 後方已是 priv/access 等語法關鍵字者不報
      if (/^(?:priv|access|v6)$/i.test(output.slice(start, end)) || seen.has(start)) continue;
      seen.add(start);
      push('plaintext-secret', start, end);
    }
  }

  // 3. 高熵密文字串
  for (const m of masked.matchAll(/[A-Za-z0-9+/_$.-]{20,}={0,2}/g)) {
    const raw = m[0].replace(/[.\-_]+$/, '');
    if (raw.length < ENTROPY_MIN_LENGTH) continue;
    // 檔名（isr4300-universalk9.17.09.01.SPA.bin）與版本字串有多個 . 或 - 分隔，不是密文
    if ((raw.match(/[.-]/g)?.length ?? 0) >= 3) continue;
    if (/\.(?:bin|cfg|conf|xml|log|txt|pkg|img|dat|tar|gz|zip|json|csv)$/i.test(raw)) continue;
    if (shannonEntropy(raw) < ENTROPY_THRESHOLD) continue;
    const start = m.index ?? 0;
    if (seen.has(start)) continue;
    push('high-entropy', start, start + raw.length);
  }

  return findings.sort((a, b) => a.start - b.start);
}
