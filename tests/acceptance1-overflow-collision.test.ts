import { describe, expect, it } from 'vitest';
import { PoolExhaustedError, findIpv4, sanitize, excelName } from '../src/engine';
import { expectRoundTrip, prefix24 } from './helpers';

// 驗收項 1：>5 個公網 /24、>30 個私網 /24、含 .0/.255，且原文放 192.0.2.1 與 100.64.1.1
function buildInput(): { text: string; pubPrefixes: string[]; lanPrefixes: string[] } {
  const lines: string[] = [];
  const pubPrefixes: string[] = [];
  const lanPrefixes: string[] = [];
  // 公網原文使用 RFC 2544（198.18.0.0/15），同時也是假 IP 池，可測防碰撞
  for (let i = 0; i < 8; i++) {
    pubPrefixes.push(`198.18.${i}`);
    lines.push(`route 198.18.${i}.0/24 via 198.18.${i}.1`, `host 198.18.${i}.255 host 198.18.${i}.17`);
  }
  for (let i = 0; i < 12; i++) lanPrefixes.push(`10.${i}.0`);
  for (let i = 16; i < 28; i++) lanPrefixes.push(`172.${i}.5`);
  for (let i = 0; i < 12; i++) lanPrefixes.push(`192.168.${i}`);
  for (const p of lanPrefixes) lines.push(`interface ${p}.1/24 net ${p}.0/24 bc ${p}.255 h ${p}.10`);
  lines.push('ntp 192.0.2.1', 'peer 100.64.1.1', 'peer 100.64.1.10', 'x 192.0.2.10');
  pubPrefixes.push('192.0.2', '100.64.1');
  return { text: lines.join('\n') + '\n', pubPrefixes, lanPrefixes };
}

describe('驗收 1：溢位與碰撞', () => {
  const { text, pubPrefixes, lanPrefixes } = buildInput();

  it('測試輸入規模符合規格（>5 公網 /24、>30 私網 /24）', () => {
    expect(pubPrefixes.length).toBeGreaterThan(5);
    expect(lanPrefixes.length).toBeGreaterThan(30);
  });

  it('假 IP 模式：不爆池、不碰撞、保留 .0/.255 末碼、完整 round-trip', () => {
    const res = expectRoundTrip(text, { ipMode: 'fake' });
    const originalPrefixes = new Set(findIpv4(text).map((h) => prefix24(h.ip)));
    const ipEntries = res.entries.filter((e) => e.category === 'IP');
    expect(ipEntries.length).toBeGreaterThan(0);
    const tokenPrefixes = new Set<string>();
    for (const e of ipEntries) {
      // 末碼原樣保留
      expect(e.token.split('.')[3]).toBe(e.original.split('.')[3]);
      // 假網段不得與原文任何 /24 相交
      expect(originalPrefixes.has(prefix24(e.token))).toBe(false);
      tokenPrefixes.add(prefix24(e.token));
    }
    // 輸出中不得殘留任何原文公網／私網網段
    const outPrefixes = new Set(findIpv4(res.output).map((h) => prefix24(h.ip)));
    for (const p of outPrefixes) expect(originalPrefixes.has(p)).toBe(false);
    // 每個原文 /24 對應一個獨立假 /24
    expect(tokenPrefixes.size).toBe(originalPrefixes.size);
    // .0 與 .255
    expect(res.entries.find((e) => e.original === '198.18.0.0')?.token.endsWith('.0')).toBe(true);
    expect(res.entries.find((e) => e.original === '198.18.0.255')?.token.endsWith('.255')).toBe(true);
  });

  it('假 IP 模式：私網映射至 100.64.0.0/10，且避開原文已有的 100.64.1.0/24', () => {
    const res = sanitize(text, { ipMode: 'fake' });
    const lan = res.entries.filter((e) => e.category === 'IP' && /^(10|172|192\.168)\./.test(e.original));
    expect(lan.length).toBeGreaterThan(30);
    for (const e of lan) {
      const [a, b] = e.token.split('.').map(Number);
      expect(a).toBe(100);
      expect(b).toBeGreaterThanOrEqual(64);
      expect(b).toBeLessThanOrEqual(127);
      expect(prefix24(e.token)).not.toBe('100.64.1');
    }
  });

  it('假 IP 模式：公網依序使用 RFC 5737 三段，之後溢位至 198.18.0.0/15（跳過原文已用網段）', () => {
    const res = sanitize(text, { ipMode: 'fake' });
    const pub = res.entries.filter(
      (e) => e.category === 'IP' && (e.original.startsWith('198.18.') || e.original.startsWith('192.0.2.') || e.original.startsWith('100.64.')),
    );
    const prefixes = [...new Set(pub.map((e) => prefix24(e.token)))];
    // 192.0.2 已被原文使用，必須被跳過；其餘 RFC 5737 網段優先使用
    expect(prefixes).not.toContain('192.0.2');
    expect(prefixes).toContain('198.51.100');
    expect(prefixes).toContain('203.0.113');
    // 溢位：落在 198.18.0.0/15，且跳過原文已使用的 198.18.0–7
    const overflow = prefixes.filter((p) => p.startsWith('198.18.') || p.startsWith('198.19.'));
    expect(overflow.length).toBeGreaterThan(0);
    for (const p of overflow) expect(pubPrefixes).not.toContain(p);
  });

  it('原文的 192.0.2.1 / 100.64.1.1 本身也被遮蔽並可還原', () => {
    const res = expectRoundTrip(text, { ipMode: 'fake' });
    expect(res.output).not.toContain('192.0.2.1\n');
    expect(res.entries.some((e) => e.original === '192.0.2.1')).toBe(true);
    expect(res.entries.some((e) => e.original === '100.64.1.1')).toBe(true);
  });

  it('好讀模式：超過 26 組私網依 Excel 欄名接續 LAN_AA…，可 round-trip', () => {
    const res = expectRoundTrip(text, { ipMode: 'readable' });
    const tokens = res.entries.filter((e) => e.category === 'IP').map((e) => e.token);
    expect(tokens.some((t) => t.startsWith('LAN_Z_H'))).toBe(true);
    expect(tokens.some((t) => t.startsWith('LAN_AA_H'))).toBe(true);
    expect(tokens.some((t) => t.startsWith('PUB_NET1_H'))).toBe(true);
    expect(tokens.some((t) => t.startsWith('PUB_NET10_H'))).toBe(true);
    expect(excelName(0)).toBe('A');
    expect(excelName(25)).toBe('Z');
    expect(excelName(26)).toBe('AA');
    expect(excelName(27)).toBe('AB');
    expect(excelName(701)).toBe('ZZ');
    expect(excelName(702)).toBe('AAA');
  });

  it('好讀模式：保留 /prefix 後綴與原末碼（H0、H255）', () => {
    const res = sanitize('ip route 10.10.20.0/24 10.10.20.255\n');
    expect(res.output).toBe('ip route LAN_A_H0/24 LAN_A_H255\n');
  });

  it('同一 IP 在 interface／路由／ACL 永遠同一代號', () => {
    const t = 'ip address 10.1.1.1 255.255.255.0\nip route 0.0.0.0 0.0.0.0 10.1.1.1\npermit host 10.1.1.1\n';
    const out = sanitize(t).output;
    expect(out.match(/LAN_A_H1\b/g)?.length).toBe(3);
  });

  it('池耗盡：丟出明確錯誤，不靜默失敗（公網）', () => {
    const lines: string[] = [];
    for (const b of [18, 19]) for (let c = 0; c < 256; c++) lines.push(`h 198.${b}.${c}.1`);
    expect(() => sanitize(lines.join('\n'), { ipMode: 'fake' })).toThrow(PoolExhaustedError);
    // 好讀模式不受影響
    expect(() => sanitize(lines.join('\n'), { ipMode: 'readable' })).not.toThrow();
  });

  it('池耗盡：私網超過 16384 組時丟出明確錯誤', () => {
    const lines: string[] = [];
    for (let b = 0; b < 64; b++) for (let c = 0; c < 256; c++) lines.push(`10.${b}.${c}.1`);
    lines.push('10.64.0.1');
    let err: unknown;
    try {
      sanitize(lines.join('\n'), { ipMode: 'fake' });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(PoolExhaustedError);
    expect((err as PoolExhaustedError).pool).toBe('private');
  });
});
