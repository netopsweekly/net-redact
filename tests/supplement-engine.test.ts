import { describe, expect, it } from 'vitest';
import { ENTROPY_THRESHOLD, checkInputSize, restore, sanitize, scanLeaks, shannonEntropy } from '../src/engine';
import { expectRoundTrip, rng } from './helpers';

describe('MAC / IPv6 / Email / FQDN', () => {
  it('MAC 三種寫法全遮為 MAC_nn，同一 MAC 同一代號', () => {
    const t = 'a aa:bb:cc:dd:ee:ff b AA-BB-CC-DD-EE-01 c aabb.ccdd.ee02 d aa:bb:cc:dd:ee:ff\n';
    const res = expectRoundTrip(t);
    expect(res.output).toBe('a MAC_01 b MAC_02 c MAC_03 d MAC_01\n');
  });

  it('MAC 保留 OUI：前 3 byte 不變、其餘為假值、格式相同、可還原', () => {
    const t = 'a aa:bb:cc:dd:ee:ff b AA-BB-CC-DD-EE-01 c aabb.ccdd.ee02\n';
    const res = expectRoundTrip(t, { macKeepOui: true });
    expect(res.output).toBe('a aa:bb:cc:00:00:01 b AA-BB-CC-00-00-02 c aabb.cc00.0003\n');
  });

  it('OUI 假值不會與原文既有 MAC 碰撞', () => {
    const t = 'aa:bb:cc:00:00:01 aa:bb:cc:dd:ee:ff\n';
    const res = expectRoundTrip(t, { macKeepOui: true });
    const fake = res.entries.find((e) => e.original === 'aa:bb:cc:dd:ee:ff')!.token;
    expect(fake).not.toBe('aa:bb:cc:00:00:01');
  });

  it('IPv6：遮蔽並可還原；:: 與 ::1 不遮；時間與 MAC 不被誤認', () => {
    const t = 'v6 2001:db8:10::25 and fe80::1 and :: and ::1 at 12:34:56 mac aa:bb:cc:dd:ee:ff\n';
    const res = expectRoundTrip(t);
    expect(res.output).toBe('v6 IPV6_01 and IPV6_02 and :: and ::1 at 12:34:56 mac MAC_01\n');
  });

  it('IPv6 /prefix 後綴保留', () => {
    expect(sanitize('route 2001:db8:1::/48\n').output).toBe('route IPV6_01/48\n');
  });

  it('Email 與 FQDN（限定常見 TLD）', () => {
    const t = 'mail ops@example.com host srv1.lab.example.net url https://portal.example.org/x\n';
    const res = expectRoundTrip(t);
    expect(res.output).toBe('mail EMAIL_01 host FQDN_01 url https://FQDN_02/x\n');
    // 非白名單 TLD、版本字串不誤遮
    expect(sanitize('lib foo.bar.baz and ver 1.2.3\n').output).toBe('lib foo.bar.baz and ver 1.2.3\n');
  });
});

describe('管線順序', () => {
  it('階段 1 先於 IP 規則：密文內含 IP 樣式時整段一起遮，語法不被破壞', () => {
    const t = 'set psksecret ENC 10.1.1.1abc==\nset x 10.1.1.1\n';
    const res = expectRoundTrip(t);
    expect(res.output).toBe('set psksecret SECRET_01\nset x LAN_A_H1\n');
  });

  it('PEM 區塊內的 IP 樣式文字不會被拆成 IP 代號', () => {
    const t = '-----BEGIN PRIVATE KEY-----\n10.1.1.1\n-----END PRIVATE KEY-----\n10.1.1.1\n';
    const res = expectRoundTrip(t);
    expect(res.output).toBe('PEM_KEY_01\nLAN_A_H1\n');
  });

  it('編號依首次出現順序且穩定（先全文收集再分配）', () => {
    const a = sanitize('x 10.2.2.2 y 10.1.1.1\n').output;
    expect(a).toBe('x LAN_A_H2 y LAN_B_H1\n');
    expect(sanitize('x 10.2.2.2 y 10.1.1.1\n').output).toBe(a);
  });

  it('統計：分類計數（unique / occurrences）', () => {
    const res = sanitize('a 10.1.1.1 b 10.1.1.1 c 10.1.1.2\n');
    expect(res.stats).toEqual([{ category: 'IP', unique: 2, occurrences: 3 }]);
  });

  it('輸出高亮位置（outSpans）精確對應輸出中的代號', () => {
    const res = sanitize('a 10.1.1.1 b ops@example.com\n');
    for (const s of res.outSpans) expect(res.output.slice(s.start, s.end)).toBe(s.token);
    expect(res.outSpans).toHaveLength(2);
  });

  it('廠牌手動模式：Syslog 模式不套用 Cisco 專屬規則，但仍套用通用規則', () => {
    const t = 'hostname r1\nip 10.1.1.1 password=abc123\n';
    const res = sanitize(t, { vendor: 'syslog' });
    expect(res.output).toBe('hostname r1\nip LAN_A_H1 password=SECRET_01\n');
  });
});

describe('漏遮掃描', () => {
  const scan = (t: string, keepPublicDns = false) => scanLeaks(t, [], { keepPublicDns });

  it('殘留公網 IP（排除保留 DNS 開關保留的位址、版本號與私網）', () => {
    expect(scan('route 203.0.113.5').map((f) => f.kind)).toEqual(['public-ip']);
    expect(scan('dns 8.8.8.8')).toHaveLength(1);
    expect(scan('dns 8.8.8.8', true)).toEqual([]);
    expect(scan('v 10.1.1.1 255.255.255.0 version 7.4.3.1')).toEqual([]);
  });

  it('password/secret/key/token 旁明文；代號與設定語法不誤報', () => {
    expect(scan('password hunter2').map((f) => f.text)).toEqual(['hunter2']);
    expect(scan('token=abc123').map((f) => f.text)).toEqual(['abc123']);
    expect(scan('key: "k1k1k1"').map((f) => f.text)).toEqual(['k1k1k1']);
    expect(scan('service password-encryption')).toEqual([]);
    expect(scan('password required\nsecret 9')).toEqual([]);
    expect(scan('key chain KC')).toEqual([]);
  });

  it('回報行號與位置', () => {
    const f = scan('a\nb\npassword hunter2\n')[0];
    expect(f.line).toBe(3);
    expect(f.text).toBe('hunter2');
  });

  it('高熵字串：長度 ≥ 20 且 entropy ≥ 門檻；一般長單字不誤報', () => {
    expect(ENTROPY_THRESHOLD).toBe(3.8);
    expect(scan('x Zk3Jx9QwT7vB2nL8mR4pYc6D y').map((f) => f.kind)).toEqual(['high-entropy']);
    expect(scan('x GigabitEthernet0/0/1 y')).toEqual([]);
    expect(scan('x aaaaaaaaaaaaaaaaaaaaaaaa y')).toEqual([]);
    expect(shannonEntropy('aaaa')).toBe(0);
  });
});

describe('輸入上限', () => {
  it('5 MB 與 10 萬行以內可處理；超過則拒絕', () => {
    expect(checkInputSize('a\n'.repeat(1000))).toBe('ok');
    expect(checkInputSize('a\n'.repeat(100_001))).toBe('too-many-lines');
    expect(checkInputSize('a'.repeat(5 * 1024 * 1024 + 1))).toBe('too-large');
  });

  it('效能：約 5 萬行、數 MB 規模在 10 秒內完成並可還原', () => {
    const lines: string[] = [];
    for (let i = 0; i < 50_000; i++) {
      lines.push(`ip address 10.${i % 200}.${i % 250}.${(i % 253) + 1} 255.255.255.0 ! host-${i % 50}.example.com`);
    }
    const text = lines.join('\n');
    const t0 = Date.now();
    const res = sanitize(text);
    const back = restore(res.output, res.entries);
    expect(Date.now() - t0).toBeLessThan(10_000);
    expect(back.output).toBe(text);
  });
});

describe('隨機輸入 round-trip（固定種子）', () => {
  const words = ['interface', 'ip', 'address', 'route', 'via', 'host', 'permit', 'deny', 'log', 'state', 'up', 'down'];
  const masks = ['255.255.255.0', '255.255.255.252', '0.0.0.255', '0.0.15.255', '255.255.0.0'];

  function randomLine(r: () => number): string {
    const pick = <T,>(a: T[]) => a[Math.floor(r() * a.length)];
    const octet = () => Math.floor(r() * 256);
    const parts: string[] = [];
    const n = 2 + Math.floor(r() * 6);
    for (let i = 0; i < n; i++) {
      const k = r();
      if (k < 0.3) parts.push(`${pick([10, 172, 192, 198, 100, 203, 8])}.${pick([0, 16, 18, 64, 168])}.${octet()}.${octet()}${r() < 0.2 ? '/24' : ''}`);
      else if (k < 0.4) parts.push(pick(masks));
      else if (k < 0.5) parts.push(`h${Math.floor(r() * 99)}.example.com`);
      else if (k < 0.55) parts.push(`u${Math.floor(r() * 9)}@example.net`);
      else if (k < 0.6) parts.push([...Array(6)].map(() => octet().toString(16).padStart(2, '0')).join(':'));
      else if (k < 0.65) parts.push(`2001:db8:${octet().toString(16)}::${octet().toString(16)}`);
      else if (k < 0.7) parts.push(`password=pw${Math.floor(r() * 1e6)}`);
      else if (k < 0.73) parts.push(`LAN_A_H${Math.floor(r() * 5)}`.toLowerCase().replace('lan', 'lanx'));
      else parts.push(pick(words));
    }
    return parts.join(r() < 0.5 ? ' ' : ', ');
  }

  it.each([1, 2, 3, 4, 5, 6])('seed %i：好讀／假 IP／OUI 組合皆完整還原', (seed) => {
    const r = rng(seed * 7919);
    const text = Array.from({ length: 400 }, () => randomLine(r)).join('\n');
    expectRoundTrip(text, { ipMode: 'readable' });
    expectRoundTrip(text, { ipMode: 'fake' });
    expectRoundTrip(text, { ipMode: 'fake', macKeepOui: true, keepPublicDns: true });
    expectRoundTrip(text, { ipMode: 'readable', dictionary: ['example', 'host'] , vendor: 'cisco' });
  });
});
