import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { restore, sanitize, scanLeaks } from '../src/engine';
import { expectRoundTrip } from './helpers';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

describe('CSP sha256 與產物完整性（需先 npm run build）', () => {
  const html = readFileSync(join(root, 'dist', 'index.html'), 'utf8');

  it('產物不含 U+0000', () => {
    expect(html.includes('\u0000')).toBe(false);
  });

  it('模擬 HTML 解析後的 <script>/<style> 內容，sha256 與 CSP meta 完全相符', () => {
    // HTML 解析會把 U+0000 改為 U+FFFD、CRLF/CR 正規化為 LF；以此模擬瀏覽器實際計算的內容。
    const parsed = (s: string) => s.replace(/\r\n?/g, '\n').replace(/\u0000/g, '\uFFFD');
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]*)"/.exec(html)?.[1] ?? '';
    expect(csp).not.toBe('');
    for (const tag of ['script', 'style'] as const) {
      const directive = new RegExp(`${tag}-src ([^;]*)`).exec(csp)?.[1] ?? '';
      const allowed = directive.match(/'sha256-[^']+'/g) ?? [];
      const bodies = [...html.matchAll(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, 'g'))]
        .map((m) => m[1])
        .filter((b) => b.length > 0);
      expect(bodies.length).toBeGreaterThan(0);
      const actual = bodies.map((b) => `'sha256-${createHash('sha256').update(parsed(b), 'utf8').digest('base64')}'`);
      expect(actual).toEqual(allowed);
    }
  });
});

describe('Palo Alto：pre-shared-key key <值>', () => {
  const line = 'set network ike gateway gw1 authentication pre-shared-key key PlainPsk9xQ2';
  it('明文 PSK 被遮，且只留下 key 關鍵字', () => {
    const r = sanitize(line, { vendor: 'paloalto' });
    expect(r.output).not.toContain('PlainPsk9xQ2');
    expect(r.output).toMatch(/pre-shared-key key SECRET_\d+$/);
    expectRoundTrip(line, { vendor: 'paloalto' });
  });
  it('shared-secret key 與無 key 的寫法亦遮蔽', () => {
    const t = 'set shared-secret key Abc123xyz\nset x pre-shared-key Zzz999qqq';
    const r = sanitize(t, { vendor: 'paloalto' });
    expect(r.output).not.toMatch(/Abc123xyz|Zzz999qqq/);
  });
  it('snmptrap community 被遮（內建範例）', () => {
    const t = 'set shared log-settings snmptrap demo-trap version v2c server demo-srv manager 10.60.0.70 community demoCommunity';
    expect(sanitize(t, { vendor: 'paloalto' }).output).not.toContain('demoCommunity');
    const sample = readFileSync(join(root, 'src/samples/paloalto.txt'), 'utf8');
    expect(sanitize(sample).output).not.toContain('demoCommunity');
  });
});

describe('Cisco SNMPv3 帶加密類型 / 舊式 host 寫法', () => {
  it('auth sha 7 <hash> 與 priv aes 128 7 <hash> 不外洩 hash', () => {
    const t = 'snmp-server user u1 g1 v3 auth sha 7 0822455D0A16AB12 priv aes 128 7 1A2B3C4D5E6F7A8B';
    const r = sanitize(t, { vendor: 'cisco' });
    expect(r.output).not.toMatch(/0822455D0A16AB12|1A2B3C4D5E6F7A8B/);
    expectRoundTrip(t, { vendor: 'cisco' });
  });
  it('無類型寫法仍正常遮蔽', () => {
    const t = 'snmp-server user u1 g1 v3 auth sha AuthPw12345 priv aes 128 PrivPw12345';
    expect(sanitize(t, { vendor: 'cisco' }).output).not.toMatch(/AuthPw12345|PrivPw12345/);
  });
  it('snmp-server host <IP> <COMM>（無 version）被遮；有 traps/version 的寫法不誤傷語法', () => {
    const a = sanitize('snmp-server host 192.168.1.5 legacyComm', { vendor: 'cisco' }).output;
    expect(a).not.toContain('legacyComm');
    const b = sanitize('snmp-server host 192.168.1.5 traps trapComm', { vendor: 'cisco' }).output;
    expect(b).not.toContain('trapComm');
    expect(b).toContain('traps');
    const c = sanitize('snmp-server host 192.168.1.5 version 2c verComm', { vendor: 'cisco' }).output;
    expect(c).not.toContain('verComm');
    expect(c).toContain('version 2c');
  });
});

describe('FortiGate 未加引號 private-key', () => {
  it('被遮蔽並可還原', () => {
    const t = 'config vpn certificate local\n  edit "c1"\n    set private-key MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n  next\nend\n';
    const r = sanitize(t, { vendor: 'fortigate' });
    expect(r.output).not.toContain('MIIEvQIBADANBgkqhkiG9w0BAQEFAASC');
    expectRoundTrip(t, { vendor: 'fortigate' });
  });
});

describe('還原右邊界：HOST_01_x 不可被誤還原', () => {
  it('代號後接底線者不還原；正常代號仍還原', () => {
    const entries = [{ token: 'HOST_01', original: 'rtr1', category: 'HOST' as const }];
    expect(restore('HOST_01_x', entries).output).toBe('HOST_01_x');
    expect(restore('HOST_01 and HOST_01.', entries).output).toBe('rtr1 and rtr1.');
    expect(restore('HOST\\_01', entries).output).toBe('rtr1');
  });
});

describe('漏遮掃描：PSK / SNMPv3 疑似漏遮', () => {
  const opts = { keepPublicDns: false };
  it('pre-shared-key key <明文> 會告警', () => {
    const out = 'set x authentication pre-shared-key key LeakedPsk77';
    const f = scanLeaks(out, [], opts);
    expect(f.some((x) => x.kind === 'plaintext-secret' && x.text === 'LeakedPsk77')).toBe(true);
  });
  it('已遮的 PSK 不告警', () => {
    const out = 'set x authentication pre-shared-key key SECRET_01';
    const f = scanLeaks(out, [{ start: out.indexOf('SECRET_01'), end: out.length, token: 'SECRET_01', category: 'SECRET' }], opts);
    expect(f).toEqual([]);
  });
  it('SNMPv3 只遮到類型 7、hash 外露時會告警', () => {
    const out = 'snmp-server user u1 g1 v3 auth sha SECRET_01 0822455D0A16AB12';
    const f = scanLeaks(out, [{ start: out.indexOf('SECRET_01'), end: out.indexOf('SECRET_01') + 9, token: 'SECRET_01', category: 'SECRET' }], opts);
    expect(f.some((x) => x.kind === 'plaintext-secret' && x.text === '0822455D0A16AB12')).toBe(true);
  });
});
